"""End-to-end orchestration: raw email -> artifact -> analyzers -> scored result.

The pipeline is deliberately linear and defensive: analyzers run in a fixed order, each in
its own try/except so one misbehaving analyzer can never sink the whole analysis. Whatever
happened to each analyzer (ran, skipped, degraded, errored) is recorded in
``AnalysisResult.analyzer_status`` so a report can be honest about coverage.
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional, Sequence, Union

from scop3.analyzers.ai_authorship import AiAuthorshipAnalyzer
from scop3.analyzers.attachment_analyzer import AttachmentAnalyzer
from scop3.analyzers.base import BaseAnalyzer
from scop3.analyzers.content_nlp import ContentNlpAnalyzer
from scop3.analyzers.header_forensics import HeaderForensicsAnalyzer
from scop3.analyzers.platform_verify import PlatformVerifyAnalyzer
from scop3.analyzers.scam_patterns import ScamPatternsAnalyzer
from scop3.analyzers.threat_intel import ThreatIntelAnalyzer
from scop3.analyzers.url_analyzer import UrlAnalyzer
from scop3.analyzers.web_live import WebLiveAnalyzer
from scop3.core.config import Config, load_config
from scop3.core.logging import get_logger
from scop3.core.models import (
    AnalysisResult,
    AuthorshipResult,
    Category,
    EmailArtifact,
    Finding,
    Severity,
)
from scop3.core.parser import parse_bytes, parse_file
from scop3.scoring.risk_engine import RiskEngine, feature_vector

log = get_logger("pipeline")

# Single source of truth for the optional trained-model location (writer in
# eval/benchmark.py and reader here must agree, regardless of CWD).
MODEL_PATH = Path(__file__).resolve().parent.parent / "eval" / "model.joblib"

# Fixed analyzer order. Order does not affect scoring (findings are order-independent),
# but a stable order makes reports and logs reproducible.
ANALYZER_CLASSES: tuple[type[BaseAnalyzer], ...] = (
    HeaderForensicsAnalyzer,
    UrlAnalyzer,
    AttachmentAnalyzer,
    ContentNlpAnalyzer,
    AiAuthorshipAnalyzer,
    # v3 multichannel + live
    ScamPatternsAnalyzer,
    PlatformVerifyAnalyzer,
    WebLiveAnalyzer,
    ThreatIntelAnalyzer,
)


def default_analyzers() -> list[BaseAnalyzer]:
    return [cls() for cls in ANALYZER_CLASSES]


def analyze_artifact(
    artifact: EmailArtifact,
    config: Optional[Config] = None,
    analyzers: Optional[Sequence[BaseAnalyzer]] = None,
) -> AnalysisResult:
    """Run every enabled analyzer over an artifact and fold the findings into a verdict."""
    config = config or load_config()
    analyzers = list(analyzers) if analyzers is not None else default_analyzers()

    findings = []
    status: dict[str, str] = {}
    authorship: Optional[AuthorshipResult] = None

    for az in analyzers:
        if not az.is_enabled(config):
            status[az.name] = "skipped:disabled"
            continue
        try:
            produced = list(az.analyze(artifact, config) or [])
        except Exception as exc:  # noqa: BLE001 — one analyzer must not kill the run
            log.exception("analyzer %s crashed", az.name)
            status[az.name] = f"error:{type(exc).__name__}"
            continue

        findings.extend(produced)
        status[az.name] = _status_from_findings(produced)

        if az.name == "ai_authorship":
            authorship = _lift_authorship(produced)

    # Low OCR quality must not pass as certainty: de-weight downstream findings + note it.
    _apply_ocr_confidence(artifact, findings, config)

    ml_score = None
    if config.scoring.enable_ml:
        ml_score = _optional_ml_score(findings, config, status)

    result = RiskEngine(config).score(
        findings, artifact=artifact, authorship=authorship,
        analyzer_status=status, ml_score=ml_score,
    )
    result.source_type = artifact.source_type
    result.iocs = _extract_iocs(artifact, config)
    log.info("analyzed %s [%s] -> %s (%.1f)", artifact.artifact_id, result.source_type,
             result.verdict, result.score)
    return result


def _ocr_damping(conf: float, config: Config) -> float:
    """1.0 for good OCR; linearly down to ``confidence_floor`` as confidence -> 0. Never boosts."""
    hi = config.ocr.low_ocr_threshold
    floor = config.ocr.confidence_floor
    if conf >= hi:
        return 1.0
    return floor + (1.0 - floor) * (conf / hi if hi > 0 else 1.0)


def _apply_ocr_confidence(artifact: EmailArtifact, findings: list[Finding], config: Config) -> None:
    """When the artifact came from low-confidence OCR, dampen finding confidence and flag it.

    Centralised here (not per-analyzer) and gated on ``image_sha256`` so email/text/URL artifacts
    are never touched. Because ``risk_engine`` multiplies by ``finding.confidence``, lowering it
    automatically lowers the score — no scoring-code change needed.
    """
    if artifact.image_sha256 is None or artifact.ocr_confidence is None:
        return
    conf = artifact.ocr_confidence
    damp = _ocr_damping(conf, config)
    if damp < 1.0:
        for f in findings:
            sev = f.severity if isinstance(f.severity, str) else f.severity.value
            if sev != "info":
                f.confidence = round(f.confidence * damp, 4)
    if conf < config.ocr.low_ocr_threshold:
        findings.append(Finding(
            id="OCR_LOW_CONFIDENCE", analyzer="ocr_ingest", category=Category.OTHER,
            severity=Severity.INFO,
            title="Low OCR quality — result may be unreliable",
            description=(
                f"Mean OCR confidence was {conf:.2f}; the extracted text may contain errors and "
                "downstream signals have been de-weighted. Verify the original manually."
            ),
            evidence={"ocr_confidence": round(conf, 3), "ocr_engine": artifact.ocr_engine,
                      "damping": round(damp, 3)},
            confidence=1.0, tags=["ocr", "quality"],
        ))


def _extract_iocs(artifact: EmailArtifact, config: Config):
    """Collect residual IOCs, annotated with reputation when the intel store is reachable."""
    from scop3.core.iocs import extract_iocs

    store = None
    try:
        from scop3.intel.threat_intel import ThreatIntelStore

        store = ThreatIntelStore(config)
        store.connect()
        return extract_iocs(artifact, store)
    except Exception as exc:  # noqa: BLE001 — IOC reputation is best-effort
        log.debug("IOC reputation unavailable: %s", exc)
        return extract_iocs(artifact, None)
    finally:
        if store is not None:
            store.close()


def analyze_file(
    path: Union[str, Path], config: Optional[Config] = None
) -> tuple[EmailArtifact, AnalysisResult]:
    artifact = parse_file(path)
    return artifact, analyze_artifact(artifact, config)


def analyze_bytes(
    raw: bytes, config: Optional[Config] = None, source_path: Optional[str] = None
) -> tuple[EmailArtifact, AnalysisResult]:
    artifact = parse_bytes(raw, source_path=source_path)
    return artifact, analyze_artifact(artifact, config)


# --------------------------------------------------------------------------- #
def _status_from_findings(findings) -> str:
    """'ok', or 'degraded:<reason>' if the analyzer emitted a skip/degrade note."""
    for f in findings:
        if "SKIPPED" in f.id or "DEGRADED" in f.id or "REVALIDATION_SKIPPED" in f.id:
            return "degraded:" + f.id
    return "ok"


def _lift_authorship(findings) -> Optional[AuthorshipResult]:
    for f in findings:
        payload = f.evidence.get("authorship") if isinstance(f.evidence, dict) else None
        if payload:
            try:
                return AuthorshipResult.model_validate(payload)
            except Exception:  # noqa: BLE001
                return None
    return None


def _optional_ml_score(findings, config: Config, status: dict) -> Optional[float]:
    """Load a persisted sklearn model (trained by eval/benchmark.py) if present.

    Reported *alongside* the rules score, never instead of it. Absent model -> None.
    """
    if not MODEL_PATH.is_file():
        status["ml"] = "skipped:no trained model"
        return None
    try:
        import joblib  # type: ignore

        bundle = joblib.load(MODEL_PATH)
        model, feat_names = bundle["model"], bundle["features"]
        feats = feature_vector(findings, config)
        x = [[feats.get(name, 0.0) for name in feat_names]]
        proba = float(model.predict_proba(x)[0][1]) * 100.0
        status["ml"] = "ok"
        return round(proba, 1)
    except Exception as exc:  # noqa: BLE001
        status["ml"] = f"error:{type(exc).__name__}"
        return None
