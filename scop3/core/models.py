"""Core data model for Scop3.

Every analyzer speaks this vocabulary. A raw ``.eml``/``.msg`` is normalised into an
:class:`EmailArtifact`; each analyzer turns that artifact into :class:`Finding` objects;
the scoring engine folds the findings into a single :class:`AnalysisResult`.

Design goals:
- **Lossless JSON round-trip.** ``Model.model_validate_json(m.model_dump_json())`` must
  reproduce ``m`` exactly, including binary attachment bytes (carried as base64).
- **Stable, explicit vocabulary.** Analyzers are decoupled from parsing: they only ever
  see an ``EmailArtifact`` and only ever emit ``Finding`` / signal objects. Renaming a
  header parser never ripples into an analyzer.
- **Explainability first.** The final result carries per-signal contributions so a report
  can always answer *why* a verdict was reached.
"""

from __future__ import annotations

import base64
from datetime import datetime
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, ConfigDict, Field, field_serializer, field_validator

SCHEMA_VERSION = "1.0"


# --------------------------------------------------------------------------- #
# Enumerations
# --------------------------------------------------------------------------- #
class Severity(str, Enum):
    """Ordered severity ladder. ``rank`` gives a monotonic numeric weight."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}[self.value]


class Verdict(str, Enum):
    BENIGN = "benign"
    SUSPICIOUS = "suspicious"
    LIKELY_PHISHING = "likely_phishing"


class Category(str, Enum):
    """Which dimension a finding belongs to (drives grouping + weighting)."""

    HEADER = "header"
    AUTH = "auth"
    URL = "url"
    ATTACHMENT = "attachment"
    CONTENT = "content"
    AI_AUTHORSHIP = "ai_authorship"
    SCAM = "scam"            # messaging scam patterns (smishing, BEC, romance, ...)
    WEB = "web"             # live web analysis (DNS/RDAP/TLS/CT/page structure)
    BRAND = "brand"         # platform/brand impersonation verification
    INTEL = "intel"         # threat-intel reputation (feeds / keyed APIs)
    OTHER = "other"


class SourceType(str, Enum):
    """Channel an artifact came in on. Analyzers run the same regardless."""

    EMAIL = "email"
    CHAT = "chat"        # WhatsApp/SMS/Telegram/Messenger/IG DM screenshot
    WEB = "web"          # web-page screenshot
    SOCIAL = "social"    # social profile / post screenshot
    URL = "url"          # a bare URL pasted by the user


class AuthCheck(str, Enum):
    """Normalised outcome of an SPF/DKIM/DMARC evaluation."""

    PASS = "pass"
    FAIL = "fail"
    SOFTFAIL = "softfail"
    NEUTRAL = "neutral"
    NONE = "none"
    TEMPERROR = "temperror"
    PERMERROR = "permerror"
    NOT_CHECKED = "not_checked"


# --------------------------------------------------------------------------- #
# Base
# --------------------------------------------------------------------------- #
class _Model(BaseModel):
    """Shared config: forbid silent typos, coerce enums to their string value.

    ``validate_default=True`` matters here: with ``use_enum_values`` alone, pydantic coerces
    *provided* enum values to strings but leaves enum *defaults* as enum objects, so a default
    like ``verified_spf`` would render as ``AuthCheck.NOT_CHECKED`` instead of ``not_checked``.
    Coercing defaults keeps every enum field a plain string end to end (safe: our enums subclass
    ``str``, so ``"fail" == AuthCheck.FAIL`` still holds for analyzer comparisons).
    """

    model_config = ConfigDict(use_enum_values=True, extra="forbid", validate_default=True)


# --------------------------------------------------------------------------- #
# Email artifact building blocks
# --------------------------------------------------------------------------- #
class ReceivedHop(_Model):
    """One parsed ``Received:`` header, newest-first as they appear in the message."""

    index: int = Field(..., description="0 = topmost/newest hop")
    raw: str
    from_host: Optional[str] = None
    from_ip: Optional[str] = None
    by_host: Optional[str] = None
    with_protocol: Optional[str] = None
    hop_id: Optional[str] = None
    helo: Optional[str] = None
    timestamp: Optional[datetime] = None
    delay_seconds: Optional[float] = Field(
        None, description="Seconds elapsed vs. the next (older) hop; None if unknown"
    )


class AuthResults(_Model):
    """Authentication state, split into what the message *claims* vs. what we *revalidate*.

    ``declared_*`` come from ``Authentication-Results`` / ``Received-SPF`` headers already
    present in the message (which an attacker upstream can forge). ``verified_*`` are the
    results Scop3 computed independently. Divergence between the two is itself signal.
    """

    # As declared by the receiving infrastructure (trust the last trusted hop only).
    declared_spf: AuthCheck = AuthCheck.NOT_CHECKED
    declared_dkim: AuthCheck = AuthCheck.NOT_CHECKED
    declared_dmarc: AuthCheck = AuthCheck.NOT_CHECKED
    authentication_results_raw: list[str] = Field(default_factory=list)
    arc_raw: list[str] = Field(default_factory=list)
    received_spf_raw: list[str] = Field(default_factory=list)

    # Independently revalidated by Scop3 (may stay NOT_CHECKED when deps/network absent).
    verified_spf: AuthCheck = AuthCheck.NOT_CHECKED
    verified_dkim: AuthCheck = AuthCheck.NOT_CHECKED
    verified_dmarc: AuthCheck = AuthCheck.NOT_CHECKED
    spf_domain: Optional[str] = None
    dkim_domains: list[str] = Field(default_factory=list)
    dmarc_policy: Optional[str] = None
    dmarc_aligned_spf: Optional[bool] = None
    dmarc_aligned_dkim: Optional[bool] = None
    notes: list[str] = Field(default_factory=list)


class UrlItem(_Model):
    """A URL as it appeared, keeping *href* and *displayed text* separate on purpose.

    The gap between where a link says it goes (display text) and where it actually goes
    (href) is one of the highest-signal phishing tells, so we never collapse the two.
    """

    href: str
    display_text: Optional[str] = None
    source: str = Field("html", description="'html', 'text', or 'header'")
    scheme: Optional[str] = None
    host: Optional[str] = None


class Attachment(_Model):
    """A non-inline attachment. Raw bytes travel as base64 for lossless round-trip."""

    filename: Optional[str] = None
    content_type: Optional[str] = Field(None, description="MIME type as *declared* in the part")
    size: int = 0
    sha256: Optional[str] = None
    content_disposition: Optional[str] = None
    data: Optional[bytes] = Field(
        default=None, repr=False, description="Raw bytes; base64 in JSON, excluded from reports"
    )

    @field_serializer("data")
    def _ser_data(self, value: Optional[bytes]) -> Optional[str]:
        return None if value is None else base64.b64encode(value).decode("ascii")

    @field_validator("data", mode="before")
    @classmethod
    def _deser_data(cls, value: Any) -> Optional[bytes]:
        if value is None or isinstance(value, (bytes, bytearray)):
            return bytes(value) if value is not None else None
        if isinstance(value, str):
            return base64.b64decode(value.encode("ascii"))
        raise TypeError(f"attachment data must be bytes|base64-str, got {type(value)!r}")


class InlineImage(_Model):
    """An inline (``cid:``) image, kept distinct from real attachments."""

    content_id: Optional[str] = None
    filename: Optional[str] = None
    content_type: Optional[str] = None
    size: int = 0
    sha256: Optional[str] = None


class EmailArtifact(_Model):
    """Normalised, analyzer-ready representation of one message.

    Despite the name (kept for backward compatibility, aliased below as ``MessageArtifact``),
    this is the **universal** artifact: an ``.eml``, an OCR'd chat/social screenshot, a fetched
    web page, or a bare URL all normalise to this shape, so every analyzer runs unchanged over
    any channel. ``source_type`` records where it came from; channel-specific fields
    (``phones``, ``handles``, OCR metadata) stay empty for email.
    """

    artifact_id: str = Field(..., description="Stable id (sha256 of the raw message, truncated)")
    source_path: Optional[str] = None
    source_format: str = Field("eml", description="'eml', 'msg', 'image', 'url', 'html'")
    source_type: SourceType = Field(SourceType.EMAIL, description="channel: email/chat/web/social/url")

    # Envelope / addressing.
    from_addr: Optional[str] = None
    from_name: Optional[str] = None
    to: list[str] = Field(default_factory=list)
    cc: list[str] = Field(default_factory=list)
    reply_to: list[str] = Field(default_factory=list)
    return_path: Optional[str] = None
    sender: Optional[str] = None

    subject: Optional[str] = None
    date: Optional[datetime] = None
    date_raw: Optional[str] = None
    message_id: Optional[str] = None

    received_chain: list[ReceivedHop] = Field(default_factory=list)
    auth_results: AuthResults = Field(default_factory=AuthResults)

    # All raw headers, preserving order and multiplicity (name -> list of values).
    headers: dict[str, list[str]] = Field(default_factory=dict)

    body_text: Optional[str] = None
    body_html: Optional[str] = None

    urls: list[UrlItem] = Field(default_factory=list)
    attachments: list[Attachment] = Field(default_factory=list)
    inline_images: list[InlineImage] = Field(default_factory=list)

    # --- multichannel (OCR / chat / social); empty for plain email ---
    phones: list[str] = Field(default_factory=list, description="Phone numbers / short-codes extracted")
    handles: list[str] = Field(default_factory=list, description="@handles / usernames extracted")
    image_sha256: Optional[str] = Field(None, description="SHA-256 of the source screenshot, if any")
    ocr_engine: Optional[str] = Field(None, description="OCR engine used, e.g. 'easyocr'")
    ocr_confidence: Optional[float] = Field(None, description="Median OCR confidence 0..1")
    ocr_theme: Optional[str] = Field(None, description="Detected screenshot theme: 'light'|'dark'")
    sender_hint: Optional[str] = Field(None, description="Sender inferred from a chat header (@handle/phone)")

    raw_size: int = 0
    parse_warnings: list[str] = Field(default_factory=list)

    def header(self, name: str) -> Optional[str]:
        """First value of a header, case-insensitive; None if absent."""
        for key, values in self.headers.items():
            if key.lower() == name.lower() and values:
                return values[0]
        return None


# The artifact is channel-agnostic; expose a clearer alias for non-email callers.
MessageArtifact = EmailArtifact


# --------------------------------------------------------------------------- #
# Findings & results
# --------------------------------------------------------------------------- #
class Finding(_Model):
    """A single observation from an analyzer. Findings are the atoms of scoring."""

    id: str = Field(..., description="Stable code, e.g. 'HEADER_FROM_RETURNPATH_MISMATCH'")
    analyzer: str = Field(..., description="Module that produced it, e.g. 'header_forensics'")
    category: Category
    severity: Severity
    title: str
    description: str
    evidence: dict[str, Any] = Field(default_factory=dict)
    confidence: float = Field(1.0, ge=0.0, le=1.0, description="How sure the analyzer is")
    recommendation: Optional[str] = None
    tags: list[str] = Field(default_factory=list)
    attack_technique: Optional[str] = Field(None, description="MITRE ATT&CK id, e.g. 'T1566.002'")
    defense_ref: Optional[str] = Field(None, description="MITRE D3FEND ref, e.g. 'D3-URLA'")
    # i18n: analyzers keep English in title/description/recommendation (source of truth + fallback)
    # and set i18n_key (+ i18n_params for interpolation) so renderers can translate at display time.
    i18n_key: Optional[str] = Field(None, description="Catalog key 'namespace.slug' for translation")
    i18n_params: dict[str, Any] = Field(default_factory=dict, description="Interpolation values")


class SignalContribution(_Model):
    """How much one signal moved the final score — the backbone of explainability."""

    signal: str
    category: Category
    raw_score: float = Field(..., description="0..100 signal strength before weighting")
    weight: float = Field(..., description="Config weight applied to this signal/category")
    contribution: float = Field(..., description="Points this signal added to the final score")
    detail: Optional[str] = None
    finding_ids: list[str] = Field(default_factory=list)


class AuthorshipResult(_Model):
    """Output of the AI-authorship detector. Probabilistic — a signal, never proof."""

    p_ai: float = Field(..., ge=0.0, le=1.0, description="Estimated P(text written by an LLM)")
    confidence: float = Field(..., ge=0.0, le=1.0)
    label: str = Field(..., description="'human', 'ai', or 'uncertain'")
    perplexity: Optional[float] = None
    burstiness: Optional[float] = None
    stylometry: dict[str, Any] = Field(default_factory=dict)
    judge: Optional[dict[str, Any]] = None
    signals: list[dict[str, Any]] = Field(default_factory=list)
    limitations: str = (
        "Probabilistic and evadable. Short texts, machine translation, and human-edited "
        "AI output all reduce reliability. Treat as a signal, not evidence."
    )


class IOC(_Model):
    """A residual indicator of compromise extracted during analysis (for the report/appendix)."""

    type: str = Field(..., description="'url' | 'domain' | 'ip' | 'email' | 'phone' | 'sha256'")
    value: str
    defanged: Optional[str] = None
    reputation: Optional[str] = Field(None, description="'malicious'|'suspicious'|'clean'|'unknown'|'unresolvable'")
    source: Optional[str] = Field(None, description="which analyzer/feed surfaced it")
    detail: Optional[str] = None


class AnalysisResult(_Model):
    """Terminal artifact of the pipeline: verdict + score + the reasons behind them."""

    schema_version: str = SCHEMA_VERSION
    artifact_ref: str = Field(..., description="EmailArtifact.artifact_id")
    source_type: SourceType = SourceType.EMAIL
    created_at: Optional[datetime] = None

    findings: list[Finding] = Field(default_factory=list)
    score: float = Field(0.0, ge=0.0, le=100.0)
    verdict: Verdict = Verdict.BENIGN
    contributions: list[SignalContribution] = Field(default_factory=list)
    authorship: Optional[AuthorshipResult] = None

    summary: Optional[str] = None
    iocs: list[IOC] = Field(default_factory=list, description="Residual indicators for the appendix")
    analyzer_status: dict[str, str] = Field(
        default_factory=dict, description="analyzer -> 'ok'|'skipped'|'degraded:<reason>'|'error:<x>'"
    )
    ml_score: Optional[float] = Field(
        None, description="Optional data-driven score, reported *alongside* the rules score"
    )

    def findings_by_category(self, category: Category) -> list[Finding]:
        cat = category.value if isinstance(category, Category) else category
        return [f for f in self.findings if f.category == cat]

    def top_contributions(self, n: int = 5) -> list[SignalContribution]:
        return sorted(self.contributions, key=lambda c: c.contribution, reverse=True)[:n]
