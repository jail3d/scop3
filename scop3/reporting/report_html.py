"""HTML report rendering (Jinja2), self-contained and on the pelud1n brand.

Autoescaping is ON: email content is untrusted, so every rendered value is HTML-escaped.
The template inlines the design tokens (ink/bone/blood, pixel type, HUD chrome) so a report
is a single portable file — nothing is fetched except optional webfonts, which degrade to
system fallbacks offline.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from jinja2 import Environment, FileSystemLoader, select_autoescape

from scop3.core.config import Config
from scop3.core.i18n import enum_cat, enum_sev, enum_verdict, translate_finding, ui
from scop3.core.models import AnalysisResult, EmailArtifact
from scop3.core.textutils import defang

TEMPLATES_DIR = Path(__file__).parent / "templates"
SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]

# pelud1n "P1" mark (1-bit, on-brand) embedded so reports need no external assets.
BRAND_MARK_SVG = (
    '<svg viewBox="0 0 64 64" width="34" height="34" shape-rendering="crispEdges" '
    'xmlns="http://www.w3.org/2000/svg" aria-label="pelud1n mark">'
    '<rect x="0.5" y="0.5" width="63" height="63" fill="#0A0A0B" stroke="#B5202C"/>'
    '<g fill="none" stroke="#B5202C" stroke-width="2">'
    '<path d="M5 13 V5 H13 M51 5 H59 V13 M59 51 V59 H51 M13 59 H5 V51"/></g>'
    '<g fill="#ECE7DB"><rect x="10" y="18" width="16" height="4"/><rect x="10" y="18" width="4" height="24"/>'
    '<rect x="22" y="22" width="4" height="8"/><rect x="10" y="30" width="16" height="4"/></g>'
    '<g fill="#B5202C"><rect x="42" y="18" width="4" height="28"/><rect x="38" y="18" width="8" height="4"/>'
    '<rect x="38" y="42" width="12" height="4"/></g>'
    '<rect x="56" y="18" width="8" height="28" fill="#ECE7DB"/></svg>'
)


def _env() -> Environment:
    env = Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=select_autoescape(["html", "j2", "xml"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters["defang"] = lambda s: defang(s or "")
    env.filters["pct"] = lambda x: f"{float(x):.0f}"
    return env


def _sev_of(obj) -> str:
    s = obj.severity
    return s if isinstance(s, str) else s.value


def build_context(result: AnalysisResult, artifact: EmailArtifact, config: Optional[Config] = None,
                  lang: Optional[str] = None) -> dict:
    lang = lang or (getattr(config, "language", None) if config else None) or "es"
    findings = list(result.findings)
    by_cat: dict[str, list] = {}
    for f in findings:
        cat = f.category if isinstance(f.category, str) else f.category.value
        by_cat.setdefault(cat, []).append(f)
    for cat in by_cat:
        by_cat[cat].sort(key=lambda f: SEVERITY_ORDER.index(_sev_of(f)))

    sev_counts = {s: sum(1 for f in findings if _sev_of(f) == s) for s in SEVERITY_ORDER}
    generated = (result.created_at or datetime.now(timezone.utc))
    verdict = result.verdict if isinstance(result.verdict, str) else result.verdict.value

    return {
        "r": result,
        "a": artifact,
        "cfg": config,
        "verdict": verdict,
        "findings": findings,
        "by_cat": by_cat,
        "sev_counts": sev_counts,
        "sev_order": SEVERITY_ORDER,
        "brand_mark": BRAND_MARK_SVG,
        "generated": generated.strftime("%Y-%m-%d %H:%M UTC"),
        "authorship": result.authorship,
        # i18n: language + translation helpers the template can call (English fallback built in).
        "lang": lang,
        "t": lambda k: ui(k, lang),
        "tf": lambda f: translate_finding(f, lang),
        "verdict_name": enum_verdict(verdict, lang),
        "sev_name": lambda s: enum_sev(s, lang),
        "cat_name": lambda c: enum_cat(c, lang),
    }


def render_html(
    result: AnalysisResult,
    artifact: EmailArtifact,
    config: Optional[Config] = None,
    *,
    title: str = "Scop3 — Forensic Report",
    lang: Optional[str] = None,
) -> str:
    env = _env()
    tmpl = env.get_template("report.html.j2")
    ctx = build_context(result, artifact, config, lang=lang)
    ctx["title"] = title
    return tmpl.render(**ctx)


def write_html(
    result: AnalysisResult,
    artifact: EmailArtifact,
    out_path: str | Path,
    config: Optional[Config] = None,
    *,
    title: str = "Scop3 — Forensic Report",
    lang: Optional[str] = None,
) -> Path:
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(render_html(result, artifact, config, title=title, lang=lang), encoding="utf-8")
    return out_path
