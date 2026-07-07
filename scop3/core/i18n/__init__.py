"""Runtime ES/EN translation catalog + helpers.

Detection stays language-neutral: analyzers keep English in ``Finding.title/description/
recommendation`` (the source of truth used by the JSON API and tests) and additionally set
``i18n_key`` (+ ``i18n_params`` for interpolation). Renderers translate at *display time* only,
so one analysis can render as ES or EN on demand (``?lang=`` override for free).

Layout:
  - ``chrome.py``  -> ``UI`` (report chrome), ``CONSOLE`` (console strings), and enum display
    maps ``VERDICT`` / ``SEVERITY`` / ``CATEGORY`` — each ``{"es": {...}, "en": {...}}``.
  - ``f_<ns>.py``  -> ``ENTRIES = {"es": {key: {title,description,recommendation}}, "en": {...}}``
    for one analyzer namespace (url/header/scam/…). Aggregated here into ``MESSAGES``.

Every helper is TOTAL: a missing key/lang/field degrades to English, then to the Finding's own
inline English, and never raises.
"""

from __future__ import annotations

from typing import Optional

DEFAULT_LANG = "es"
LANGS = ("es", "en")

_F_MODULES = ("f_url", "f_header", "f_scam", "f_attach", "f_web",
              "f_content", "f_brand", "f_intel", "f_ai")


def _norm(lang: Optional[str]) -> str:
    return lang if lang in LANGS else DEFAULT_LANG


class _Blank(dict):
    """format_map helper: a missing placeholder renders empty, never raises KeyError."""

    def __missing__(self, key):  # noqa: ANN001
        return ""


def _fmt(s: Optional[str], params: Optional[dict]) -> Optional[str]:
    if not s:
        return s
    try:
        return s.format_map(_Blank(params or {}))
    except Exception:  # noqa: BLE001 — a bad catalog string must never break a render
        return s


# --- enum maps + UI/console catalogs (each owned by one file) + finding namespaces ------------
from . import chrome  # noqa: E402 — VERDICT / SEVERITY / CATEGORY enum display maps

try:
    from ._ui import UI as _UI  # report chrome (owned by the reports translator)
except Exception:  # noqa: BLE001
    _UI = {"es": {}, "en": {}}
try:
    from ._console import CONSOLE as _CONSOLE  # console strings (owned by the console translator)
except Exception:  # noqa: BLE001
    _CONSOLE = {"es": {}, "en": {}}

MESSAGES: dict[str, dict] = {"es": {}, "en": {}}
for _name in _F_MODULES:
    try:
        _mod = __import__(f"scop3.core.i18n.{_name}", fromlist=["ENTRIES"])
    except Exception:  # noqa: BLE001 — namespace not present yet -> English fallback
        continue
    _entries = getattr(_mod, "ENTRIES", {}) or {}
    for _lang in LANGS:
        MESSAGES[_lang].update(_entries.get(_lang, {}))


def translate_finding(f, lang: str = DEFAULT_LANG):
    """Return ``(title, description, recommendation)`` for a Finding in ``lang``.

    Falls back per-field to the Finding's own inline English when the catalog lacks it.
    """
    lang = _norm(lang)
    key = getattr(f, "i18n_key", None)
    params = getattr(f, "i18n_params", None) or {}
    if not key:
        return f.title, f.description, f.recommendation
    entry = MESSAGES.get(lang, {}).get(key) or MESSAGES["en"].get(key) or {}
    title = _fmt(entry.get("title"), params) or f.title
    desc = _fmt(entry.get("description"), params) or f.description
    rec = _fmt(entry.get("recommendation"), params) if entry.get("recommendation") else f.recommendation
    return title, desc, rec


def ui(key: str, lang: str = DEFAULT_LANG) -> str:
    lang = _norm(lang)
    return _UI.get(lang, {}).get(key) or _UI.get("en", {}).get(key) or key


def _enum(table: dict, val, lang: str) -> str:
    lang = _norm(lang)
    v = val if isinstance(val, str) else getattr(val, "value", str(val))
    return table.get(lang, {}).get(v) or table.get("en", {}).get(v) or v


def enum_verdict(v, lang: str = DEFAULT_LANG) -> str:
    return _enum(chrome.VERDICT, v, lang)


def enum_sev(s, lang: str = DEFAULT_LANG) -> str:
    return _enum(chrome.SEVERITY, s, lang)


def enum_cat(c, lang: str = DEFAULT_LANG) -> str:
    return _enum(chrome.CATEGORY, c, lang)


def console_strings(lang: str = DEFAULT_LANG) -> dict:
    """Flat dict of console UI strings for ``lang`` (English-backed, so gaps degrade to EN)."""
    lang = _norm(lang)
    out = dict(_CONSOLE.get("en", {}))
    out.update(_CONSOLE.get(lang, {}))
    return out
