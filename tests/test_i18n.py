"""i18n catalog: total helpers (never raise), English fallback, and finding translation."""

from __future__ import annotations

from scop3.core import i18n
from scop3.core.models import Category, Finding, Severity


def _finding(**over):
    base = dict(id="X", analyzer="t", category=Category.URL, severity=Severity.HIGH,
                title="Punycode host", description="Host evil.com uses punycode.",
                recommendation="Do not click.")
    base.update(over)
    return Finding(**base)


def test_enum_maps_es_en():
    assert i18n.enum_verdict("likely_phishing", "es") == "Probable phishing"
    assert i18n.enum_verdict("likely_phishing", "en") == "Likely phishing"
    assert i18n.enum_sev("high", "es") == "Alto"
    assert i18n.enum_cat("brand", "es") == "Marca"
    # unknown value / bad lang degrade gracefully, never raise
    assert i18n.enum_verdict("mystery", "es") == "mystery"
    assert i18n.enum_sev("high", "zz") == "Alto"  # bad lang -> default (es)


def test_ui_and_console_fallback():
    assert i18n.ui("totally_missing_key", "es") == "totally_missing_key"  # key fallback, no raise
    strings = i18n.console_strings("es")
    assert isinstance(strings, dict)


def test_translate_finding_without_key_returns_english():
    f = _finding()  # no i18n_key
    assert i18n.translate_finding(f, "es") == (f.title, f.description, f.recommendation)


def test_translate_finding_missing_key_falls_back_to_object_english():
    f = _finding(i18n_key="url.does_not_exist")
    title, desc, rec = i18n.translate_finding(f, "es")
    assert (title, desc, rec) == (f.title, f.description, f.recommendation)


def test_translate_finding_interpolation_never_raises():
    # A catalog string may reference a param the finding didn't supply -> renders blank, no KeyError.
    f = _finding(i18n_key="url.brand_in_subdomain", i18n_params={})
    title, desc, rec = i18n.translate_finding(f, "es")
    assert isinstance(title, str) and isinstance(desc, str)


def test_real_catalog_translates_a_known_finding():
    # url namespace was populated by the i18n workstream; a punycode finding should differ es vs en.
    f = _finding(i18n_key="url.punycode_host", i18n_params={"host": "xn--pypal-4ve.com"})
    es_title, _, _ = i18n.translate_finding(f, "es")
    en_title, _, _ = i18n.translate_finding(f, "en")
    assert es_title and en_title  # both resolve to non-empty strings
