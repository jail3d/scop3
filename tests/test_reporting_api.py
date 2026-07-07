"""Reporting + API tests: reports render safely, endpoints behave."""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from scop3.core.config import load_config
from scop3.pipeline import analyze_file
from scop3.reporting.report_html import render_html
from scop3.reporting.report_pdf import render_pdf

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(scope="module")
def analyzed():
    cfg = load_config()
    art, res = analyze_file(FIXTURES / "spoofed_paypal.eml", cfg)
    return art, res, cfg


def test_html_report_renders_all_sections(analyzed):
    art, res, cfg = analyzed
    html = render_html(res, art, cfg, lang="en")  # English keeps the canonical chrome
    assert 'lang="en"' in html
    for section in ("EXECUTIVE SUMMARY", "HEADER FORENSICS", "URL ANALYSIS", "AI AUTHORSHIP"):
        assert section in html
    assert "likely phishing" in html.lower()


def test_html_report_spanish_default(analyzed):
    art, res, cfg = analyzed
    html = render_html(res, art, cfg)  # config default language is Spanish
    assert 'lang="es"' in html
    for section in ("RESUMEN EJECUTIVO", "FORENSE DE CABECERAS", "ANÁLISIS DE URL"):
        assert section in html
    assert "probable phishing" in html.lower()  # enum_verdict('likely_phishing','es')


def test_html_report_defangs_and_escapes(analyzed):
    art, res, cfg = analyzed
    html = render_html(res, art, cfg)
    assert "hxxps://" in html               # urls are defanged in the report
    assert "<script>" not in html.lower()   # untrusted content never injects a script


def test_pdf_report_is_valid_pdf(analyzed):
    art, res, cfg = analyzed
    with tempfile.TemporaryDirectory() as d:
        out = Path(d) / "r.pdf"
        render_pdf(res, art, out, cfg)
        data = out.read_bytes()
        assert data[:4] == b"%PDF" and len(data) > 2000


def test_api_analyze_and_report():
    pytest.importorskip("httpx")
    from fastapi.testclient import TestClient

    from scop3.api.app import app

    client = TestClient(app)
    assert client.get("/healthz").json()["status"] == "ok"
    with open(FIXTURES / "spoofed_paypal.eml", "rb") as fh:
        r = client.post("/analyze", files={"file": ("m.eml", fh, "message/rfc822")})
    assert r.status_code == 200
    body = r.json()
    aid = body["id"]
    assert body["result"]["verdict"] == "likely_phishing"
    assert client.get(f"/report/{aid}", params={"format": "html"}).status_code == 200
    pdf = client.get(f"/report/{aid}", params={"format": "pdf"})
    assert pdf.status_code == 200 and pdf.content[:4] == b"%PDF"
    assert client.get("/report/nope").status_code == 404
    assert client.post("/analyze", files={"file": ("x.eml", b"", "message/rfc822")}).status_code == 400
