"""PDF report rendering (ReportLab), dark HUD theme on the pelud1n palette.

Renders the same content as the HTML report into a portable, branded PDF: executive
summary + score meter, header forensics, URL / attachment findings, AI-authorship signal,
and an all-findings appendix. Falls back to built-in fonts (Helvetica/Courier) so it needs
no bundled font files; if brand TTFs are dropped in ``reporting/fonts/`` they are used.
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    BaseDocTemplate,
    Flowable,
    Frame,
    PageTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)

from scop3.core.config import Config
from scop3.core.models import AnalysisResult, EmailArtifact
from scop3.core.textutils import defang

# ---- palette (pelud1n DEDSEC) ---------------------------------------------
INK = colors.HexColor("#0A0A0B")
INK_900 = colors.HexColor("#0F0F11")
INK_850 = colors.HexColor("#141416")
INK_700 = colors.HexColor("#2D2D32")
BONE = colors.HexColor("#ECE7DB")
BONE_300 = colors.HexColor("#8F897B")
BONE_400 = colors.HexColor("#6C6759")
BLOOD = colors.HexColor("#B5202C")
BLOOD_BRIGHT = colors.HexColor("#D8333F")
TOXIC = colors.HexColor("#7E8A55")
MUSTARD = colors.HexColor("#C49A3C")
RUST = colors.HexColor("#B5532A")
BRUISE = colors.HexColor("#6E5F84")

SEV_COLOR = {"critical": BLOOD_BRIGHT, "high": RUST, "medium": MUSTARD, "low": TOXIC, "info": BRUISE}
VERDICT_COLOR = {"likely_phishing": BLOOD_BRIGHT, "suspicious": MUSTARD, "benign": TOXIC}


def _hx(color) -> str:
    """ReportLab Color -> '#RRGGBB' for inline <font color=...> markup."""
    return "#" + color.hexval()[2:]

_FONT_SANS = "Helvetica"
_FONT_BOLD = "Helvetica-Bold"
_FONT_MONO = "Courier"


def _register_fonts() -> None:
    """Use brand TTFs if present in reporting/fonts, else stick with built-ins."""
    global _FONT_SANS, _FONT_BOLD, _FONT_MONO
    fonts_dir = Path(__file__).parent / "fonts"
    mapping = {
        "Saira": ("Saira-Regular.ttf", "_FONT_SANS"),
        "Saira-Bold": ("Saira-Bold.ttf", "_FONT_BOLD"),
        "JetBrainsMono": ("JetBrainsMono-Regular.ttf", "_FONT_MONO"),
    }
    for name, (fname, _slot) in mapping.items():
        fpath = fonts_dir / fname
        if fpath.is_file():
            try:
                pdfmetrics.registerFont(TTFont(name, str(fpath)))
                globals()[_slot] = name
            except Exception:
                pass


def _styles() -> dict[str, ParagraphStyle]:
    return {
        "h1": ParagraphStyle("h1", fontName=_FONT_BOLD, fontSize=20, textColor=BONE, leading=22),
        "label": ParagraphStyle("label", fontName=_FONT_BOLD, fontSize=7.5, textColor=BONE_300,
                                 leading=10, spaceAfter=2),
        "section": ParagraphStyle("section", fontName=_FONT_BOLD, fontSize=10, textColor=BONE,
                                   leading=13, spaceBefore=10, spaceAfter=4),
        "body": ParagraphStyle("body", fontName=_FONT_SANS, fontSize=9, textColor=BONE, leading=12),
        "muted": ParagraphStyle("muted", fontName=_FONT_SANS, fontSize=8, textColor=BONE_300, leading=11),
        "mono": ParagraphStyle("mono", fontName=_FONT_MONO, fontSize=7.5, textColor=BONE_300, leading=10),
        "fh": ParagraphStyle("fh", fontName=_FONT_BOLD, fontSize=9.5, textColor=BONE, leading=12),
        "ev": ParagraphStyle("ev", fontName=_FONT_MONO, fontSize=7, textColor=BONE_400, leading=9),
        "scope": ParagraphStyle("scope", fontName=_FONT_SANS, fontSize=7.5, textColor=BONE_300, leading=10.5),
    }


class Meter(Flowable):
    """A thin horizontal 0-100 meter."""

    def __init__(self, pct: float, color, width: float = 150, height: float = 7):
        super().__init__()
        self.pct = max(0.0, min(100.0, float(pct)))
        self.color = color
        self.width = width
        self.height = height

    def wrap(self, avail_width: float, avail_height: float):
        return self.width, self.height

    def draw(self) -> None:
        c = self.canv
        c.setFillColor(INK_850)
        c.setStrokeColor(INK_700)
        c.rect(0, 0, self.width, self.height, stroke=1, fill=1)
        c.setFillColor(self.color)
        c.rect(0, 0, self.width * self.pct / 100.0, self.height, stroke=0, fill=1)


def _make_bg(lang: str = "es"):
    from scop3.core.i18n import ui

    def _bg(canvas, doc) -> None:
        canvas.saveState()
        canvas.setFillColor(INK)
        canvas.rect(0, 0, doc.pagesize[0], doc.pagesize[1], stroke=0, fill=1)
        # footer rule + text
        canvas.setStrokeColor(INK_700)
        canvas.line(16 * mm, 14 * mm, doc.pagesize[0] - 16 * mm, 14 * mm)
        canvas.setFont(_FONT_MONO, 7)
        canvas.setFillColor(BONE_400)
        canvas.drawString(16 * mm, 10 * mm, ui("footer_line_pdf", lang))
        canvas.drawRightString(doc.pagesize[0] - 16 * mm, 10 * mm, f"{ui('footer_page', lang)} {doc.page}")
        canvas.restoreState()

    return _bg


def _sev_str(f) -> str:
    return f.severity if isinstance(f.severity, str) else f.severity.value


def _kv_table(rows: list[tuple[str, str]], st: dict) -> Table:
    data = [[Paragraph(k, st["muted"]), Paragraph(v, st["body"])] for k, v in rows]
    t = Table(data, colWidths=[32 * mm, 128 * mm])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), INK_900),
        ("LINEBELOW", (0, 0), (-1, -1), 0.4, INK_850),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ("LEFTPADDING", (0, 0), (-1, -1), 6), ("RIGHTPADDING", (0, 0), (-1, -1), 6),
    ]))
    return t


def _data_table(header: list[str], rows: list[list[str]], st: dict, col_widths=None) -> Table:
    # Escape every cell: values here are attacker-controlled (display text, host, filename)
    # and ReportLab's Paragraph parses mini-HTML markup — unescaped, malformed input would
    # crash doc.build() or inject markup into the report. Matches the HTML report's escaping.
    data = [[Paragraph(_esc(h), st["label"]) for h in header]]
    for r in rows:
        data.append([Paragraph(_esc(x), st["mono"]) for x in r])
    t = Table(data, colWidths=col_widths, repeatRows=1)
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), INK_850),
        ("BACKGROUND", (0, 1), (-1, -1), INK_900),
        ("LINEBELOW", (0, 0), (-1, 0), 0.6, INK_700),
        ("LINEBELOW", (0, 1), (-1, -1), 0.3, INK_850),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ("LEFTPADDING", (0, 0), (-1, -1), 5), ("RIGHTPADDING", (0, 0), (-1, -1), 5),
    ]))
    return t


def _finding_block(f, st: dict, lang: str = "es") -> list:
    from scop3.core.i18n import enum_sev, translate_finding
    s = _sev_str(f)
    color = SEV_COLOR.get(s, BONE_300)
    title, desc, rec = translate_finding(f, lang)
    tech = f' <font color="#6E5F84" size="6">{_esc(f.attack_technique)}</font>' if getattr(f, "attack_technique", None) else ""
    head = Paragraph(f'<font color="{_hx(color)}">[{_esc(enum_sev(s, lang)).upper()}]</font> '
                     f'{_esc(title)} <font color="#6C6759" size="6">{_esc(f.id)}</font>{tech}', st["fh"])
    out = [head, Paragraph(_esc(desc), st["body"])]
    if f.evidence:
        out.append(Paragraph(_esc(_short(f.evidence)), st["ev"]))
    if rec:
        out.append(Paragraph("→ " + _esc(rec), st["muted"]))
    out.append(Spacer(1, 5))
    return out


def _esc(x) -> str:
    return (str(x).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))


def _short(d, limit: int = 400) -> str:
    s = str(d)
    return s if len(s) <= limit else s[:limit] + "…"


def _sec(key: str, lang: str) -> str:
    """PDF section title from a shared UI key: strips the HTML window-bar '▚ ' prefix so the
    PDF keeps its plain, prefix-free section headers while sharing catalog keys with the HTML."""
    from scop3.core.i18n import ui
    return ui(key, lang).lstrip("▚ ").strip()


def render_pdf(
    result: AnalysisResult,
    artifact: EmailArtifact,
    out_path: str | Path,
    config: Optional[Config] = None,
    *,
    title: str = "Scop3 — Forensic Report",
    lang: Optional[str] = None,
) -> Path:
    from scop3.core.i18n import enum_cat, enum_sev, enum_verdict, translate_finding, ui  # noqa: F401
    lang = lang or (getattr(config, "language", None) if config else None) or "es"
    _register_fonts()
    st = _styles()
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    doc = BaseDocTemplate(
        str(out_path), pagesize=A4,
        leftMargin=16 * mm, rightMargin=16 * mm, topMargin=16 * mm, bottomMargin=18 * mm,
        title=title, author="Scop3 / pelud1n",
    )
    frame = Frame(doc.leftMargin, doc.bottomMargin, doc.width, doc.height, id="main")
    doc.addPageTemplates([PageTemplate(id="bg", frames=[frame], onPage=_make_bg(lang))])

    verdict = result.verdict if isinstance(result.verdict, str) else result.verdict.value
    vcolor = VERDICT_COLOR.get(verdict, BONE)
    verdict_name = enum_verdict(verdict, lang)
    n_high = sum(1 for f in result.findings if _sev_str(f) in ("high", "critical"))
    top = result.contributions[0].signal if result.contributions else "none"
    story: list = []

    # -- header + verdict
    story.append(Paragraph("SCOP3", st["h1"]))
    story.append(Paragraph(ui("brand_tagline_pdf", lang), st["muted"]))
    story.append(Spacer(1, 8))
    story.append(Paragraph(ui("verdict", lang).upper(), st["label"]))
    story.append(Paragraph(
        f'<font color="{_hx(vcolor)}"><b>{_esc(verdict_name).upper()}</b></font>'
        f'  —  <b>{result.score:.0f}</b> / 100', st["section"]))
    story.append(Meter(result.score, vcolor, width=doc.width))
    story.append(Spacer(1, 6))
    story.append(Paragraph(_esc(ui("summary_template", lang).format(
        verdict=verdict_name, score=f"{result.score:.0f}", n_high=n_high, top=top)), st["body"]))
    story.append(Spacer(1, 8))

    # -- top factors
    if result.contributions:
        story.append(Paragraph(ui("top_factors", lang).upper(), st["label"]))
        maxc = result.contributions[0].contribution or 1
        rows = []
        for c in result.contributions[:6]:
            rows.append([c.signal, f"{c.contribution:.1f}", ""])
        tbl_rows = []
        for c in result.contributions[:6]:
            bar = Meter(c.contribution / maxc * 100, BLOOD, width=90, height=6)
            tbl_rows.append([Paragraph(_esc(c.signal), st["mono"]), bar,
                             Paragraph(f"{c.contribution:.1f}", st["mono"])])
        t = Table(tbl_rows, colWidths=[40 * mm, 95 * mm, 20 * mm])
        t.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                               ("TOPPADDING", (0, 0), (-1, -1), 2),
                               ("BOTTOMPADDING", (0, 0), (-1, -1), 2)]))
        story.append(t)
        story.append(Spacer(1, 10))

    # -- header forensics
    story.append(Paragraph(_sec("win_header", lang), st["section"]))
    story.append(_kv_table([
        (ui("hdr_from", lang), f"{_esc(artifact.from_name or '')} &lt;{_esc(artifact.from_addr or '—')}&gt;"),
        (ui("hdr_reply_to", lang), _esc(", ".join(artifact.reply_to) or "—")),
        (ui("hdr_return_path", lang), _esc(artifact.return_path or "—")),
        (ui("hdr_subject", lang), _esc(artifact.subject or "—")),
        (ui("hdr_message_id", lang), _esc(artifact.message_id or "—")),
    ], st))
    story.append(Spacer(1, 6))
    ar = artifact.auth_results
    story.append(_data_table(
        [ui("col_mechanism", lang), ui("col_declared_short", lang), ui("col_revalidated_short", lang)],
        [["SPF", ar.declared_spf, ar.verified_spf],
         ["DKIM", ar.declared_dkim, ar.verified_dkim],
         ["DMARC", ar.declared_dmarc, ar.verified_dmarc]],
        st, col_widths=[40 * mm, 60 * mm, 60 * mm]))
    if artifact.received_chain:
        story.append(Spacer(1, 6))
        story.append(_data_table(
            [ui("col_hop_num", lang), ui("col_from_ip", lang), ui("col_by", lang),
             ui("col_delay", lang), ui("col_timestamp", lang)],
            [[h.index, h.from_ip or "—", h.by_host or "—",
              f"{h.delay_seconds:.0f}" if h.delay_seconds is not None else "—",
              str(h.timestamp or "—")] for h in artifact.received_chain],
            st, col_widths=[8 * mm, 32 * mm, 45 * mm, 15 * mm, 60 * mm]))
    story.append(Spacer(1, 4))
    for f in result.findings:
        if (f.category if isinstance(f.category, str) else f.category.value) in ("header", "auth"):
            story.extend(_finding_block(f, st, lang))

    # -- urls
    story.append(Paragraph(_sec("win_url", lang), st["section"]))
    if artifact.urls:
        story.append(_data_table(
            [ui("col_defanged_href", lang), ui("col_displayed_as", lang), ui("col_host", lang)],
            [[defang(u.href), u.display_text or "—", u.host or "—"] for u in artifact.urls],
            st, col_widths=[80 * mm, 50 * mm, 38 * mm]))
    for f in result.findings:
        if (f.category if isinstance(f.category, str) else f.category.value) == "url":
            story.extend(_finding_block(f, st, lang))

    # -- attachments
    if artifact.attachments or any(
        (f.category if isinstance(f.category, str) else f.category.value) == "attachment"
        for f in result.findings
    ):
        story.append(Paragraph(_sec("win_attachments", lang), st["section"]))
        if artifact.attachments:
            story.append(_data_table(
                [ui("col_filename", lang), ui("col_declared_type", lang), ui("col_size", lang), ui("col_sha256", lang)],
                [[at.filename or "—", at.content_type or "—", at.size, (at.sha256 or "—")[:20] + "…"]
                 for at in artifact.attachments],
                st, col_widths=[40 * mm, 55 * mm, 18 * mm, 55 * mm]))
        for f in result.findings:
            if (f.category if isinstance(f.category, str) else f.category.value) == "attachment":
                story.extend(_finding_block(f, st, lang))

    # -- content
    story.append(Paragraph(_sec("win_content", lang), st["section"]))
    cfound = [f for f in result.findings
              if (f.category if isinstance(f.category, str) else f.category.value) == "content"]
    if cfound:
        for f in cfound:
            story.extend(_finding_block(f, st, lang))
    else:
        story.append(Paragraph(ui("no_social_cues", lang), st["muted"]))

    # -- ai authorship
    story.append(Paragraph(_sec("win_ai", lang), st["section"]))
    au = result.authorship
    if au:
        acolor = BLOOD_BRIGHT if au.p_ai >= 0.65 else (MUSTARD if au.p_ai >= 0.35 else TOXIC)
        story.append(Paragraph(
            f'{ui("p_llm_written", lang)} <font color="{_hx(acolor)}"><b>{au.p_ai*100:.0f}%</b></font>'
            f'  ·  {ui("label", lang)} <b>{_esc(au.label)}</b>  ·  {ui("confidence", lang)} {au.confidence:.2f}', st["body"]))
        story.append(Meter(au.p_ai * 100, acolor, width=doc.width))
        story.append(Spacer(1, 4))
        rows = []
        if au.burstiness is not None:
            rows.append((ui("burstiness", lang), f"{au.burstiness:.3f}"))
        if au.perplexity is not None:
            rows.append((ui("perplexity", lang), f"{au.perplexity:.2f}"))
        for k, v in (au.stylometry or {}).items():
            rows.append((str(k), str(v)))
        if rows:
            story.append(_kv_table(rows, st))
        story.append(Paragraph(_esc(au.limitations), st["ev"]))
    else:
        story.append(Paragraph(ui("authorship_unavailable", lang), st["muted"]))

    # -- scam / web / brand / threat-intel (v3 multichannel)
    v3 = [f for f in result.findings
          if (f.category if isinstance(f.category, str) else f.category.value) in ("scam", "web", "brand", "intel")]
    if v3:
        story.append(Paragraph(_sec("win_v3", lang), st["section"]))
        for f in v3:
            story.extend(_finding_block(f, st, lang))

    # -- indicators of compromise
    if result.iocs:
        story.append(Paragraph(_sec("win_iocs", lang), st["section"]))
        story.append(_data_table(
            [ui("col_type", lang), ui("col_indicator", lang), ui("col_reputation", lang), ui("col_source", lang)],
            [[i.type, i.defanged or i.value, i.reputation or "—", i.source or "—"] for i in result.iocs],
            st, col_widths=[20 * mm, 85 * mm, 30 * mm, 25 * mm]))

    # -- appendix
    story.append(Paragraph(_sec("win_appendix", lang), st["section"]))
    if result.findings:
        story.append(_data_table(
            [ui("col_sev", lang), ui("col_id", lang), ui("col_analyzer", lang), ui("col_title", lang)],
            [[_esc(enum_sev(_sev_str(f), lang)).upper(), f.id, f.analyzer, translate_finding(f, lang)[0]]
             for f in result.findings],
            st, col_widths=[18 * mm, 45 * mm, 32 * mm, 65 * mm]))
    story.append(Spacer(1, 10))
    story.append(Paragraph(_esc(ui("scope_pdf", lang)), st["scope"]))

    doc.build(story)
    return out_path
