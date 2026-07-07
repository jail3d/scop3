"""Scop3 command-line interface.

    scop3 scan mail.eml            # universal: .eml/.msg, screenshot, or a URL
    scop3 scan chat.png --html r.html
    scop3 scan https://suspicious.example/login
    scop3 analyze mail.eml --pdf report.pdf     # email-specific alias
    scop3 feeds update            # sync free threat-intel feeds into local SQLite
    scop3 feeds status
    scop3 serve --port 8000       # navigable web console + API
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from scop3.core.config import load_config
from scop3.core.logging import configure_logging, get_logger

log = get_logger("cli")

_SEV_ICON = {"critical": "✖", "high": "▲", "medium": "◆", "low": "•", "info": "·"}
_IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".webp", ".bmp", ".tif", ".tiff", ".gif"}


def _route(target: str, config):
    """Turn a path or URL into an artifact, picking the right ingest for the channel."""
    from scop3.core.models import SourceType
    from scop3.core.parser import parse_file
    from scop3.ingest.ocr_ingest import ingest_image, ingest_text, ingest_url

    p = Path(target)
    if p.is_file():
        ext = p.suffix.lower()
        if ext in _IMAGE_EXTS:
            return ingest_image(p, SourceType.CHAT, config)
        if ext == ".txt":
            return ingest_text(p.read_text(encoding="utf-8", errors="replace"), SourceType.CHAT)
        return parse_file(p)  # .eml/.msg (and anything else RFC822-ish)
    return ingest_url(target)  # not a file on disk -> treat as a URL


def _emit(artifact, result, args) -> int:
    from scop3.reporting.report_html import write_html

    verdict = result.verdict if isinstance(result.verdict, str) else result.verdict.value
    print()
    print(f"  SCOP3  ·  [{result.source_type}]  {artifact.source_path or artifact.artifact_id}")
    print(f"  verdict : {verdict.replace('_', ' ').upper()}   score {result.score:.0f}/100")
    print(f"  {result.summary}")
    if result.authorship:
        au = result.authorship
        print(f"  ai-authorship: P(LLM)={au.p_ai*100:.0f}%  label={au.label}")
    print()
    print("  top contributing factors:")
    for c in result.top_contributions(6):
        print(f"    {c.signal:14s} {c.contribution:5.1f}   ({c.detail})")
    print()
    sev_order = ["critical", "high", "medium", "low", "info"]
    shown = [f for f in sorted(result.findings, key=lambda f: sev_order.index(
        f.severity if isinstance(f.severity, str) else f.severity.value))
        if (f.severity if isinstance(f.severity, str) else f.severity.value) != "info"]
    print(f"  findings ({len(result.findings)} total, showing non-info):")
    for f in shown:
        s = f.severity if isinstance(f.severity, str) else f.severity.value
        tech = f"  [{f.attack_technique}]" if f.attack_technique else ""
        print(f"    {_SEV_ICON.get(s, '?')} [{s:8s}] {f.id:30s} {f.title}{tech}")
    if not shown:
        print("    (none above info)")
    if result.iocs:
        print(f"\n  indicators ({len(result.iocs)}):")
        for i in result.iocs[:12]:
            rep = f"  <{i.reputation}>" if i.reputation and i.reputation != "unknown" else ""
            print(f"    {i.type:7s} {i.defanged or i.value}{rep}")
    print()

    if args.json:
        Path(args.json).write_text(result.model_dump_json(indent=2), encoding="utf-8")
        print(f"  wrote JSON  -> {args.json}")
    if args.html:
        write_html(result, artifact, args.html, load_config(args.config) if args.config else load_config())
        print(f"  wrote HTML  -> {args.html}")
    if args.pdf:
        from scop3.reporting.report_pdf import render_pdf
        render_pdf(result, artifact, args.pdf, load_config(args.config) if args.config else load_config())
        print(f"  wrote PDF   -> {args.pdf}")
    if args.json or args.html or args.pdf:
        print()
    return 0


def _cmd_scan(args: argparse.Namespace) -> int:
    from scop3.pipeline import analyze_artifact

    config = load_config(args.config) if args.config else load_config()
    try:
        artifact = _route(args.target, config)
    except RuntimeError as exc:  # e.g. no OCR engine for an image
        log.error("%s", exc)
        return 3
    result = analyze_artifact(artifact, config)
    return _emit(artifact, result, args)


def _cmd_analyze(args: argparse.Namespace) -> int:
    from scop3.pipeline import analyze_file

    config = load_config(args.config) if args.config else load_config()
    path = Path(args.email)
    if not path.is_file():
        log.error("no such file: %s", path)
        return 2
    artifact, result = analyze_file(path, config)
    return _emit(artifact, result, args)


def _cmd_feeds(args: argparse.Namespace) -> int:
    from scop3.intel.threat_intel import ThreatIntelStore

    config = load_config(args.config) if args.config else load_config()
    store = ThreatIntelStore(config)
    try:
        if args.action == "status":
            s = store.stats()
            print(f"\n  intel db : {s['db_path']}")
            print(f"  total    : {s['total']} indicators  {s['by_kind']}")
            print(f"  last sync: {s['last_sync'] or 'never (using embedded snapshot)'}\n")
        elif args.action == "update":
            print("  syncing free, no-key feeds (network)…")
            for feed, n in store.sync().items():
                print(f"    {feed:20s} {n}")
            print()
    finally:
        store.close()
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn
    uvicorn.run("scop3.api.app:app", host=args.host, port=args.port, reload=args.reload)
    return 0


def _add_output_flags(p: argparse.ArgumentParser) -> None:
    p.add_argument("--config", help="path to config.yaml")
    p.add_argument("--json", help="write AnalysisResult JSON here")
    p.add_argument("--html", help="write HTML report here")
    p.add_argument("--pdf", help="write PDF report here")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="scop3", description="Explainable anti-fraud verifier (static, passive, offline-first).")
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="analyze a .eml/.msg, a screenshot, or a URL")
    s.add_argument("target", help="path to .eml/.msg/.png/.jpg/.txt, or a URL")
    _add_output_flags(s)
    s.set_defaults(func=_cmd_scan)

    a = sub.add_parser("analyze", help="analyze a .eml/.msg file (email-specific)")
    a.add_argument("email", help="path to .eml or .msg")
    _add_output_flags(a)
    a.set_defaults(func=_cmd_analyze)

    fe = sub.add_parser("feeds", help="manage the local threat-intel feeds")
    fe.add_argument("action", choices=["status", "update"])
    fe.add_argument("--config", help="path to config.yaml")
    fe.set_defaults(func=_cmd_feeds)

    sv = sub.add_parser("serve", help="run the web console + API")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8000)
    sv.add_argument("--reload", action="store_true")
    sv.set_defaults(func=_cmd_serve)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    configure_logging("DEBUG" if args.verbose else "INFO")
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
