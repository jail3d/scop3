<div align="center">

<img src="docs/img/scop3-glitch.gif" alt="Scop3 - phishing detection engine" width="760" />

# Scop3

**Explainable, multichannel anti-fraud verifier.**
Email · chat/social screenshots (OCR) · web · URLs: static, passive, **offline-first**.

[![python](https://img.shields.io/badge/python-3.10%2B-ECE7DB?labelColor=0A0A0B)](#)
[![analysis](https://img.shields.io/badge/analysis-static%20%2F%20passive-7E8A55?labelColor=0A0A0B)](#scope--responsible-use)
[![offline](https://img.shields.io/badge/offline--first-no%20keys%20required-C49A3C?labelColor=0A0A0B)](#offline-first-the-free-stack)
[![tests](https://img.shields.io/badge/tests-passing-B5202C?labelColor=0A0A0B)](#quickstart)
[![license](https://img.shields.io/badge/license-MIT-6E5F84?labelColor=0A0A0B)](LICENSE)

</div>

Scop3 takes a suspicious **email, a screenshot of a WhatsApp/SMS/Telegram chat or social DM, a web page, or a bare URL**, takes it apart, and returns an **explainable verdict**: header forensics, URL and attachment analysis, a bilingual (ES/EN) scam-pattern engine, official-domain/brand verification, live web checks, threat-intel reputation, and (the novel part) a detector for whether text was **written by an LLM**. Every finding is mapped to **MITRE ATT&CK / D3FEND**, and it ships an API, a **navigable web console**, and branded PDF/HTML reports.

It runs the way a **purple-team / detection-engineering** person thinks: understand the attack well enough to *detect* it, and it works for anyone who downloads it: **no account, no keys, no network required** to get a verdict.

<div align="center">
<img src="docs/img/console.png" alt="Scop3 console" width="860" />
</div>

---

## Scope & responsible use

- **100% static / passive.** No macros, payloads or JavaScript are executed; no forms submitted; no credentials sent.
- **Offline-first.** Reputation comes from a local database seeded from free feeds; it works with **zero keys and zero network**.
- **Live checks are opt-in and safe.** DNS/RDAP/CT/TLS and page fetches are OFF by default; when enabled they are HEAD/GET-only, size-capped, never execute content, and **refuse to touch internal/private addresses** (SSRF-guarded per redirect hop).
- **Structure > liveness.** A feed being down or an IOC unresolvable **never lowers** risk; it is reported as `unknown`/`unresolvable`, never `clean`.
- The **AI-authorship signal is probabilistic and evadable:** a signal, never proof.
- Analyze only content you received, mailboxes you manage with permission, or public research corpora.

---

## Channels & features

| Channel | What Scop3 does | Highlights |
| --- | --- | --- |
| **Email** (`.eml`/`.msg`) | Received-chain forensics, independent SPF/DKIM/DMARC, URL & static attachment analysis, pretext, AI-authorship | `HEADER_DISPLAY_NAME_BRAND_SPOOF`, `ATTACH_MACRO_AUTOEXEC` |
| **Chat / social** (screenshot) | **Intelligent OCR ingest** (EasyOCR/Tesseract): dark-mode aware, **QR-code decoding** (quishing), reading-order + **sender attribution**, confidence carried into the score, fuzzy-corrects mangled URLs → full pipeline. Bilingual **scam-pattern engine** tuned for Spain | `SCAM_PARCEL_SMISHING`, `SCAM_FAMILY_IN_DISTRESS`, `SCAM_QR_URL`, `OCR_LOW_CONFIDENCE` |
| **Web / URL** | Official-domain **brand verification** + typosquat/homoglyph generation; opt-in live **DNS · RDAP domain age · TLS/CT · safe page structure** | `BRAND_IMPERSONATION`, `BRAND_TYPOSQUAT`, `WEB_CREDENTIAL_FORM`, `WEB_DOMAIN_YOUNG` |
| **Threat intel** (all channels) | Offline-first reputation from free feeds in local SQLite; optional keyed APIs | `INTEL_MALICIOUS_DOMAIN`, `INTEL_MALICIOUS_URL` |
| **AI authorship** | Ensemble of burstiness + stylometry (+ optional GPT-2 perplexity, LLM-judge) | `AI_AUTHORSHIP_LIKELY` |

Any channel normalises to the **same artifact**, so every analyzer runs over a screenshot exactly as it does over an email. Everything heavy (OCR engines, torch, oletools, dnspython, tldextract) is an **optional extra:** the full pipeline runs on the base install and **degrades gracefully**, recording in `analyzer_status` what was skipped.

<div align="center">
<img src="docs/img/report_chat.png" alt="Scop3 multichannel report (chat scam)" width="720" />
<br><sub>A branded report for an OCR'd Correos smishing screenshot: brand impersonation, scam pattern, and defanged IOCs.</sub>
</div>

---

## Offline-first: the free stack

On first run (or `scop3 feeds update`) Scop3 syncs **free, no-key** feeds into a local SQLite database; lookups are then instant, offline and unlimited. It ships with an embedded snapshot so it works *before* the first sync. Keyed APIs are **optional and OFF by default**.

| Source | Provides | Key? |
| --- | --- | --- |
| OpenPhish · Phishing.Database · phishunt · PhishStats | phishing URLs/domains | **No** |
| Tranco | legitimate-domain allowlist | **No** |
| RDAP · crt.sh · DNS · ip-api/freeipapi/ipwho.is | domain age · CT logs · resolution · geo-IP | **No** |
| URLhaus/ThreatFox · VirusTotal · Safe Browsing · AbuseIPDB | extra enrichment | Yes (free), **opt-in** |

Without any key, Scop3 already catches the vast majority; free keys only **raise the ceiling**.

---

## Assistant: optional local-LLM phishing analyst

An optional conversational analyst that runs **locally via Ollama** and reasons over Scop3's own tools. It is **OFF by default**, permission-gated from the UI, and needs no cloud and no API key.

- **Tool-using agent:** calls `analyze_content`, `lookup_reputation`, `check_brand`, `generate_typosquats`, and (only if you grant it) `geoip`, `fetch_page`, `web_search`; shows a live trace of every call.
- **Vision:** a multimodal model (e.g. `llama3.2-vision`) reads the screenshot directly, on top of OCR.
- **Live cross-checking:** keyless web search (SearXNG / DuckDuckGo) + safe page fetch, all through the same SSRF-guarded egress.
- **Memory + sessions:** persistent chat, revisitable sessions, and files you attach are analyzed and remembered.
- **Configurable permissions:** a Settings panel toggles every capability; network tools also require a master **Allow network**. **Secrets are read only from environment variables, never set in the UI.**
- **Specialised for phishing:** ships an Ollama Modelfile (`docs/scop3-phish.Modelfile`) that packages a phishing-analyst system prompt + rubric: `ollama create scop3-phish -f docs/scop3-phish.Modelfile`.

Dev/tests need no model: a `mock` backend exercises the whole flow. See [`docs/assistant.md`](docs/assistant.md).

<div align="center">
<img src="docs/img/assistant.png" alt="Scop3 assistant" width="460" />
<img src="docs/img/settings.png" alt="Scop3 assistant permissions" width="460" />
</div>

## Architecture

```
scop3/
├── core/        parser (.eml/.msg), models (universal MessageArtifact), config, domains/text utils, iocs
├── ingest/      ocr_ingest.py  (screenshot → artifact: preprocess, OCR, fuzzy URL correction)
├── analyzers/   header · url · attachment · content_nlp · ai_authorship
│                scam_patterns · platform_verify · web_live · threat_intel   (v3 multichannel)
├── intel/       threat_intel.py  (offline-first SQLite feeds + optional keyed APIs)
├── llm/         judge.py · client.py · tools.py · websearch.py · sessions.py · assistant.py
│                (optional local-LLM phishing analyst: tool-use, vision, memory, permissions)
├── scoring/     risk_engine.py   (noisy-OR score + explainable attribution)
├── reporting/   report_html · report_pdf · templates/ (branded HUD + navigable console)
├── api/         app.py           (FastAPI: /analyze, /scan/url, /scan/image, /feeds/*, console at /)
├── eval/        benchmark · metrics · synth
├── pipeline.py  orchestration (parse/ingest → analyzers → score → IOCs)
└── cli.py       scop3 scan <file|url|screenshot> · scop3 feeds update · scop3 serve
data/            official_domains.yaml · feeds_snapshot.jsonl  (shipped datasets)
```

**Pipeline:** `email / screenshot / url → normalise → MessageArtifact → [analyzers] → Findings (+MITRE) → risk engine → verdict + IOCs → report / API`.

---

## Results (email detection)

Measured on a **seeded synthetic demo set** (`n = 80`, built with deliberate overlap). Illustrative: the harness is designed to run against public corpora (see [Datasets](#datasets)). Reproduce: `python -m scop3.eval.benchmark --synthesize`.

| metric | value |
| --- | --- |
| ROC-AUC | **0.986** |
| precision | 1.000 |
| recall | 0.675 |
| F1 | 0.806 |

<div align="center">
<img src="docs/img/roc.svg" alt="ROC curve" width="270" />
<img src="docs/img/confusion.svg" alt="Confusion matrix" width="270" />
<img src="docs/img/contribution.svg" alt="Mean signal contribution" width="330" />
</div>

Discrimination is strong (AUC 0.986); recall at the default threshold is 0.675; the misses are subtle, no-tell compromised-account phish. In detection you tune the threshold to the cost of the two errors, so the harness reports the full ROC.

---

## Quickstart

```bash
git clone https://github.com/jail3d/scop3 && cd scop3
python -m venv .venv && . .venv/Scripts/activate       # .venv/bin/activate on Linux/macOS
pip install -e ".[dev]"                                 # base install: full pipeline, no heavy deps

scop3 scan samples/mail.eml --html report.html --pdf report.pdf   # email
scop3 scan "paypal.com.secure-verify-desk.com/login"              # a URL
scop3 scan chat.png                                               # a screenshot (needs the ocr extra)
scop3 feeds update                                               # sync free threat-intel feeds (no keys)
scop3 serve                                                      # web console + API at http://127.0.0.1:8000
```

Optional capabilities (install only what you need):

```bash
pip install -e '.[ocr]'          # screenshot OCR (EasyOCR + OpenCV + Tesseract)
pip install -e '.[web]'          # live DNS / RDAP checks (dnspython)
pip install -e '.[headers]'      # independent SPF/DKIM/DMARC (pyspf, dkimpy)
pip install -e '.[urls]'         # tldextract, whois, confusable-homoglyphs, Levenshtein, bs4
pip install -e '.[attachments]'  # oletools (olevba), python-magic
pip install -e '.[ai]'           # transformers + torch (GPT-2 perplexity) + scikit-learn
pip install -e '.[all]'          # everything
```

Secrets are read **only** from environment variables (never `config.yaml`): `VIRUSTOTAL_API_KEY`, `URLHAUS_AUTH_KEY`, `ABUSEIPDB_API_KEY`, `OPENAI_API_KEY`. See [`.env.example`](.env.example). Packaging for non-technical users (PyInstaller single binary / Docker) is on the roadmap.

---

## Datasets

Bring your own corpora (`data/` and `eval/datasets/` are git-ignored except the shipped `official_domains.yaml` + snapshot). Verify each corpus's license and availability first. See [`eval/datasets/README.md`](eval/datasets/README.md).

- **Phishing:** Nazario · PhishTank · SpamAssassin spam. **Ham:** SpamAssassin ham · Enron.
- **Human vs AI:** HC3 (calibrate on generic text, **not** by generating phishing).
- **Live feeds:** OpenPhish, Phishing.Database, phishunt, PhishStats, Tranco (synced by `scop3 feeds update`).

---

## Limitations & future work

- Live social-profile scraping is deliberately **not** attempted (paid/anti-bot/ToS); Scop3 verifies the **link** and OCRs the **screenshot** instead: honest, free, and it works.
- The AI-authorship signal is probabilistic; static analysis is blind to no-tell phish (clean auth, no macro, natural prose).
- Shipped datasets resolve relative to the repo root (fine for source/Docker); a PyPI wheel would need them packaged.
- Roadmap: browser extension + Telegram bot (one-click verify) · exportable **Sigma** rules · plain-language "why this is fraud" mode · MITRE ATT&CK coverage panel.

---

<div align="center">
<sub>Built by <b>pelud1n</b> · red team / purple team · <a href="https://github.com/jail3d">github.com/jail3d</a> · MIT</sub>
</div>
