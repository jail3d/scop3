# Scop3 assistant — optional local‑LLM phishing analyst

An optional conversational analyst that reasons over Scop3's tools (analysis, threat‑intel, brand
checks, and — if you allow it — live web search/fetch and screenshot **vision**), keeps a persistent
chat with memory, and works on files you attach. It runs **locally via Ollama**, is **OFF by
default**, and every capability is permission‑gated from the **Settings** panel. Secrets (API keys)
are read only from environment variables — never set in the UI.

## 1. Install a local model (free, no training)

```bash
# a capable base model
ollama pull llama3.1
# package it as a phishing-specialised model (system prompt + rubric)
ollama create scop3-phish -f docs/scop3-phish.Modelfile

# optional: screenshot vision
ollama pull llama3.2-vision
```

## 2. Enable it in Scop3

Start the console (`scop3 serve` → http://127.0.0.1:8000) and open **Settings**:

- `enable_assistant` = on
- `backend` = `ollama`, `model` = `scop3-phish`
- For screenshots: `allow_vision` = on, `vision_model` = `llama3.2-vision`
- For live cross‑checking: `allow_network` = on, then `allow_web_search` / `allow_web_fetch`, and add
  `web_search` / `fetch_page` to **allowed_tools**. (Network tools also require the master
  `allow_network`.)
- Optional self‑hosted search: `web_search_provider` = `searxng`, `searxng_url` = your instance.

Settings are saved to `data/scop3_settings.json` (git‑ignored) and applied at runtime — no restart.

## 3. Use it

Open **Assistant** → *New* session → attach a `.eml`/screenshot/text (it's analyzed and remembered)
→ ask e.g. *"is this safe?"*. The assistant streams its reasoning, shows a collapsible trace of every
tool call, and ends with a verdict + reasons + a safe next step. Sessions persist in
`data/scop3_sessions.sqlite` (git‑ignored) and can be revisited.

## 4. Development / tests (no Ollama or GPU)

Set `backend` = `mock` to exercise the whole flow (agent loop, tools, sessions, streaming, permission
gating) with a scripted fake model. The test suite (`tests/test_assistant.py`) runs entirely on the
base install this way.

## Safety

- Everything OFF by default; a fresh install's assistant does nothing.
- Each tool is gated by a permission the model cannot bypass — it is only shown tools it may call.
- All web egress goes through Scop3's SSRF‑safe fetch (per‑hop private‑IP guard, size cap, no JS).
- The system prompt forbids drafting phishing and treats fetched content as hostile.
- The assistant is a signal, not proof — always verify important decisions independently.
