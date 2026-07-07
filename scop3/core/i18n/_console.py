"""Console UI strings: nav, section headings, help text, buttons, placeholders, JS labels.
``CONSOLE = {"es": {key: str}, "en": {key: str}}``. Owned by the console translator.
Gaps degrade to English, then to the key itself — so partial coverage is safe.

English is the source of truth; Spanish mirrors the meaning in natural es-ES. Technical tokens
(scop3[headers], allow_network, DNS, RDAP, crt.sh, TLS, MITRE ATT&CK/D3FEND ids, command literals,
file/id fragments) are kept verbatim in both languages.
"""

CONSOLE = {
    "en": {
        # --- document / brand ---
        "doc_title": "Scop3 — anti-fraud console",
        "brand_sub": "anti-fraud console",

        # --- boot intro overlay ---
        "boot_tagline": "static · passive · offline-first anti-fraud",
        "skip_intro": "skip ▸",

        # --- window title bars (per section) ---
        "win_email": "▚ EMAIL.FORENSICS",
        "win_ocr": "▚ SCREENSHOT.OCR",
        "win_url": "▚ URL.WEB",
        "win_assistant": "▚ ASSISTANT.LLM",
        "win_feeds": "▚ THREAT.FEEDS",
        "win_settings": "▚ SETTINGS.CFG",
        "win_about": "▚ ABOUT.SCOPE",

        # --- nav ---
        "nav_email": "Email",
        "nav_ocr": "Screenshot",
        "nav_url": "URL / Web",
        "nav_assistant": "Assistant",
        "nav_feeds": "Threat feeds",
        "nav_settings": "Settings",
        "nav_about": "About",
        "nav_foot": "static · passive · offline-first<br>a signal, not proof",

        # --- email section ---
        "email_h2": "Email forensics",
        "email_lead": "Drop a suspicious <code>.eml</code> / <code>.msg</code>. Header forensics, URL &amp; attachment analysis, pretext detection, and AI-authorship — all static.",
        "email_drop_lbl": "Drop .eml / .msg",
        "email_drop_hint": "or click to choose — nothing is executed",
        "email_analyze": "Analyze",

        # --- ocr section ---
        "ocr_h2": "Screenshot / OCR",
        "ocr_lead": "Drop a screenshot of a WhatsApp/SMS/Telegram chat, a DM, or a social profile. Scop3 OCRs it and runs the same scam, URL, brand and threat-intel checks. OCR engines are optional — if none is installed you'll get a clear note.",
        "ocr_drop_lbl": "Drop a screenshot (PNG/JPG)",
        "ocr_drop_hint": "chat · DM · web · social profile",
        "ocr_analyze": "Analyze",

        # --- url section ---
        "url_h2": "URL / Web",
        "url_lead": "Paste a link. Scop3 verifies the domain against official platforms, checks for typosquatting/homoglyphs, and (if you enable live checks) inspects DNS/RDAP age, TLS/CT and the page structure — without ever executing it.",
        "url_placeholder": "https://…  or  paypal.com.secure-verify-desk.com/login",
        "url_scan": "Scan",

        # --- assistant section ---
        "asst_h2": "Assistant",
        "asst_lead": "An optional local‑LLM phishing analyst. It uses Scop3's tools (analyze, reputation, brand, and — if you allow it — live web search/fetch and vision), remembers the conversation, and works on files you attach. Everything is OFF until you enable it in <b>Settings</b>. Nothing leaves your machine unless you grant network permission.",
        "asst_badge_checking": "checking…",
        "asst_new": "New",
        "asst_del": "Delete",
        "asst_log_empty": "Enable the assistant in Settings, then start a session.",
        "asst_attach_lbl": "Attach a file to this session",
        "asst_attach_hint": ".eml · screenshot · text — analyzed and remembered",
        "asst_input_placeholder": "Ask about a message, a link, or an attached file…",
        "asst_send": "Send",

        # --- feeds section ---
        "feeds_h2": "Threat feeds",
        "feeds_lead": "Offline-first: reputation comes from a local SQLite database seeded from free, no-key feeds. It works with zero keys and zero network; syncing just raises the ceiling.",
        "feeds_win_bar": "▚ LOCAL INTEL DB",
        "feeds_sync": "Sync free feeds",
        "feeds_sync_note": "no keys required · may take a moment",

        # --- about section ---
        "about_h2": "About &amp; scope",
        "about_scope": "<b>Scope &amp; responsible use.</b> Scop3 performs 100% static, passive analysis. No macros, payloads or JavaScript are executed; no forms are submitted; no credentials are sent. Live web/RDAP/CT checks are OFF by default and never fetch internal addresses. Reputation is offline-first (local feeds); keyed APIs are optional. The AI-authorship signal is probabilistic and evadable — a signal, never proof. Analyze only content you received or manage with permission.",
        "about_coverage": "Coverage",
        "cov_email_t": "Email",
        "cov_email_d": "headers, SPF/DKIM/DMARC, URLs, attachments, pretext, AI authorship",
        "cov_chat_t": "Chat / Social",
        "cov_chat_d": "OCR ingest → scam-pattern library (ES+EN)",
        "cov_web_t": "Web / URL",
        "cov_web_d": "DNS · RDAP age · TLS/CT · safe page structure",
        "cov_brand_t": "Brand",
        "cov_brand_d": "official-domain verify · typosquat · homoglyph",
        "cov_intel_t": "Threat intel",
        "cov_intel_d": "offline SQLite feeds + optional keyed APIs",
        "cov_explain_t": "Explainable",
        "cov_explain_d": "score + top factors + MITRE ATT&amp;CK / D3FEND",
        "about_creator": "Creator",
        "creds_who": "<b>pelud1n</b> — creator and maintainer of Scop3",

        # --- settings section ---
        "settings_h2": "Settings",
        "settings_lead": "Configure the optional assistant and its permissions. Everything is OFF by default; turn on only what you need. Network‑touching tools also require the master <b>Allow network</b>.",
        "settings_win_bar": "▚ ASSISTANT PERMISSIONS",
        "settings_save": "Save settings",
        "settings_note_secrets": "Secrets (e.g. an OpenAI key) are read <b>only</b> from environment variables and cannot be set here. The local model runs via Ollama on your machine — see <code>docs/assistant.md</code>.",

        # --- language selector ---
        "lang_label": "Language",

        # --- shared / loading ---
        "loading": "loading…",

        # --- JS: run() + feeds ---
        "js_syncing": "▚ syncing feeds… (network)",
        "js_sync_result": "▚ SYNC RESULT",
        "js_col_feed": "feed",
        "js_col_indicators": "indicators",
        "js_analyzing": "▚ analyzing…",
        "js_err_generic": "error",

        # --- JS: loadFeeds() ---
        "js_indicators": "indicators",
        "js_by_kind": "by kind",
        "js_last_sync": "last sync",
        "js_never": "never (using embedded snapshot)",
        "js_db": "db",

        # --- JS: renderResult() ---
        "js_verdict": "▚ VERDICT",
        "js_ai_authorship": "AI authorship",
        "js_full_report": "Full report",
        "js_pdf": "PDF",
        "js_top_factors": "▚ TOP FACTORS",
        "js_findings": "▚ FINDINGS",
        "js_no_findings": "No findings above info level.",
        "js_iocs": "▚ INDICATORS (IOCs)",
        "js_col_type": "type",
        "js_col_indicator": "indicator",
        "js_col_reputation": "reputation",

        # --- JS: assistant ---
        "js_status_error": "status error",
        "js_vision": "vision",
        "js_net": "net",
        "js_on": "on",
        "js_off": "off",
        "js_ready": "ready",
        "js_unavailable": "unavailable",
        "js_disabled": "disabled",
        "js_rename_title": "renombrar",
        "js_rename_prompt": "Session name:",
        "js_no_sessions": "no sessions yet",
        "js_new_session": "New session. Ask something or attach a file.",
        "js_session_deleted": "session deleted",
        "js_attached": "attached",
        "js_attaching": "attaching ",
        "js_tool_result": "tool result",
        "js_stage_thinking": "razonando…",
        "js_stage_tool": "usando herramientas…",
        "js_stage_answering": "generando respuesta…",
        "js_using_prefix": "usando ",
        "js_using_suffix": "…",
        "js_default_tool": "herramienta",
        "js_no_text": "(sin texto; revisa los pasos arriba)",
        "js_no_answer": "(sin respuesta)",

        # --- JS: settings ---
        "js_saving": "saving…",
        "js_saved": "saved ✓",
    },
    "es": {
        # --- document / brand ---
        "doc_title": "Scop3 — consola antifraude",
        "brand_sub": "consola antifraude",

        # --- boot intro overlay ---
        "boot_tagline": "antifraude estático · pasivo · sin conexión primero",
        "skip_intro": "saltar ▸",

        # --- window title bars (per section) ---
        "win_email": "▚ CORREO.FORENSE",
        "win_ocr": "▚ CAPTURA.OCR",
        "win_url": "▚ URL.WEB",
        "win_assistant": "▚ ASISTENTE.LLM",
        "win_feeds": "▚ FUENTES.AMENAZAS",
        "win_settings": "▚ AJUSTES.CFG",
        "win_about": "▚ ACERCA.ALCANCE",

        # --- nav ---
        "nav_email": "Correo",
        "nav_ocr": "Captura",
        "nav_url": "URL / Web",
        "nav_assistant": "Asistente",
        "nav_feeds": "Fuentes de amenazas",
        "nav_settings": "Ajustes",
        "nav_about": "Acerca de",
        "nav_foot": "estático · pasivo · sin conexión primero<br>una señal, no una prueba",

        # --- email section ---
        "email_h2": "Análisis forense de correo",
        "email_lead": "Suelta un <code>.eml</code> / <code>.msg</code> sospechoso. Análisis forense de cabeceras, de URL y adjuntos, detección de pretexto y autoría por IA — todo estático.",
        "email_drop_lbl": "Suelta un .eml / .msg",
        "email_drop_hint": "o haz clic para elegir — no se ejecuta nada",
        "email_analyze": "Analizar",

        # --- ocr section ---
        "ocr_h2": "Captura / OCR",
        "ocr_lead": "Suelta una captura de un chat de WhatsApp/SMS/Telegram, un mensaje directo o un perfil social. Scop3 le aplica OCR y ejecuta las mismas comprobaciones de estafa, URL, marca e inteligencia de amenazas. Los motores de OCR son opcionales — si no hay ninguno instalado, verás un aviso claro.",
        "ocr_drop_lbl": "Suelta una captura (PNG/JPG)",
        "ocr_drop_hint": "chat · mensaje directo · web · perfil social",
        "ocr_analyze": "Analizar",

        # --- url section ---
        "url_h2": "URL / Web",
        "url_lead": "Pega un enlace. Scop3 verifica el dominio frente a las plataformas oficiales, comprueba el typosquatting/homoglifos y (si activas las comprobaciones en vivo) inspecciona la antigüedad por DNS/RDAP, TLS/CT y la estructura de la página — sin ejecutarla nunca.",
        "url_placeholder": "https://…  o  paypal.com.secure-verify-desk.com/login",
        "url_scan": "Escanear",

        # --- assistant section ---
        "asst_h2": "Asistente",
        "asst_lead": "Un analista de phishing opcional con LLM local. Usa las herramientas de Scop3 (análisis, reputación, marca y — si lo permites — búsqueda/descarga web en vivo y visión), recuerda la conversación y trabaja sobre los archivos que adjuntas. Todo está DESACTIVADO hasta que lo habilites en <b>Ajustes</b>. Nada sale de tu equipo salvo que concedas permiso de red.",
        "asst_badge_checking": "comprobando…",
        "asst_new": "Nueva",
        "asst_del": "Eliminar",
        "asst_log_empty": "Habilita el asistente en Ajustes y luego inicia una sesión.",
        "asst_attach_lbl": "Adjunta un archivo a esta sesión",
        "asst_attach_hint": ".eml · captura · texto — analizado y recordado",
        "asst_input_placeholder": "Pregunta por un mensaje, un enlace o un archivo adjunto…",
        "asst_send": "Enviar",

        # --- feeds section ---
        "feeds_h2": "Fuentes de amenazas",
        "feeds_lead": "Sin conexión primero: la reputación procede de una base de datos SQLite local, sembrada con fuentes gratuitas y sin clave. Funciona sin claves y sin red; sincronizar solo eleva el techo.",
        "feeds_win_bar": "▚ BD DE INTELIGENCIA LOCAL",
        "feeds_sync": "Sincronizar fuentes gratuitas",
        "feeds_sync_note": "no requiere claves · puede tardar un momento",

        # --- about section ---
        "about_h2": "Acerca de y alcance",
        "about_scope": "<b>Alcance y uso responsable.</b> Scop3 realiza un análisis 100% estático y pasivo. No se ejecutan macros, cargas útiles ni JavaScript; no se envían formularios; no se envían credenciales. Las comprobaciones en vivo de web/RDAP/CT están DESACTIVADAS por defecto y nunca acceden a direcciones internas. La reputación es sin conexión primero (fuentes locales); las API con clave son opcionales. La señal de autoría por IA es probabilística y evadible — una señal, nunca una prueba. Analiza únicamente contenido que hayas recibido o que gestiones con permiso.",
        "about_coverage": "Cobertura",
        "cov_email_t": "Correo",
        "cov_email_d": "cabeceras, SPF/DKIM/DMARC, URLs, adjuntos, pretexto, autoría por IA",
        "cov_chat_t": "Chat / Social",
        "cov_chat_d": "ingesta OCR → biblioteca de patrones de estafa (ES+EN)",
        "cov_web_t": "Web / URL",
        "cov_web_d": "DNS · antigüedad RDAP · TLS/CT · estructura segura de página",
        "cov_brand_t": "Marca",
        "cov_brand_d": "verificación de dominio oficial · typosquat · homoglifo",
        "cov_intel_t": "Inteligencia de amenazas",
        "cov_intel_d": "fuentes SQLite sin conexión + API con clave opcionales",
        "cov_explain_t": "Explicable",
        "cov_explain_d": "puntuación + factores principales + MITRE ATT&amp;CK / D3FEND",
        "about_creator": "Creador",
        "creds_who": "<b>pelud1n</b> — creador y responsable de Scop3",

        # --- settings section ---
        "settings_h2": "Ajustes",
        "settings_lead": "Configura el asistente opcional y sus permisos. Todo está DESACTIVADO por defecto; activa solo lo que necesites. Las herramientas que usan red también requieren el permiso maestro <b>Allow network</b>.",
        "settings_win_bar": "▚ PERMISOS DEL ASISTENTE",
        "settings_save": "Guardar ajustes",
        "settings_note_secrets": "Los secretos (p. ej. una clave de OpenAI) se leen <b>solo</b> desde variables de entorno y no pueden fijarse aquí. El modelo local se ejecuta con Ollama en tu equipo — consulta <code>docs/assistant.md</code>.",

        # --- language selector ---
        "lang_label": "Idioma",

        # --- shared / loading ---
        "loading": "cargando…",

        # --- JS: run() + feeds ---
        "js_syncing": "▚ sincronizando fuentes… (red)",
        "js_sync_result": "▚ RESULTADO DE SINCRONIZACIÓN",
        "js_col_feed": "fuente",
        "js_col_indicators": "indicadores",
        "js_analyzing": "▚ analizando…",
        "js_err_generic": "error",

        # --- JS: loadFeeds() ---
        "js_indicators": "indicadores",
        "js_by_kind": "por tipo",
        "js_last_sync": "última sincronización",
        "js_never": "nunca (usando instantánea integrada)",
        "js_db": "bd",

        # --- JS: renderResult() ---
        "js_verdict": "▚ VEREDICTO",
        "js_ai_authorship": "Autoría por IA",
        "js_full_report": "Informe completo",
        "js_pdf": "PDF",
        "js_top_factors": "▚ FACTORES PRINCIPALES",
        "js_findings": "▚ HALLAZGOS",
        "js_no_findings": "No hay hallazgos por encima del nivel informativo.",
        "js_iocs": "▚ INDICADORES (IOCs)",
        "js_col_type": "tipo",
        "js_col_indicator": "indicador",
        "js_col_reputation": "reputación",

        # --- JS: assistant ---
        "js_status_error": "error de estado",
        "js_vision": "visión",
        "js_net": "red",
        "js_on": "sí",
        "js_off": "no",
        "js_ready": "listo",
        "js_unavailable": "no disponible",
        "js_disabled": "desactivado",
        "js_rename_title": "renombrar",
        "js_rename_prompt": "Nombre de la sesión:",
        "js_no_sessions": "aún no hay sesiones",
        "js_new_session": "Nueva sesión. Pregunta algo o adjunta un archivo.",
        "js_session_deleted": "sesión eliminada",
        "js_attached": "adjuntado",
        "js_attaching": "adjuntando ",
        "js_tool_result": "resultado de herramienta",
        "js_stage_thinking": "razonando…",
        "js_stage_tool": "usando herramientas…",
        "js_stage_answering": "generando respuesta…",
        "js_using_prefix": "usando ",
        "js_using_suffix": "…",
        "js_default_tool": "herramienta",
        "js_no_text": "(sin texto; revisa los pasos arriba)",
        "js_no_answer": "(sin respuesta)",

        # --- JS: settings ---
        "js_saving": "guardando…",
        "js_saved": "guardado ✓",
    },
}
