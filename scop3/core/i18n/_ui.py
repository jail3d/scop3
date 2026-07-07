"""Report chrome strings (PDF + HTML): section titles, table headers, disclaimers, footer,
summary template. ``UI = {"es": {key: str}, "en": {key: str}}``. Owned by the reports translator.
Gaps degrade to English, then to the key itself — so partial coverage is safe.

"en" mirrors the CURRENT English source of truth byte-for-byte; "es" is faithful es-ES. The
"▚ " prefixes and any icons are kept identical across languages (chrome, not prose).
"""

UI = {
    "es": {
        # -- brand / masthead
        "brand_tagline_html": "Antifraude multicanal · inteligencia de autoría",
        "brand_tagline_pdf": "Análisis forense de correo · inteligencia de autoría",
        "masthead_artifact": "artefacto",
        "masthead_generated": "generado",

        # -- executive summary
        "win_summary": "▚ RESUMEN EJECUTIVO",
        "verdict": "Veredicto",
        "score_of": " / 100",
        "top_factors": "Factores contribuyentes principales",
        "no_scoring_signals": "Sin señales de puntuación.",
        "ocr_label": "OCR",
        "ocr_conf": "conf",
        "ocr_theme_suffix": "tema",
        "ocr_from": "de",
        "ml_score": "Puntuación del modelo ML (orientativa):",
        # summary_template placeholders: {verdict} {score} {n_high} {top}
        "summary_template": ("Veredicto: {verdict} (puntuación {score}/100). "
                             "{n_high} hallazgo(s) alto/crítico. "
                             "Factor principal: {top}."),

        # -- header forensics
        "win_header": "▚ FORENSE DE CABECERAS",
        "hdr_from": "De",
        "hdr_reply_to": "Reply-To",
        "hdr_return_path": "Return-Path",
        "hdr_to": "Para",
        "hdr_subject": "Asunto",
        "hdr_date": "Fecha",
        "hdr_message_id": "Message-ID",
        "authentication": "Autenticación",
        "col_mechanism": "Mecanismo",
        "col_declared": "Declarado (en el mensaje)",
        "col_revalidated": "Revalidado (Scop3)",
        "col_declared_short": "Declarado",
        "col_revalidated_short": "Revalidado",
        "delivery_path": "Ruta de entrega",
        "hops": "saltos",
        "col_hop_num": "#",
        "col_from_ip": "IP origen",
        "col_by": "Por",
        "col_with": "Con",
        "col_delay": "Δt (s)",
        "col_timestamp": "Marca de tiempo",

        # -- urls
        "win_url": "▚ ANÁLISIS DE URL",
        "col_defanged_href": "href neutralizado",
        "col_displayed_as": "Mostrado como",
        "col_host": "Host",
        "no_urls": "No se han extraído URLs.",

        # -- attachments
        "win_attachments": "▚ ADJUNTOS",
        "col_filename": "Nombre de archivo",
        "col_declared_type": "Tipo declarado",
        "col_size": "Tamaño",
        "col_sha256": "SHA-256",

        # -- content / pretext
        "win_content": "▚ PRETEXTO E INGENIERÍA SOCIAL",
        "no_social_cues": "No se han señalado indicios de ingeniería social.",

        # -- ai authorship
        "win_ai": "▚ AUTORÍA IA (SEÑAL PROBABILÍSTICA)",
        "p_llm": "P(escrito por un LLM)",
        "p_llm_written": "P(escrito por LLM):",
        "label": "etiqueta",
        "confidence": "confianza",
        "burstiness": "Burstiness",
        "perplexity": "Perplejidad",
        "authorship_unavailable": "Análisis de autoría no disponible para este mensaje.",

        # -- scam / web / brand / intel
        "win_v3": "▚ ESTAFA · WEB · MARCA · INTELIGENCIA DE AMENAZAS",

        # -- iocs
        "win_iocs": "▚ INDICADORES DE COMPROMISO",
        "col_type": "Tipo",
        "col_indicator": "Indicador (neutralizado)",
        "col_reputation": "Reputación",
        "col_source": "Fuente",

        # -- appendix
        "win_appendix": "▚ APÉNDICE · TODOS LOS HALLAZGOS",
        "col_sev": "Sev",
        "col_id": "ID",
        "col_analyzer": "Analizador",
        "col_title": "Título",
        "no_findings": "Sin hallazgos.",
        "parse_warnings": "avisos de análisis:",

        # -- footer / scope
        "scope_title": "Alcance y uso responsable.",
        "scope_html": ("Scop3 realiza un análisis 100% estático y pasivo. No se ejecutan macros ni "
                       "cargas útiles, no se envían formularios ni credenciales. El análisis de URL "
                       "nunca descarga contenido activo. La señal de autoría IA es probabilística y "
                       "evadible: una señal, nunca una prueba. Analiza solo el correo que has recibido, "
                       "buzones que gestionas con permiso o corpus públicos de investigación."),
        "scope_pdf": ("Alcance y uso responsable: análisis 100% estático y pasivo. No se ejecutan "
                      "macros ni cargas útiles; no se envían formularios; no se envían credenciales. "
                      "El análisis de URL nunca descarga contenido activo. La señal de autoría IA es "
                      "probabilística y evadible: una señal, nunca una prueba."),
        "footer_generated_by": "Generado por",
        "footer_line_pdf": "Scop3 · pelud1n · análisis pasivo estático — señal, no prueba",
        "footer_page": "página",
    },
    "en": {
        # -- brand / masthead
        "brand_tagline_html": "Multichannel anti-fraud · authorship intelligence",
        "brand_tagline_pdf": "Email forensics · authorship intelligence",
        "masthead_artifact": "artifact",
        "masthead_generated": "generated",

        # -- executive summary
        "win_summary": "▚ EXECUTIVE SUMMARY",
        "verdict": "Verdict",
        "score_of": " / 100",
        "top_factors": "Top contributing factors",
        "no_scoring_signals": "No scoring signals.",
        "ocr_label": "OCR",
        "ocr_conf": "conf",
        "ocr_theme_suffix": "theme",
        "ocr_from": "from",
        "ml_score": "ML model score (advisory):",
        # summary_template placeholders: {verdict} {score} {n_high} {top}
        "summary_template": ("Verdict: {verdict} (score {score}/100). "
                             "{n_high} high/critical finding(s). "
                             "Primary driver: {top}."),

        # -- header forensics
        "win_header": "▚ HEADER FORENSICS",
        "hdr_from": "From",
        "hdr_reply_to": "Reply-To",
        "hdr_return_path": "Return-Path",
        "hdr_to": "To",
        "hdr_subject": "Subject",
        "hdr_date": "Date",
        "hdr_message_id": "Message-ID",
        "authentication": "Authentication",
        "col_mechanism": "Mechanism",
        "col_declared": "Declared (in message)",
        "col_revalidated": "Revalidated (Scop3)",
        "col_declared_short": "Declared",
        "col_revalidated_short": "Revalidated",
        "delivery_path": "Delivery path",
        "hops": "hops",
        "col_hop_num": "#",
        "col_from_ip": "From IP",
        "col_by": "By",
        "col_with": "With",
        "col_delay": "Δt (s)",
        "col_timestamp": "Timestamp",

        # -- urls
        "win_url": "▚ URL ANALYSIS",
        "col_defanged_href": "Defanged href",
        "col_displayed_as": "Displayed as",
        "col_host": "Host",
        "no_urls": "No URLs extracted.",

        # -- attachments
        "win_attachments": "▚ ATTACHMENTS",
        "col_filename": "Filename",
        "col_declared_type": "Declared type",
        "col_size": "Size",
        "col_sha256": "SHA-256",

        # -- content / pretext
        "win_content": "▚ PRETEXT & SOCIAL ENGINEERING",
        "no_social_cues": "No social-engineering cues flagged.",

        # -- ai authorship
        "win_ai": "▚ AI AUTHORSHIP (PROBABILISTIC SIGNAL)",
        "p_llm": "P(written by an LLM)",
        "p_llm_written": "P(LLM-written):",
        "label": "label",
        "confidence": "confidence",
        "burstiness": "Burstiness",
        "perplexity": "Perplexity",
        "authorship_unavailable": "Authorship analysis not available for this message.",

        # -- scam / web / brand / intel
        "win_v3": "▚ SCAM · WEB · BRAND · THREAT INTEL",

        # -- iocs
        "win_iocs": "▚ INDICATORS OF COMPROMISE",
        "col_type": "Type",
        "col_indicator": "Indicator (defanged)",
        "col_reputation": "Reputation",
        "col_source": "Source",

        # -- appendix
        "win_appendix": "▚ APPENDIX · ALL FINDINGS",
        "col_sev": "Sev",
        "col_id": "ID",
        "col_analyzer": "Analyzer",
        "col_title": "Title",
        "no_findings": "No findings.",
        "parse_warnings": "parse warnings:",

        # -- footer / scope
        "scope_title": "Scope & responsible use.",
        "scope_html": ("Scop3 performs 100% static, passive analysis. No macros or payloads are "
                       "executed, no forms are submitted, no credentials are sent. URL analysis never "
                       "downloads active content. The AI-authorship signal is probabilistic and evadable "
                       "— a signal, never proof. Analyze only mail you received, mailboxes you manage "
                       "with permission, or public research corpora."),
        "scope_pdf": ("Scope & responsible use: 100% static, passive analysis. No macros or payloads are "
                      "executed; no forms submitted; no credentials sent. URL analysis never downloads "
                      "active content. The AI-authorship signal is probabilistic and evadable — a signal, "
                      "never proof."),
        "footer_generated_by": "Generated by",
        "footer_line_pdf": "Scop3 · pelud1n · static passive analysis — signal, not proof",
        "footer_page": "page",
    },
}
