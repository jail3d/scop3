"""ES/EN chrome catalog: report fixed strings (``UI``), console strings (``CONSOLE``), and enum
display maps (``VERDICT`` / ``SEVERITY`` / ``CATEGORY``). Each is ``{"es": {...}, "en": {...}}``.

Populated by the i18n workstream. Kept as plain data (no imports) so it can be aggregated by
``scop3.core.i18n`` without any risk of circular imports.
"""

# Enum display names (keyed by the enum *value*).
VERDICT = {
    "es": {"benign": "Benigno", "suspicious": "Sospechoso", "likely_phishing": "Probable phishing"},
    "en": {"benign": "Benign", "suspicious": "Suspicious", "likely_phishing": "Likely phishing"},
}
SEVERITY = {
    "es": {"critical": "Crítico", "high": "Alto", "medium": "Medio", "low": "Bajo", "info": "Info"},
    "en": {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info"},
}
CATEGORY = {
    "es": {"header": "Cabecera", "auth": "Autenticación", "url": "URL", "attachment": "Adjunto",
           "content": "Contenido", "ai_authorship": "Autoría IA", "scam": "Estafa", "web": "Web",
           "brand": "Marca", "intel": "Inteligencia", "other": "Otro"},
    "en": {"header": "Header", "auth": "Auth", "url": "URL", "attachment": "Attachment",
           "content": "Content", "ai_authorship": "AI authorship", "scam": "Scam", "web": "Web",
           "brand": "Brand", "intel": "Threat intel", "other": "Other"},
}
