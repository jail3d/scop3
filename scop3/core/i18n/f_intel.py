"""ES/EN catalog for the ``threat_intel`` analyzer (namespace ``intel``).

The ``en`` entries mirror the English strings in ``scop3/analyzers/threat_intel.py``
byte-for-byte (with ``{placeholders}`` for interpolated runtime values); the ``es``
entries are the natural es-ES translation with the same placeholders.
"""

from __future__ import annotations

ENTRIES = {
    "es": {
        "intel.no_hits": {
            "title": "Sin coincidencias de reputación",
            "description": "Ningún indicador extraído coincide con los feeds locales de threat intel.",
        },
        "intel.malicious_domain": {
            "title": "El dominio '{domain}' figura en un feed de phishing",
            "description": "'{domain}' coincide con los datos locales de threat intel ({detail}).",
            "recommendation": "Bloquéalo y repórtalo. Trata cualquier enlace como hostil.",
        },
        "intel.malicious_url": {
            "title": "URL marcada por threat intelligence",
            "description": "El enlace está marcado como malicioso ({detail}).",
        },
        "intel.malicious_ip": {
            "title": "La IP de origen {ip} tiene mala reputación",
            "description": "{ip} está marcada por threat intelligence ({detail}).",
        },
        "intel.skipped": {
            "title": "Enriquecimiento de threat intel omitido",
            "description": "{reason}",
        },
    },
    "en": {
        "intel.no_hits": {
            "title": "No reputation hits",
            "description": "No extracted indicator matched the local threat-intel feeds.",
        },
        "intel.malicious_domain": {
            "title": "Domain '{domain}' is on a phishing feed",
            "description": "'{domain}' matches the local threat-intel data ({detail}).",
            "recommendation": "Block and report. Treat any link as hostile.",
        },
        "intel.malicious_url": {
            "title": "URL flagged by threat intelligence",
            "description": "The link is flagged malicious ({detail}).",
        },
        "intel.malicious_ip": {
            "title": "Origin IP {ip} has a bad reputation",
            "description": "{ip} is flagged by threat intelligence ({detail}).",
        },
        "intel.skipped": {
            "title": "Threat-intel enrichment skipped",
            "description": "{reason}",
        },
    },
}
