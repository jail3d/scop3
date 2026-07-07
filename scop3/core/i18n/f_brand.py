"""ES/EN finding catalog for the ``brand`` namespace (platform/brand-impersonation verify).

The ``en`` entries mirror the English strings baked into ``scop3/analyzers/platform_verify.py``
verbatim (with ``{placeholders}`` where the analyzer interpolates runtime values); the ``es``
entries are a faithful, natural Spanish rendering of the same meaning. Placeholder names match the
``i18n_params`` captured at each Finding call site.
"""

from __future__ import annotations

ENTRIES = {
    "es": {
        "brand.no_match": {
            "title": "Sin suplantación de marcas monitorizadas",
            "description": "Ninguna URL ni el dominio del remitente evocaba una marca "
                           "monitorizada ni coincidía con una permutación typosquat de un "
                           "dominio oficial.",
        },
        "brand.verified_official": {
            "title": "Dominio oficial confirmado: {reg}",
            "description": "'{reg}' es un dominio registrable propiedad oficial de '{owner}'. "
                           "Solo informativo; nunca reduce el riesgo.",
        },
        "brand.verified_official_unknown": {
            "title": "Dominio oficial confirmado: {reg}",
            "description": "'{reg}' es un dominio registrable propiedad oficial de una marca "
                           "monitorizada. Solo informativo; nunca reduce el riesgo.",
        },
        "brand.impersonation": {
            "title": "Suplantación de marca: el host evoca '{brand}' pero el dominio no es oficial",
            "description": "El host '{host}' evoca la marca '{brand}' ({why}), pero su dominio "
                           "registrable '{reg}' no figura entre los dominios oficiales de {brand}. "
                           "El navegador confía en '{reg}', no en la marca: así es como los "
                           "enlaces imitadores roban credenciales.",
            "recommendation": "No introduzcas credenciales. Accede a la marca a través de su "
                              "dominio oficial conocido, tecleado a mano, nunca por este enlace.",
        },
        "brand.typosquat": {
            "title": "Typosquat del dominio oficial '{target}'",
            "description": "'{reg}' es una permutación casi idéntica del dominio oficial '{target}' "
                           "de {brand} (edición de caracteres / homoglifo / cambio de TLD). "
                           "Registrar un imitador de un dominio real es un montaje clásico de robo "
                           "de credenciales.",
            "recommendation": "Trátalo como hostil. Verifícalo tecleando a mano el dominio "
                              "conocido de la marca.",
        },
        "brand.typosquat_live": {
            "title": "Typosquat del dominio oficial '{target}'",
            "description": "'{reg}' es una permutación casi idéntica del dominio oficial '{target}' "
                           "de {brand} (edición de caracteres / homoglifo / cambio de TLD). "
                           "Registrar un imitador de un dominio real es un montaje clásico de robo "
                           "de credenciales. {live_note}",
            "recommendation": "Trátalo como hostil. Verifícalo tecleando a mano el dominio "
                              "conocido de la marca.",
        },
        "brand.dataset_missing": {
            "title": "Conjunto de dominios oficiales no disponible",
            "description": "No se pudo cargar el conjunto de dominios oficiales, por lo que se "
                           "omitieron las comprobaciones de suplantación de marca y typosquat.",
        },
    },
    "en": {
        "brand.no_match": {
            "title": "No tracked-brand impersonation detected",
            "description": "No URL or sender domain evoked a tracked brand or matched a typosquat "
                           "permutation of an official domain.",
        },
        "brand.verified_official": {
            "title": "Official domain confirmed: {reg}",
            "description": "'{reg}' is a registrable domain officially owned by '{owner}'. "
                           "Informational only; it never lowers risk.",
        },
        "brand.verified_official_unknown": {
            "title": "Official domain confirmed: {reg}",
            "description": "'{reg}' is a registrable domain officially owned by 'a tracked brand'. "
                           "Informational only; it never lowers risk.",
        },
        "brand.impersonation": {
            "title": "Brand impersonation: host evokes '{brand}' but domain is not official",
            "description": "The host '{host}' evokes the brand '{brand}' ({why}), yet its "
                           "registrable domain '{reg}' is not among {brand}'s official domains. "
                           "The browser trusts '{reg}', not the brand — this is how look-alike "
                           "links steal credentials.",
            "recommendation": "Do not enter credentials. Reach the brand via its known official "
                              "domain, typed by hand — never via this link.",
        },
        "brand.typosquat": {
            "title": "Typosquat of official domain '{target}'",
            "description": "'{reg}' is a near-miss permutation of '{brand}'s official domain "
                           "'{target}' (character edit / homoglyph / TLD swap). Registering a "
                           "look-alike of a real domain is a classic credential-harvesting setup.",
            "recommendation": "Treat as hostile. Verify by typing the brand's known domain "
                              "by hand.",
        },
        "brand.typosquat_live": {
            "title": "Typosquat of official domain '{target}'",
            "description": "'{reg}' is a near-miss permutation of '{brand}'s official domain "
                           "'{target}' (character edit / homoglyph / TLD swap). Registering a "
                           "look-alike of a real domain is a classic credential-harvesting setup. "
                           "{live_note}",
            "recommendation": "Treat as hostile. Verify by typing the brand's known domain "
                              "by hand.",
        },
        "brand.dataset_missing": {
            "title": "Official-domains dataset unavailable",
            "description": "Could not load the official-domains dataset, so brand-impersonation and "
                           "typosquat checks were skipped.",
        },
    },
}
