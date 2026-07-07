"""ES/EN finding catalog for the ``web`` (live web) analyzer namespace.

Keys mirror the Findings emitted by ``scop3/analyzers/web_live.py``. The ``en`` entries
reproduce the analyzer's inline English verbatim (with ``{placeholders}`` for interpolated
runtime values); the ``es`` entries are a faithful, natural es-ES translation with the same
placeholders. Only the fields a given finding actually carries are included.

Technical tokens that tests assert on or that are literal identifiers/commands
(``web_live.allow_network``, ``DNS``, ``RDAP``, ``crt.sh``, ``TLS``, ``A/AAAA/MX/NS/TXT``,
``dnspython``, ``HTTP``, MITRE ATT&CK/D3FEND ids) are kept unchanged in both languages.
"""

from __future__ import annotations

ENTRIES = {
    "es": {
        "web.live_skipped_network": {
            "title": "Análisis web en vivo omitido (red desactivada)",
            "description": (
                "Todo el tráfico saliente de web_live está deshabilitado. Habilita "
                "web_live.allow_network para las comprobaciones de DNS/RDAP/crt.sh/TLS/página "
                "(cada una sigue estando controlada individualmente)."
            ),
        },
        "web.live_skipped_requests": {
            "title": "Análisis web en vivo omitido (requests no disponible)",
            "description": "Cliente HTTP no disponible: {error_type}.",
        },
        "web.redirect_decoded": {
            "title": "Destino de redirección oculto decodificado desde la URL",
            "description": (
                "Un parámetro de consulta codifica un destino distinto (base64/url-encoded). "
                "El enlace visible enmascara dónde acaba realmente el clic."
            ),
            "recommendation": "Trata el destino decodificado como el objetivo real.",
        },
        "web.dns_skipped": {
            "title": "Comprobaciones de DNS omitidas (dnspython ausente)",
            "description": "Instala dnspython para resolver A/AAAA/MX/NS/TXT de los destinos.",
        },
        "web.dns_nxdomain": {
            "title": "No se resolvió ningún registro DNS para {domain}",
            "description": "El dominio de destino no devolvió ningún registro A/AAAA/MX/NS/TXT.",
        },
        "web.dns_resolved": {
            "title": "Registros DNS de {domain}",
            "description": "Se resolvieron los registros DNS en vivo del destino (contexto, no un veredicto).",
        },
        "web.rdap_nodata": {
            "title": "RDAP no devolvió datos para {domain}",
            "description": "RDAP respondió HTTP {status}; edad del dominio desconocida (no es limpio).",
        },
        "web.rdap_nodate": {
            "title": "Falta la fecha de registro RDAP para {domain}",
            "description": "RDAP no incluía ningún evento de registro; edad desconocida (no se considera limpio).",
        },
        "web.domain_young": {
            "title": "El dominio de destino '{domain}' solo tiene {age_days} días",
            "description": (
                "'{domain}' se registró el {registered_date} (hace {age_days}d). "
                "Los dominios recién registrados son un rasgo característico de la infraestructura de phishing."
            ),
            "recommendation": "Trata los enlaces a este dominio como hostiles.",
        },
        "web.domain_age": {
            "title": "Antigüedad del dominio de destino '{domain}': {age_days} días",
            "description": "'{domain}' registrado el {registered_date} (hace {age_days}d).",
        },
        "web.ct_none": {
            "title": "Sin registros de Certificate Transparency para {domain}",
            "description": "crt.sh no devolvió entradas de CT (contexto; la ausencia no es inocencia).",
        },
        "web.ct_recent": {
            "title": "Certificado TLS muy reciente para {domain}",
            "description": (
                "Se emitió un certificado para '{domain}' el {issued_date}: "
                "los certificados recientes suelen acompañar a páginas de phishing recién montadas."
            ),
        },
        "web.ct_history": {
            "title": "Historial de Certificate Transparency para {domain}",
            "description": "crt.sh lista {entries} entradas de CT y {subdomains} subdominios.",
        },
        "web.tls_skipped": {
            "title": "Comprobación TLS omitida para {host}",
            "description": "El host no resolvió a una dirección pública (o la resolución falló).",
        },
        "web.tls_cert": {
            "title": "Certificado TLS de {host}",
            "description": "Emisor: {issuer}.",
        },
        "web.tls_recent": {
            "title": "Certificado TLS de {host}",
            "description": "Emisor: {issuer}. Certificado emitido el {issued_date}: muy reciente.",
        },
        "web.fetch_failed": {
            "title": "Falló la descarga estática de la página para {host}",
            "description": "No se pudo recuperar la página de forma segura: {error}. No se considera limpio.",
        },
        "web.credential_form": {
            "title": "Formulario de robo de credenciales en {page_host}",
            "description": (
                "La página aloja un formulario de inicio de sesión/contraseña. En un enlace que "
                "llega por mensaje, es una página de aterrizaje de phishing de credenciales clásica."
            ),
            "recommendation": "No introduzcas credenciales. Reporta la URL.",
        },
        "web.external_form_action": {
            "title": "El formulario en {page_host} se envía a un dominio externo",
            "description": (
                "Un formulario envía datos a '{action_host}', un dominio registrable distinto "
                "al de la página: los datos que se escriban aquí salen hacia un tercero."
            ),
        },
        "web.obfuscated_js": {
            "title": "JavaScript ofuscado en {page_host}",
            "description": (
                "La página contiene JavaScript empaquetado/codificado en base64/hex. La ofuscación "
                "se usa habitualmente para ocultar la exfiltración de credenciales o la lógica de redirección."
            ),
        },
        "web.fetch_ok": {
            "title": "Página estática descargada para {page_host}",
            "description": "Página recuperada de forma segura (sin ejecutar JS); no se detectó ningún formulario de credenciales.",
        },
        "web.probe_failed": {
            "title": "Falló la sonda {probe} para {target}",
            "description": "{probe} no respondió ({reason}); resultado desconocido, no limpio.",
        },
        "web.ssrf_blocked": {
            "title": "Conexión rechazada a una dirección interna para {host}",
            "description": "{host} resolvió a la dirección privada/interna {ip}; conexión rechazada (guardia SSRF).",
        },
    },
    "en": {
        "web.live_skipped_network": {
            "title": "Live web analysis skipped (network off)",
            "description": (
                "All web_live egress is disabled. Enable web_live.allow_network for "
                "DNS/RDAP/crt.sh/TLS/page checks (each still individually gated)."
            ),
        },
        "web.live_skipped_requests": {
            "title": "Live web analysis skipped (requests unavailable)",
            "description": "HTTP client unavailable: {error_type}.",
        },
        "web.redirect_decoded": {
            "title": "Hidden redirect target decoded from URL",
            "description": (
                "A query parameter encodes a different destination (base64/url-encoded). "
                "The visible link masks where the click actually lands."
            ),
            "recommendation": "Treat the decoded destination as the real target.",
        },
        "web.dns_skipped": {
            "title": "DNS checks skipped (dnspython absent)",
            "description": "Install dnspython to resolve A/AAAA/MX/NS/TXT for destinations.",
        },
        "web.dns_nxdomain": {
            "title": "No DNS records resolved for {domain}",
            "description": "The destination domain returned no A/AAAA/MX/NS/TXT records.",
        },
        "web.dns_resolved": {
            "title": "DNS records for {domain}",
            "description": "Resolved live DNS records for the destination (context, not a verdict).",
        },
        "web.rdap_nodata": {
            "title": "RDAP returned no data for {domain}",
            "description": "RDAP responded HTTP {status}; domain age unknown (not clean).",
        },
        "web.rdap_nodate": {
            "title": "RDAP registration date missing for {domain}",
            "description": "RDAP had no registration event; age unknown (not treated as clean).",
        },
        "web.domain_young": {
            "title": "Destination domain '{domain}' is only {age_days} days old",
            "description": (
                "'{domain}' was registered on {registered_date} ({age_days}d ago). "
                "Freshly registered domains are a hallmark of phishing infrastructure."
            ),
            "recommendation": "Treat links to this domain as hostile.",
        },
        "web.domain_age": {
            "title": "Destination domain '{domain}' age: {age_days} days",
            "description": "'{domain}' registered {registered_date} ({age_days}d ago).",
        },
        "web.ct_none": {
            "title": "No Certificate Transparency records for {domain}",
            "description": "crt.sh returned no CT entries (context; absence is not innocence).",
        },
        "web.ct_recent": {
            "title": "Very recent TLS certificate for {domain}",
            "description": (
                "A certificate for '{domain}' was issued on {issued_date} — "
                "fresh certificates often accompany just-stood-up phishing pages."
            ),
        },
        "web.ct_history": {
            "title": "Certificate Transparency history for {domain}",
            "description": "crt.sh lists {entries} CT entries and {subdomains} subdomains.",
        },
        "web.tls_skipped": {
            "title": "TLS check skipped for {host}",
            "description": "Host did not resolve to a public address (or resolution failed).",
        },
        "web.tls_cert": {
            "title": "TLS certificate for {host}",
            "description": "Issuer: {issuer}.",
        },
        "web.tls_recent": {
            "title": "TLS certificate for {host}",
            "description": "Issuer: {issuer}. Certificate issued {issued_date} — very recent.",
        },
        "web.fetch_failed": {
            "title": "Static page fetch failed for {host}",
            "description": "Could not safely retrieve the page: {error}. Not treated as clean.",
        },
        "web.credential_form": {
            "title": "Credential-harvesting form on {page_host}",
            "description": (
                "The page hosts a login/password form. On a link arriving via message, "
                "this is a classic credential-phishing landing page."
            ),
            "recommendation": "Do not enter credentials. Report the URL.",
        },
        "web.external_form_action": {
            "title": "Form on {page_host} submits to an external domain",
            "description": (
                "A form posts to '{action_host}', a different registrable domain "
                "than the page — data typed here leaves for a third party."
            ),
        },
        "web.obfuscated_js": {
            "title": "Obfuscated JavaScript on {page_host}",
            "description": (
                "The page contains packed/base64/hex-encoded JavaScript. Obfuscation is "
                "commonly used to hide credential exfiltration or redirect logic."
            ),
        },
        "web.fetch_ok": {
            "title": "Static page fetched for {page_host}",
            "description": "Page retrieved safely (no JS executed); no credential form detected.",
        },
        "web.probe_failed": {
            "title": "{probe} probe failed for {target}",
            "description": "{probe} did not respond ({reason}); result unknown, not clean.",
        },
        "web.ssrf_blocked": {
            "title": "Refused to connect to internal address for {host}",
            "description": "{host} resolved to private/internal {ip}; connection refused (SSRF guard).",
        },
    },
}
