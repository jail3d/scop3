"""i18n catalog for the ``url`` analyzer namespace.

Each entry mirrors the English strings the analyzer emits inline (the source of
truth and fallback) and provides a faithful es-ES translation. ``{placeholder}``
tokens correspond to the ``i18n_params`` captured on each Finding.
"""

ENTRIES = {
    "es": {
        "url.dangerous_scheme": {
            "title": "El enlace usa un esquema no web ({scheme}:)",
            "description": (
                "El enlace usa el esquema '{scheme}:', que puede colar cargas útiles "
                "o scripts en línea en lugar de navegar a una página."
            ),
            "recommendation": "No lo abras. Inspecciona la carga útil en línea en un entorno aislado.",
        },
        "url.brand_in_subdomain": {
            "title": "Nombre de marca '{brand}' oculto en el subdominio",
            "description": (
                "'{brand}' aparece como etiqueta de subdominio del dominio registrado "
                "no relacionado '{reg}'. El navegador solo confía en '{reg}'; el prefijo "
                "de marca está ahí para engañar al ojo humano."
            ),
            "recommendation": "Trátalo como una suplantación de {brand}. No introduzcas credenciales.",
        },
        "url.punycode_host": {
            "title": "Host en punycode (IDN): posible suplantación por homoglifos",
            "description": (
                "El host '{host}' está codificado en punycode (xn--). Los nombres de "
                "dominio internacionalizados se usan con frecuencia para registrar "
                "imitaciones visuales de dominios de marcas."
            ),
            "recommendation": "Decodifica el IDN y compáralo con la marca que imita.",
        },
        "url.homoglyph_brand": {
            "title": "El host con homoglifos apunta a la marca '{hit}'",
            "description": (
                "El dominio registrado '{reg}' contiene caracteres confundibles; su "
                "esqueleto ASCII '{reg_skel}' coincide con la marca '{hit}'. Es una "
                "suplantación visual del dominio real."
            ),
            "recommendation": "Trátalo como una suplantación de {hit}. Bloquéalo y repórtalo.",
        },
        "url.shortener": {
            "title": "Enlace oculto tras el acortador '{reg}'",
            "description": (
                "El destino está enmascarado por el acortador de URL '{reg}'. La página "
                "de destino real no puede verse sin seguir la redirección."
            ),
            "recommendation": (
                "Habilita la resolución segura de redirecciones (url.allow_network + "
                "url.resolve_redirects) para revelar el destino."
            ),
        },
        "url.display_href_mismatch": {
            "title": "El texto visible del enlace apunta a un dominio distinto que el href",
            "description": (
                "El texto del enlace dice '{disp_host}' (dominio '{disp_reg}') pero el "
                "href en realidad va a '{host}' (dominio '{reg}'). El texto visible es un señuelo."
            ),
            "recommendation": "No hagas clic. El enlace no va a donde dice.",
        },
        "url.typosquat": {
            "title": "El dominio parece un typosquat de '{brand}'",
            "description": (
                "La etiqueta de dominio '{label}' está a {dist} edición(es) de la marca "
                "'{brand}': lo bastante cerca como para ser una errata deliberada."
            ),
            "recommendation": "Verifícalo contra el dominio real de {brand} antes de confiar.",
        },
        "url.ip_host": {
            "title": "El enlace apunta a una dirección IP directa",
            "description": (
                "El host es una IP directa ({host}). Las marcas legítimas usan dominios "
                "con nombre, no IPs directas."
            ),
            "recommendation": "No confíes en enlaces con IP directa de remitentes externos.",
        },
        "url.ip_host_private": {
            "title": "El enlace apunta a una dirección IP directa",
            "description": (
                "El host es una IP directa ({host}) — una dirección privada/interna. Las "
                "marcas legítimas usan dominios con nombre, no IPs directas."
            ),
            "recommendation": "No confíes en enlaces con IP directa de remitentes externos.",
        },
        "url.userinfo_authority": {
            "title": "El enlace incrusta userinfo antes del host real",
            "description": (
                "La autoridad contiene '{userinfo}@' antes del host real '{host}'. Todo lo "
                "que hay antes de la '@' lo ignora el navegador y se usa para hacer que la "
                "URL parezca un dominio de confianza."
            ),
            "recommendation": "Lee el host a la DERECHA de la '@'. Esto es un disfraz.",
        },
        "url.excessive_subdomains": {
            "title": "Cadena de subdominios inusualmente profunda",
            "description": (
                "El host tiene {count} etiquetas de subdominio ({labels}), un patrón "
                "usado para enterrar un dominio registrado hostil o rellenar con nombres de marca."
            ),
        },
        "url.nonstandard_port": {
            "title": "El enlace usa un puerto no estándar ({port})",
            "description": (
                "La URL apunta al puerto {port} sobre {scheme}, algo inusual para un "
                "endpoint público de una marca."
            ),
        },
        "url.nonstandard_port_no_scheme": {
            "title": "El enlace usa un puerto no estándar ({port})",
            "description": (
                "La URL apunta al puerto {port} sobre un esquema desconocido, algo inusual "
                "para un endpoint público de una marca."
            ),
        },
        "url.encoded_host": {
            "title": "Codificación por porcentaje dentro del host",
            "description": (
                "El host '{host}' contiene bytes codificados por porcentaje, un truco para "
                "ocultar el destino real a una inspección superficial."
            ),
        },
        "url.lure_domain": {
            "title": "Dominio construido con palabras señuelo de captura de credenciales",
            "description": (
                "El dominio registrado '{reg}' está ensamblado a partir de palabras señuelo "
                "de cuenta/verificación ({tokens}). Los servicios legítimos rara vez registran "
                "dominios genéricos de estilo 'secure-account-verify'."
            ),
            "recommendation": "Trata los dominios genéricos de verificación de cuenta como no fiables.",
        },
        "url.redirect_skipped": {
            "title": "Resolución de redirecciones omitida (requests no disponible)",
            "description": "Se habilitó la resolución de red pero 'requests' no está instalado.",
        },
        "url.redirect_error": {
            "title": "Falló la resolución de la redirección",
            "description": "La petición HEAD del enlace falló: {error}.",
        },
        "url.redirect_blocked_internal": {
            "title": "La redirección apunta a una dirección interna: bloqueada",
            "description": (
                "Un salto en la cadena de redirecciones de este enlace apuntaba a '{blocked_host}', "
                "que resuelve a una dirección privada/interna. Scop3 se negó a contactarla. Un "
                "enlace que redirige hacia dentro es un sello distintivo de un señuelo SSRF."
            ),
            "recommendation": "No resuelvas este enlace fuera de un entorno aislado y restringido.",
        },
        "url.redirect_blocked_host": {
            "title": "La redirección salió de la lista de permitidos: detenida",
            "description": (
                "La cadena de redirecciones intentó alcanzar '{blocked_host}', que no está en la "
                "host_allowlist configurada, así que la resolución se detuvo ahí."
            ),
        },
        "url.redirect_excessive": {
            "title": "Cadena de redirecciones excesiva",
            "description": "El enlace siguió redirigiendo más allá del límite de {max_redirects} saltos.",
        },
        "url.redirect_landing": {
            "title": "El enlace redirige a un host distinto",
            "description": (
                "El enlace resolvió (vía HEAD, sin renderizar página) de '{host0}' a un host "
                "de destino distinto '{final_host}'."
            ),
            "recommendation": "Puntúa el host de destino, no el envoltorio.",
        },
    },
    "en": {
        "url.dangerous_scheme": {
            "title": "Link uses a non-web scheme ({scheme}:)",
            "description": (
                "The link uses the '{scheme}:' scheme, which can smuggle inline "
                "payloads or script rather than navigate to a page."
            ),
            "recommendation": "Do not open. Inspect the inline payload in a sandbox.",
        },
        "url.brand_in_subdomain": {
            "title": "Brand name '{brand}' hidden in the subdomain",
            "description": (
                "'{brand}' appears as a subdomain label of the "
                "unrelated registered domain '{reg}'. The browser only trusts "
                "'{reg}'; the brand prefix is there to fool the human eye."
            ),
            "recommendation": "Treat as a spoof of {brand}. Do not enter credentials.",
        },
        "url.punycode_host": {
            "title": "Punycode (IDN) host — possible homoglyph spoof",
            "description": (
                "Host '{host}' is punycode-encoded (xn--). Internationalised "
                "domain names are frequently used to register visual lookalikes "
                "of brand domains."
            ),
            "recommendation": "Decode the IDN and compare it against the brand it imitates.",
        },
        "url.homoglyph_brand": {
            "title": "Homoglyph host resolves to brand '{hit}'",
            "description": (
                "Registered domain '{reg}' contains confusable characters; "
                "its ASCII skeleton '{reg_skel}' matches the brand '{hit}'. "
                "This is a visual impersonation of the real domain."
            ),
            "recommendation": "Treat as a spoof of {hit}. Block and report.",
        },
        "url.shortener": {
            "title": "Link hidden behind shortener '{reg}'",
            "description": (
                "The destination is masked by the URL shortener '{reg}'. The real "
                "landing page cannot be seen without following the redirect."
            ),
            "recommendation": (
                "Enable safe redirect resolution (url.allow_network + "
                "url.resolve_redirects) to reveal the destination."
            ),
        },
        "url.display_href_mismatch": {
            "title": "Displayed link text points to a different domain than the href",
            "description": (
                "The link text reads '{disp_host}' (domain '{disp_reg}') but the href "
                "actually goes to '{host}' (domain '{reg}'). The visible text is a decoy."
            ),
            "recommendation": "Do not click. The link does not go where it claims.",
        },
        "url.typosquat": {
            "title": "Domain looks like a typosquat of '{brand}'",
            "description": (
                "The domain label '{label}' is {dist} edit(s) from the brand "
                "'{brand}' — close enough to be a deliberate misspelling."
            ),
            "recommendation": "Verify against the real {brand} domain before trusting.",
        },
        "url.ip_host": {
            "title": "Link points to a raw IP address",
            "description": (
                "The host is a raw IP ({host}). "
                "Legitimate brands use named domains, not bare IPs."
            ),
            "recommendation": "Do not trust bare-IP links from external senders.",
        },
        "url.ip_host_private": {
            "title": "Link points to a raw IP address",
            "description": (
                "The host is a raw IP ({host}) — a private/internal address. "
                "Legitimate brands use named domains, not bare IPs."
            ),
            "recommendation": "Do not trust bare-IP links from external senders.",
        },
        "url.userinfo_authority": {
            "title": "Link embeds userinfo before the real host",
            "description": (
                "The authority contains '{userinfo}@' before the real host '{host}'. "
                "Everything before the '@' is ignored by the browser and is used to "
                "make the URL look like a trusted domain."
            ),
            "recommendation": "Read the host to the RIGHT of the '@'. This is a disguise.",
        },
        "url.excessive_subdomains": {
            "title": "Unusually deep subdomain chain",
            "description": (
                "The host has {count} subdomain labels ({labels}), a "
                "pattern used to bury a hostile registered domain or pad brand names."
            ),
        },
        "url.nonstandard_port": {
            "title": "Link uses a non-standard port ({port})",
            "description": (
                "The URL targets port {port} over {scheme}, "
                "unusual for a public brand endpoint."
            ),
        },
        "url.nonstandard_port_no_scheme": {
            "title": "Link uses a non-standard port ({port})",
            "description": (
                "The URL targets port {port} over an unknown scheme, "
                "unusual for a public brand endpoint."
            ),
        },
        "url.encoded_host": {
            "title": "Percent-encoding inside the host",
            "description": (
                "The host '{host}' contains percent-encoded bytes, a trick to "
                "obscure the true destination from casual inspection."
            ),
        },
        "url.lure_domain": {
            "title": "Domain built from credential-lure keywords",
            "description": (
                "The registered domain '{reg}' is assembled from account/verification "
                "lure words ({tokens}). Legitimate services rarely register "
                "such generic 'secure-account-verify' style domains."
            ),
            "recommendation": "Treat generic account-verification domains as untrusted.",
        },
        "url.redirect_skipped": {
            "title": "Redirect resolution skipped (requests unavailable)",
            "description": "Network resolution was enabled but 'requests' is not installed.",
        },
        "url.redirect_error": {
            "title": "Redirect resolution failed",
            "description": "HEAD request for the link failed: {error}.",
        },
        "url.redirect_blocked_internal": {
            "title": "Redirect targets an internal address — blocked",
            "description": (
                "A hop in this link's redirect chain pointed at '{blocked_host}', which "
                "resolves to a private/internal address. Scop3 refused to dial it. A "
                "link that redirects inward is a hallmark of an SSRF lure."
            ),
            "recommendation": "Do not resolve this link outside a locked-down sandbox.",
        },
        "url.redirect_blocked_host": {
            "title": "Redirect left the allowlist — stopped",
            "description": (
                "The redirect chain tried to reach '{blocked_host}', which is not on the "
                "configured host_allowlist, so resolution stopped there."
            ),
        },
        "url.redirect_excessive": {
            "title": "Excessive redirect chain",
            "description": "The link kept redirecting past the cap of {max_redirects} hops.",
        },
        "url.redirect_landing": {
            "title": "Link redirects to a different host",
            "description": (
                "The link resolved (via HEAD, no page rendered) from '{host0}' to a "
                "different landing host '{final_host}'."
            ),
            "recommendation": "Score the landing host, not the wrapper.",
        },
    },
}
