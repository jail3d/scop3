"""ES/EN translation catalog for the ``header`` analyzer namespace (header_forensics).

The ``en`` entries mirror the current English strings in
``scop3/analyzers/header_forensics.py`` byte-for-byte (with ``{placeholders}`` where the
Finding interpolates runtime values via ``i18n_params``). The ``es`` entries are a faithful,
natural es-ES translation carrying the same placeholders.
"""

from __future__ import annotations

ENTRIES = {
    "es": {
        "header.received_path": {
            "title": "Ruta de entrega reconstruida",
            "description": "El mensaje atravesó {hop_count} salto(s), del más reciente al más antiguo.",
        },
        "header.received_missing_timestamp": {
            "title": "Salto(s) Received sin marca de tiempo",
            "description": (
                "Uno o más saltos no llevan una fecha analizable, por lo que la "
                "temporización entre saltos no puede validarse en esos segmentos."
            ),
            "recommendation": "Considera desconocidas las conclusiones de temporización sobre estos saltos.",
        },
        "header.received_negative_delay": {
            "title": "Viaje en el tiempo en la ruta de entrega",
            "description": (
                "El salto {hop_index} está fechado {abs_seconds}s *antes* que el salto más "
                "antiguo situado debajo. Un salto más reciente no puede preceder a uno más "
                "antiguo; probablemente se falsificó o reordenó una cabecera Received."
            ),
            "recommendation": "Desconfía de los saltos en este punto de la cadena o por encima de él.",
        },
        "header.received_huge_gap": {
            "title": "Gran intervalo entre saltos de entrega",
            "description": (
                "El salto {hop_index} quedó {hours}h después del salto anterior. Una "
                "permanencia inusualmente larga puede indicar un mensaje aparcado o "
                "manipulado."
            ),
        },
        "header.received_private_zigzag": {
            "title": "Zigzag de saltos público->privado->público",
            "description": (
                "Aparece una IP privada/reservada entre dos saltos públicos. El tránsito por "
                "Internet no da rodeos por el espacio de direcciones privadas; probablemente "
                "se inyectó una cabecera Received."
            ),
            "recommendation": "Audita manualmente el salto con IP privada y sus vecinos.",
        },
        "header.received_private_origin": {
            "title": "IP privada en el origen público esperado",
            "description": (
                "El salto más antiguo presenta una IP de origen privada/reservada "
                "({from_ip}) donde se espera un remitente público de Internet."
            ),
        },
        "header.spf_fail": {
            "title": "SPF declarado como fallo",
            "description": (
                "El MTA receptor informó de SPF=fail: la IP emisora no está autorizada para "
                "el dominio del envelope-from."
            ),
            "recommendation": "No confíes en el remitente del sobre; probablemente suplantado.",
        },
        "header.spf_softfail": {
            "title": "SPF declarado como softfail",
            "description": (
                "SPF=softfail: la política del dominio desaconseja pero no prohíbe esta IP "
                "emisora (~all)."
            ),
        },
        "header.dkim_unverified": {
            "title": "DKIM declarado {declared_dkim}",
            "description": (
                "Ninguna firma DKIM válida avala este mensaje: o está ausente (none) o falló "
                "la verificación criptográfica (fail)."
            ),
        },
        "header.dmarc_fail": {
            "title": "DMARC declarado como fallo",
            "description": (
                "DMARC=fail: no se cumplió la política publicada del dominio From, lo que "
                "significa que ni un SPF alineado ni un DKIM alineado autenticaron al "
                "remitente visible."
            ),
            "recommendation": "Rechaza/pon en cuarentena; el remitente visible no está autenticado.",
        },
        "header.dmarc_fail_brandy": {
            "title": "DMARC declarado como fallo",
            "description": (
                "DMARC=fail: no se cumplió la política publicada del dominio From, lo que "
                "significa que ni un SPF alineado ni un DKIM alineado autenticaron al "
                "remitente visible. La dirección From suplanta a una marca conocida, lo que "
                "convierte esto en una falsificación de dominio de manual."
            ),
            "recommendation": "Rechaza/pon en cuarentena; el remitente visible no está autenticado.",
        },
        "header.auth_revalidation_skipped": {
            "title": "Revalidación de autenticación independiente omitida",
            "description": (
                "Se recurre a los veredictos SPF/DKIM/DMARC declarados. La revalidación "
                "independiente no fue posible ({reasons}). Instala scop3[headers] (pyspf, "
                "dkimpy, dnspython) y proporciona los bytes crudos del mensaje para recalcular "
                "la autenticación de forma independiente."
            ),
            "recommendation": "pip install 'scop3[headers]' para habilitar la revalidación.",
        },
        "header.from_returnpath_mismatch": {
            "title": "Los dominios de From y Return-Path divergen",
            "description": (
                "El From visible es '{from_domain}' pero los rebotes (Return-Path / remitente "
                "del sobre) van a '{return_path_domain}'. Los remitentes legítimos suelen "
                "alinearlos; la divergencia es un indicio habitual de suplantación/reenvío."
            ),
        },
        "header.replyto_mismatch": {
            "title": "El dominio de Reply-To difiere del de From",
            "description": (
                "Las respuestas se enrutarían a '{reply_to_domain}', no al propio dominio del "
                "remitente '{from_domain}'. Esto desvía las respuestas de forma silenciosa y "
                "es una táctica frecuente de BEC / phishing."
            ),
        },
        "header.sender_mismatch": {
            "title": "El dominio de Sender difiere del de From",
            "description": (
                "La cabecera Sender ('{sender_domain}') difiere de From ('{from_domain}'). "
                "Habitual en listas de correo, pero digno de mención en correo inesperado."
            ),
        },
        "header.display_name_brand_spoof": {
            "title": "El nombre visible suplanta a '{brand}'",
            "description": (
                "El nombre visible del From '{from_name}' invoca la marca '{brand}', pero el "
                "dominio emisor '{from_domain}' no le pertenece. Suplantación de nombre "
                "visible clásica."
            ),
            "recommendation": "Verifica al remitente por otra vía antes de actuar.",
        },
        "header.lookalike_sender_domain_homoglyph": {
            "title": "El dominio emisor se parece a '{brand}'",
            "description": (
                "El dominio emisor '{from_domain}' contiene una etiqueta '{matched_label}' que "
                "coincide con la marca '{brand}' mediante sustitución de homoglifos/leet. "
                "Probablemente un dominio de suplantación typosquat/parecido."
            ),
            "recommendation": "Trátalo como suplantación de la marca.",
        },
        "header.lookalike_sender_domain_edits": {
            "title": "El dominio emisor se parece a '{brand}'",
            "description": (
                "El dominio emisor '{from_domain}' contiene una etiqueta '{matched_label}' que "
                "coincide con la marca '{brand}' con {edit_distance} edición(es). Probablemente "
                "un dominio de suplantación typosquat/parecido."
            ),
            "recommendation": "Trátalo como suplantación de la marca.",
        },
    },
    "en": {
        "header.received_path": {
            "title": "Reconstructed delivery path",
            "description": "Message traversed {hop_count} hop(s), newest first.",
        },
        "header.received_missing_timestamp": {
            "title": "Received hop(s) without a timestamp",
            "description": (
                "One or more hops carry no parseable date, so inter-hop timing "
                "cannot be validated for those segments."
            ),
            "recommendation": "Treat timing-based conclusions on these hops as unknown.",
        },
        "header.received_negative_delay": {
            "title": "Time travel in delivery path",
            "description": (
                "Hop {hop_index} is timestamped {abs_seconds}s *before* the older "
                "hop below it. A newer hop cannot precede an older one; a "
                "Received header was likely forged or reordered."
            ),
            "recommendation": "Distrust hops at/above this point in the chain.",
        },
        "header.received_huge_gap": {
            "title": "Large gap between delivery hops",
            "description": (
                "Hop {hop_index} sat {hours}h after the previous hop. "
                "Unusually long dwell can indicate a parked or spliced message."
            ),
        },
        "header.received_private_zigzag": {
            "title": "Public->private->public hop zig-zag",
            "description": (
                "A private/reserved IP appears between two public hops. Internet "
                "transit does not detour through private address space; a "
                "Received header was likely injected."
            ),
            "recommendation": "Manually audit the private-IP hop and its neighbours.",
        },
        "header.received_private_origin": {
            "title": "Private IP at expected public origin",
            "description": (
                "The oldest hop presents a private/reserved source IP "
                "({from_ip}) where a public internet sender is expected."
            ),
        },
        "header.spf_fail": {
            "title": "Declared SPF fail",
            "description": (
                "The receiving MTA reported SPF=fail: the sending IP is not "
                "authorised for the envelope-from domain."
            ),
            "recommendation": "Do not trust the envelope sender; likely spoofed.",
        },
        "header.spf_softfail": {
            "title": "Declared SPF softfail",
            "description": (
                "SPF=softfail: the domain's policy discourages but does not "
                "forbid this sending IP (~all)."
            ),
        },
        "header.dkim_unverified": {
            "title": "Declared DKIM {declared_dkim}",
            "description": (
                "No valid DKIM signature vouches for this message: it is either "
                "absent (none) or failed cryptographic verification (fail)."
            ),
        },
        "header.dmarc_fail": {
            "title": "Declared DMARC fail",
            "description": (
                "DMARC=fail: the From-domain's published policy was not satisfied, "
                "meaning neither an aligned SPF nor an aligned DKIM authenticated the "
                "visible sender."
            ),
            "recommendation": "Reject/quarantine; the visible sender is unauthenticated.",
        },
        "header.dmarc_fail_brandy": {
            "title": "Declared DMARC fail",
            "description": (
                "DMARC=fail: the From-domain's published policy was not satisfied, "
                "meaning neither an aligned SPF nor an aligned DKIM authenticated the "
                "visible sender. The From address impersonates a known brand, which makes "
                "this a textbook domain-spoof."
            ),
            "recommendation": "Reject/quarantine; the visible sender is unauthenticated.",
        },
        "header.auth_revalidation_skipped": {
            "title": "Independent auth revalidation skipped",
            "description": (
                "Falling back to the declared SPF/DKIM/DMARC verdicts. Independent "
                "revalidation was not possible ({reasons}). Install scop3[headers] (pyspf, "
                "dkimpy, dnspython) and provide raw message bytes to recompute authentication "
                "independently."
            ),
            "recommendation": "pip install 'scop3[headers]' to enable revalidation.",
        },
        "header.from_returnpath_mismatch": {
            "title": "From and Return-Path domains diverge",
            "description": (
                "Visible From is '{from_domain}' but bounces (Return-Path / envelope "
                "sender) go to '{return_path_domain}'. Legitimate senders normally align these; "
                "divergence is a common spoofing/relay tell."
            ),
        },
        "header.replyto_mismatch": {
            "title": "Reply-To domain differs from From",
            "description": (
                "Replies would be routed to '{reply_to_domain}', not the sender's own "
                "domain '{from_domain}'. This silently diverts responses and is a "
                "frequent BEC / phishing tactic."
            ),
        },
        "header.sender_mismatch": {
            "title": "Sender domain differs from From",
            "description": (
                "The Sender header ('{sender_domain}') differs from From ('{from_domain}'). "
                "Common for mailing lists, but worth noting on unexpected mail."
            ),
        },
        "header.display_name_brand_spoof": {
            "title": "Display name impersonates '{brand}'",
            "description": (
                "The From display name '{from_name}' invokes the brand "
                "'{brand}', but the sending domain '{from_domain}' does not belong "
                "to it. Classic display-name spoofing."
            ),
            "recommendation": "Verify the sender out-of-band before acting.",
        },
        "header.lookalike_sender_domain_homoglyph": {
            "title": "Sender domain looks like '{brand}'",
            "description": (
                "The sending domain '{from_domain}' contains a label '{matched_label}' that "
                "matches the brand '{brand}' via homoglyph/leet substitution. Likely a "
                "typosquat/lookalike impersonation domain."
            ),
            "recommendation": "Treat as impersonation of the brand.",
        },
        "header.lookalike_sender_domain_edits": {
            "title": "Sender domain looks like '{brand}'",
            "description": (
                "The sending domain '{from_domain}' contains a label '{matched_label}' that "
                "matches the brand '{brand}' via {edit_distance} edit(s). Likely a "
                "typosquat/lookalike impersonation domain."
            ),
            "recommendation": "Treat as impersonation of the brand.",
        },
    },
}
