"""ES/EN catalog for the ``content`` analyzer namespace (body social-engineering cues).

``en`` mirrors the English strings in ``scop3/analyzers/content_nlp.py`` exactly (they remain
the source of truth on the Finding objects); ``es`` is a faithful es-ES translation. None of
these findings interpolate runtime values into title/description/recommendation, so no
placeholders are used.
"""

from __future__ import annotations

ENTRIES = {
    "es": {
        "content.credential_request": {
            "title": "El mensaje pide al destinatario que entregue credenciales u OTP",
            "description": (
                "El cuerpo solicita una contraseña, la confirmación de identidad o un código "
                "de un solo uso. Los proveedores legítimos no piden que facilites estos datos "
                "por correo; este es el objetivo que define la mayoría del phishing de "
                "credenciales."
            ),
            "recommendation": (
                "No introduzcas credenciales desde un enlace recibido por correo; accede "
                "directamente al proveedor y verifica por otro canal."
            ),
        },
        "content.authority_impersonation": {
            "title": "El cuerpo invoca una autoridad de confianza para presionar al destinatario",
            "description": (
                "El mensaje se hace pasar por una función de seguridad/informática o afirma una "
                "restricción de la cuenta para apropiarse de esa autoridad. Combinado con "
                "urgencia o una petición de credenciales, es una estructura de pretexto clásica."
            ),
            "recommendation": (
                "Confirma cualquier restricción de la cuenta a través del sitio o la app real "
                "del proveedor, no mediante el correo."
            ),
        },
        "content.urgency": {
            "title": "Presión temporal fabricada en el cuerpo del mensaje",
            "description": (
                "El cuerpo emplea lenguaje de plazos/urgencia para precipitar al destinatario "
                "y saltarse el escrutinio habitual. La urgencia por sí sola es una señal débil, "
                "pero corrobora otras señales de pretexto presentes en este mensaje."
            ),
            "recommendation": (
                "Trata los plazos artificiales como una señal de alarma; ve más despacio y "
                "verifica de forma independiente."
            ),
        },
        "content.threat": {
            "title": "Marco de miedo/consecuencias en el cuerpo del mensaje",
            "description": (
                "El cuerpo amenaza con la suspensión de la cuenta, la pérdida de acceso o "
                "acciones legales para forzar el cumplimiento, un rasgo característico del "
                "phishing coercitivo."
            ),
            "recommendation": (
                "No actúes ante amenazas recibidas por correo; verifica el estado de la cuenta "
                "directamente con el proveedor."
            ),
        },
        "content.financial_lure": {
            "title": "Cebo financiero en el cuerpo del mensaje",
            "description": (
                "El cuerpo ofrece como cebo un pago, factura, reembolso, premio o "
                "transferencia. El correo financiero legítimo existe, así que por sí solo se "
                "puntúa bajo y se eleva cuando se combina con pretexto o un saludo impersonal."
            ),
            "recommendation": (
                "Verifica cualquier factura o reembolso a través de tu cuenta con el proveedor, "
                "no mediante enlaces recibidos por correo."
            ),
        },
        "content.generic_greeting": {
            "title": "Saludo impersonal incoherente con una relación de cuenta real",
            "description": (
                "Un saludo genérico ('Estimado cliente') oculta que el remitente no conoce al "
                "destinatario. Débil por sí solo, pero un fuerte amplificador cuando el cuerpo "
                "también lleva urgencia, amenazas o una petición de credenciales/financiera."
            ),
            "recommendation": (
                "Desconfía del correo urgente e impersonal que dice provenir de un proveedor "
                "con el que tienes una cuenta."
            ),
        },
        "content.hidden_text": {
            "title": "Texto oculto detectado en el cuerpo HTML",
            "description": (
                "El HTML contiene texto estilizado para ser invisible a las personas "
                "(blanco sobre blanco, display:none, opacity:0 o font-size:0). Es una técnica "
                "de evasión deliberada: contenido dirigido a los filtros, no a los lectores."
            ),
            "recommendation": (
                "Inspecciona el código HTML en bruto; el contenido oculto suele llevar "
                "relleno de palabras clave o cargas útiles de evasión de filtros."
            ),
        },
        "content.embeddings_skipped": {
            "title": "Similitud de plantillas basada en embeddings omitida",
            "description": (
                "No se ejecutó la similitud semántica opcional frente a plantillas de phishing "
                "conocidas porque 'sentence-transformers' no está instalado. Las señales de "
                "palabras clave y estructurales sí se evaluaron."
            ),
            "recommendation": (
                "Instala el extra opcional para habilitarla: "
                "pip install 'scop3[embeddings]'."
            ),
        },
    },
    "en": {
        "content.credential_request": {
            "title": "Message asks the recipient to hand over credentials / OTP",
            "description": (
                "The body requests a password, identity confirmation, or a one-time "
                "code. Legitimate providers do not ask you to supply these in an email; "
                "this is the defining objective of most credential-phishing."
            ),
            "recommendation": (
                "Do not enter credentials from an emailed link; navigate to "
                "the provider directly and verify out of band."
            ),
        },
        "content.authority_impersonation": {
            "title": "Body invokes a trusted authority to pressure the recipient",
            "description": (
                "The message poses as a security/IT function or asserts an account "
                "restriction to borrow authority. Combined with urgency or a credential "
                "ask, this is a classic pretext structure."
            ),
            "recommendation": (
                "Confirm any account restriction through the provider's real "
                "site or app, not via the email."
            ),
        },
        "content.urgency": {
            "title": "Manufactured time pressure in the message body",
            "description": (
                "The body uses deadline/urgency language to rush the recipient past "
                "normal scrutiny. Urgency alone is weak signal, but it corroborates "
                "other pretext cues present in this message."
            ),
            "recommendation": (
                "Treat artificial deadlines as a red flag; slow down and "
                "verify independently."
            ),
        },
        "content.threat": {
            "title": "Fear / consequence framing in the message body",
            "description": (
                "The body threatens account suspension, loss of access, or legal "
                "action to coerce compliance — a hallmark of coercive phishing."
            ),
            "recommendation": (
                "Do not act on emailed threats; verify account status via "
                "the provider directly."
            ),
        },
        "content.financial_lure": {
            "title": "Financial bait in the message body",
            "description": (
                "The body dangles a payment, invoice, refund, prize, or transfer as "
                "bait. Legitimate financial mail exists, so this is scored low on its "
                "own and escalated when paired with pretext or an impersonal greeting."
            ),
            "recommendation": (
                "Verify any invoice/refund through your account with the "
                "provider, not through emailed links."
            ),
        },
        "content.generic_greeting": {
            "title": "Impersonal greeting inconsistent with a real account relationship",
            "description": (
                "A generic greeting ('Dear Customer') hides that the sender does not "
                "know the recipient. Weak alone, but a strong amplifier when the body "
                "also carries urgency, threats, or a credential/financial ask."
            ),
            "recommendation": (
                "Be wary of urgent, impersonal mail claiming to be from a "
                "provider you have an account with."
            ),
        },
        "content.hidden_text": {
            "title": "Hidden text detected in the HTML body",
            "description": (
                "The HTML contains text styled to be invisible to humans "
                "(white-on-white, display:none, opacity:0, or font-size:0). This is a "
                "deliberate evasion technique — content aimed at filters, not readers."
            ),
            "recommendation": (
                "Inspect the raw HTML source; hidden content often carries "
                "keyword-stuffing or filter-evasion payloads."
            ),
        },
        "content.embeddings_skipped": {
            "title": "Embeddings-based template similarity skipped",
            "description": (
                "Optional semantic similarity against known phishing templates was "
                "not run because 'sentence-transformers' is not installed. Keyword and "
                "structural cues were still evaluated."
            ),
            "recommendation": (
                "Install the optional extra to enable it: "
                "pip install 'scop3[embeddings]'."
            ),
        },
    },
}
