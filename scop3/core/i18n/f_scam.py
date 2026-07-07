"""ES/EN catalog for the ``scam`` analyzer namespace (messaging-scam pattern library).

The ``en`` entries mirror the English currently emitted inline by
``scop3/analyzers/scam_patterns.py`` (the source of truth); the ``es`` entries are a faithful
es-ES translation. Placeholders (``{name}``) map to the ``i18n_params`` set on each Finding.
"""

from __future__ import annotations

ENTRIES = {
    "es": {
        "scam.parcel_smishing": {
            "title": "Guion de smishing de paquetería (tasa de mensajería / paquete retenido)",
            "description": (
                "El mensaje imita a una empresa de mensajería (Correos/DHL/SEUR/Amazon…) y "
                "afirma que hay un paquete retenido o no entregable que requiere una pequeña "
                "tasa o reprogramar la entrega a través de un enlace, el fraude por SMS/WhatsApp "
                "dominante en España. Las empresas de mensajería reales no cobran tasas aduaneras "
                "mediante un enlace enviado por mensaje."
            ),
            "recommendation": (
                "No pagues ni abras el enlace. Haz el seguimiento del paquete solo desde la "
                "app o web oficial de la empresa de mensajería, escrita a mano."
            ),
        },
        "scam.bank_otp_bizum": {
            "title": "Guion de fraude bancario / OTP / Bizum",
            "description": (
                "El mensaje suplanta a un banco o pasarela de pago (Bizum, Santander, BBVA, "
                "CaixaBank, PayPal…) y presiona al destinatario para que comparta un OTP, "
                "«confirme sus datos» o mueva dinero. Los bancos nunca solicitan códigos de un "
                "solo uso ni transferencias por vías no oficiales."
            ),
            "recommendation": (
                "Nunca compartas un OTP ni confirmes datos a través de un enlace. Contacta con "
                "el banco mediante su app oficial o el número que figura en tu tarjeta."
            ),
        },
        "scam.family_in_distress": {
            "title": "Estafa del familiar en apuros / número nuevo («hijo en apuros»)",
            "description": (
                "El mensaje se hace pasar por un familiar cercano que escribe desde un número "
                "nuevo o desconocido (móvil roto) y pide dinero con urgencia, normalmente un "
                "Bizum o una transferencia, a menudo con una petición de secreto. Este guion del "
                "«hijo en apuros» es uno de los principales fraudes por WhatsApp/SMS en España."
            ),
            "recommendation": (
                "Llama al familiar a su número conocido antes de enviar nada. Verifícalo con "
                "una pregunta que solo esa persona podría responder."
            ),
        },
        "scam.investment_crypto": {
            "title": "Cebo de inversión / cripto con «rentabilidad garantizada»",
            "description": (
                "El mensaje promete una rentabilidad garantizada o poco realista con cripto o "
                "trading. La ganancia garantizada no existe; este es el gancho inicial del "
                "«pig butchering» y del fraude del falso bróker."
            ),
            "recommendation": (
                "Ignora las ofertas de inversión no solicitadas; verifica cualquier «bróker» en "
                "el registro de la CNMV antes de operar."
            ),
        },
        "scam.prize_lottery": {
            "title": "Cebo de premio / lotería / tarjeta regalo",
            "description": (
                "El mensaje afirma que el destinatario ha ganado un premio, una lotería o una "
                "tarjeta regalo en los que nunca participó, un gancho de pago por adelantado o "
                "de robo de datos."
            ),
            "recommendation": (
                "No puedes ganar una lotería en la que nunca participaste. No hagas clic ni "
                "facilites ningún dato personal o de pago."
            ),
        },
        "scam.tech_support": {
            "title": "Falso soporte técnico / alerta «tu dispositivo está infectado»",
            "description": (
                "El mensaje afirma que el dispositivo del destinatario está infectado o "
                "comprometido y le insta a llamar a un número o hacer clic en un enlace para "
                "recibir «soporte», una clásica estafa de soporte técnico para hacerse con "
                "acceso remoto o con un pago."
            ),
            "recommendation": (
                "Los proveedores legítimos no te contactan por iniciativa propia por "
                "infecciones. No llames al número ni concedas acceso remoto."
            ),
        },
        "scam.romance": {
            "title": "Guion de estafa romántica (afecto + petición de dinero posterior)",
            "description": (
                "El mensaje combina un lenguaje romántico o afectuoso con una premisa de nunca "
                "haberse conocido (soldado destinado, atrapado en el extranjero, viudo/a) que "
                "deriva en una petición de dinero, el patrón de la estafa romántica."
            ),
            "recommendation": (
                "Nunca envíes dinero a alguien que no hayas conocido en persona. Haz una "
                "búsqueda inversa de sus fotos."
            ),
        },
        "scam.fake_job": {
            "title": "Oferta de empleo falsa (captación de mula financiera / dinero fácil)",
            "description": (
                "El mensaje anuncia ganancias fáciles poco creíbles, teletrabajo sin "
                "experiencia o un puesto de «agente de pagos», captación para el blanqueo de "
                "dinero como mula o una estafa de empleo con pago por adelantado."
            ),
            "recommendation": (
                "No aceptes puestos que canalicen dinero a través de tu cuenta. Verifica al "
                "empleador de forma independiente."
            ),
        },
        "scam.fake_rental": {
            "title": "Estafa de alquiler falso (fianza antes de visitar)",
            "description": (
                "El anuncio o mensaje pide una fianza o depósito antes de la visita, con el "
                "propietario convenientemente en el extranjero e incapaz de enseñar la "
                "vivienda, el patrón del alquiler falso con pago por adelantado."
            ),
            "recommendation": (
                "Nunca pagues una fianza antes de visitar en persona. Las peticiones de pago "
                "fuera de la plataforma son una señal de alarma."
            ),
        },
        "scam.qr_url": {
            "title": "El código QR de la imagen enlaza fuera (posible quishing)",
            "description": (
                "La captura contiene un código QR que resuelve a un enlace. Los códigos QR "
                "ocultan el destino al ojo humano y cada vez más dirigen a las víctimas a "
                "páginas de credenciales o de pago («quishing»). Puntúa el host de destino más "
                "abajo."
            ),
            "recommendation": (
                "No escanees el QR. Lee el host de destino antes de confiar en él."
            ),
        },
        "scam.patterns_skipped": {
            "title": "Análisis de patrones de estafa omitido",
            "description": "Se omitió la puntuación de patrones de estafa: {reason}.",
        },
    },
    "en": {
        "scam.parcel_smishing": {
            "title": "Parcel-delivery smishing script (courier fee / held package)",
            "description": (
                "The message mimics a courier (Correos/DHL/SEUR/Amazon…) claiming a held "
                "or undeliverable parcel that needs a small fee or a redelivery reschedule "
                "through a link — the dominant SMS/WhatsApp fraud in Spain. Real couriers "
                "do not collect customs fees via a texted link."
            ),
            "recommendation": (
                "Do not pay or open the link. Track the parcel only from the "
                "courier's official app/site typed by hand."
            ),
        },
        "scam.bank_otp_bizum": {
            "title": "Bank / OTP / Bizum fraud script",
            "description": (
                "The message impersonates a bank or payment rail (Bizum, Santander, BBVA, "
                "CaixaBank, PayPal…) and pushes the recipient to share an OTP, 'confirm "
                "their data', or move money. Banks never request one-time codes or "
                "transfers out of band."
            ),
            "recommendation": (
                "Never share an OTP or confirm data via a link. Contact the "
                "bank through its official app or the number on your card."
            ),
        },
        "scam.family_in_distress": {
            "title": "Family-in-distress / new-number scam ('hijo en apuros')",
            "description": (
                "The message poses as a close relative writing from a new/unknown number "
                "(broken phone) and urgently asks for money — typically a Bizum or "
                "transfer — often with a plea for secrecy. This 'hijo en apuros' script is "
                "a top WhatsApp/SMS fraud in Spain."
            ),
            "recommendation": (
                "Call the relative on their known number before sending "
                "anything. Verify with a question only they could answer."
            ),
        },
        "scam.investment_crypto": {
            "title": "Investment / crypto 'guaranteed returns' lure",
            "description": (
                "The message promises guaranteed or unrealistic returns from crypto or "
                "trading. Guaranteed profit does not exist; this is the entry hook of "
                "pig-butchering and fake-broker fraud."
            ),
            "recommendation": (
                "Ignore unsolicited investment offers; verify any 'broker' "
                "against the CNMV register before engaging."
            ),
        },
        "scam.prize_lottery": {
            "title": "Prize / lottery / gift-card lure",
            "description": (
                "The message claims the recipient won a prize, lottery, or gift card they "
                "never entered — an advance-fee / data-harvesting hook."
            ),
            "recommendation": (
                "You cannot win a lottery you never entered. Do not click or "
                "provide any personal or payment details."
            ),
        },
        "scam.tech_support": {
            "title": "Fake tech-support / 'your device is infected' scare",
            "description": (
                "The message claims the recipient's device is infected/compromised and "
                "urges calling a number or clicking a link for 'support' — a classic "
                "tech-support scam to seize remote access or payment."
            ),
            "recommendation": (
                "Legitimate vendors do not cold-contact you about infections. "
                "Do not call the number or grant remote access."
            ),
        },
        "scam.romance": {
            "title": "Romance-scam script (affection + eventual money ask)",
            "description": (
                "The message pairs romantic/affectionate language with a never-met "
                "premise (deployed soldier, stuck abroad, widow) leading toward a money "
                "request — the romance-scam pattern."
            ),
            "recommendation": (
                "Never send money to someone you have not met in person. Reverse-"
                "image-search their photos."
            ),
        },
        "scam.fake_job": {
            "title": "Fake job offer (money-mule / easy-money recruitment)",
            "description": (
                "The message advertises implausible easy earnings, work-from-home with no "
                "experience, or a 'payment agent' role — recruitment for money-muling or "
                "an advance-fee job scam."
            ),
            "recommendation": (
                "Do not accept roles that route money through your account. "
                "Verify the employer independently."
            ),
        },
        "scam.fake_rental": {
            "title": "Fake rental (deposit-before-viewing) scam",
            "description": (
                "The listing/message asks for a deposit or 'fianza' before viewing, with "
                "the owner conveniently abroad and unable to show the property — the fake-"
                "rental advance-fee pattern."
            ),
            "recommendation": (
                "Never pay a deposit before viewing in person. Off-platform "
                "payment requests are a red flag."
            ),
        },
        "scam.qr_url": {
            "title": "QR code in the image links out (possible quishing)",
            "description": (
                "The screenshot contains a QR code that resolves to a link. QR codes hide the "
                "destination from the human eye and increasingly route victims to credential or "
                "payment pages ('quishing'). Score the destination host below."
            ),
            "recommendation": (
                "Do not scan the QR. Read the destination host before trusting it."
            ),
        },
        "scam.patterns_skipped": {
            "title": "Scam-pattern analysis skipped",
            "description": "Scam-pattern scoring was skipped: {reason}.",
        },
    },
}
