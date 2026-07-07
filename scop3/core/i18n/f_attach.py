"""ES/EN translation catalog for the ``attach`` analyzer namespace (attachment_analyzer).

The ``en`` entries mirror the current English strings in
``scop3/analyzers/attachment_analyzer.py`` byte-for-byte (with ``{placeholders}`` where the
Finding interpolates runtime values via ``i18n_params``). The ``es`` entries are a faithful,
natural es-ES translation carrying the same placeholders.

Technical tokens are left untranslated on purpose: filenames/extensions, magic-byte families,
VBA trigger/keyword names, PDF tokens, vbaProject.bin, OOXML/OLE, VirusTotal, config keys such
as ``max_scan_bytes`` and ``attachment.enable_virustotal``, and pip commands.
"""

from __future__ import annotations

ENTRIES = {
    "es": {
        "attach.none": {
            "title": "No hay adjuntos que analizar",
            "description": "El mensaje no lleva adjuntos no incrustados.",
        },
        "attach.inventory": {
            "title": "Adjunto inventariado: {name}",
            "description": (
                "{name} — declarado '{content_type}', "
                "magic detectado '{magic_type}', {size} bytes."
            ),
        },
        "attach.empty_or_truncated": {
            "title": "Adjunto vacío o truncado: {name}",
            "description": "El adjunto tiene cero bytes (truncado o eliminado); no se puede inspeccionar su contenido.",
            "recommendation": "Consigue el mensaje original; un cuerpo recortado puede ocultar la carga real.",
        },
        "attach.oversized": {
            "title": "El adjunto supera el límite de escaneo: {name}",
            "description": (
                "{size} bytes superan max_scan_bytes ({max_bytes}); "
                "se omite el análisis profundo del contenido."
            ),
            "recommendation": "Aumenta attachment.max_scan_bytes para inspeccionar archivos grandes.",
        },
        "attach.double_extension": {
            "title": "Doble extensión engañosa: {name}",
            "description": (
                "El nombre de archivo termina en una extensión ejecutable '.{final}' tras otra "
                "con aspecto de documento ('.{prev_ext}'). Disfraz clásico para engañar a "
                "quienes solo ven la primera extensión."
            ),
            "recommendation": "No lo abras. Trátalo como ejecutable; bloquéalo en la pasarela.",
        },
        "attach.executable_extension": {
            "title": "Adjunto ejecutable: {name}",
            "description": "El adjunto lleva una extensión directamente ejecutable '.{final}'.",
            "recommendation": "Los ejecutables casi nunca son adjuntos de correo legítimos.",
        },
        "attach.type_mismatch": {
            "title": "El tipo declarado no coincide con los bytes reales: {filename}",
            "description": (
                "La extensión '.{final}' implica {expected}, pero los bytes iniciales "
                "identifican un archivo '{magic_type}'. Probablemente la etiqueta está "
                "falsificada para eludir filtros o engañar al destinatario."
            ),
            "recommendation": "Fíate de los magic bytes, no de la extensión. Ponlo en cuarentena.",
        },
        "attach.zip_unreadable": {
            "title": "Contenedor ZIP ilegible: {name}",
            "description": "Los bytes empiezan como un ZIP pero no se pudo listar el archivo: {error}.",
        },
        "attach.macro_autoexec_with_primitive": {
            "title": "Macro de autoejecución con primitiva de ejecución: {name}",
            "description": (
                "vbaProject.bin contiene disparador(es) de autoejecución {autoexec} junto con "
                "palabra(s) clave de ejecución {suspicious}. Un procedimiento de autoejecución "
                "(p. ej. AutoOpen / Document_Open) se ejecuta en cuanto se abre el documento, y "
                "la palabra clave asociada le da un modo de lanzar código: el patrón clásico de "
                "macro-dropper. Detectado escaneando bytes; no se ejecutó nada."
            ),
            "recommendation": "No habilites el contenido. Detona solo en un sandbox aislado.",
        },
        "attach.macro_autoexec": {
            "title": "Disparador de macro de autoejecución: {name}",
            "description": (
                "vbaProject.bin contiene disparador(es) de autoejecución {autoexec} que se "
                "ejecutan automáticamente al abrir el documento. Detectado mediante escaneo "
                "estático de bytes; no se ejecutó nada."
            ),
            "recommendation": "Trata por defecto como hostil todo documento con macros recibido por correo.",
        },
        "attach.macro_present": {
            "title": "Macro de Office presente: {name}",
            "description": (
                "El documento OOXML incrusta un proyecto VBA (vbaProject.bin). No se observó "
                "ningún disparador de autoejecución en un escaneo estático, pero las macros son "
                "un vehículo habitual de carga maliciosa."
            ),
            "recommendation": "Verifica al remitente; no habilites macros salvo que estés seguro.",
        },
        "attach.macro_olevba": {
            "title": "Macro VBA analizada estáticamente (olevba): {filename}",
            "description": (
                "olevba extrajo disparadores de autoejecución {triggers} y palabras clave "
                "sospechosas {keywords} sin ejecutar el código."
            ),
            "recommendation": "No habilites el contenido. Detona en sandbox para confirmar el comportamiento.",
        },
        "attach.archive_encrypted": {
            "title": "Archivo protegido con contraseña: {name}",
            "description": (
                "El archivo está cifrado, por lo que su contenido no puede inspeccionarse de "
                "forma estática. Los archivos protegidos con contraseña se usan con frecuencia "
                "para colar malware ante los escáneres (la contraseña se facilita en el cuerpo "
                "del correo)."
            ),
            "recommendation": "No se puede inspeccionar. Trátalo con recelo; la contraseña en el cuerpo es un indicio.",
        },
        "attach.archive_executable_entry": {
            "title": "El archivo contiene entradas ejecutables/con disfraz: {name}",
            "description": (
                "Entradas del zip con extensiones ejecutables o dobles: {bad_entries}. "
                "Archivar un ejecutable es una forma habitual de eludir los filtros de adjuntos."
            ),
            "recommendation": "Bloquéalo. No lo extraigas ni lo ejecutes.",
        },
        "attach.archive_nested": {
            "title": "Archivo anidado dentro de {name}",
            "description": (
                "El archivo contiene otro(s) archivo(s): {nested}. El anidamiento se usa para "
                "entorpecer a los escáneres y ocultar cargas."
            ),
        },
        "attach.ole_macro_autoexec": {
            "title": "Indicadores de macro de Office heredado: {filename}",
            "description": (
                "Documento OLE heredado con disparador(es) de autoejecución {autoexec} en su "
                "flujo de bytes: se ejecuta automáticamente al abrir. Detectado estáticamente."
            ),
            "recommendation": "No habilites las macros. Verifica al remitente por otra vía.",
        },
        "attach.ole_macro_present": {
            "title": "Indicadores de macro de Office heredado: {filename}",
            "description": (
                "El documento OLE heredado parece contener almacenamiento de macros VBA "
                "(formato Office 97-2003), un portador clásico de malware por macros."
            ),
            "recommendation": "No habilites las macros. Verifica al remitente por otra vía.",
        },
        "attach.pdf_active_content": {
            "title": "PDF con contenido activo/incrustado: {filename}",
            "description": (
                "El escaneo estático de bytes encontró token(s) peligroso(s) de PDF {found}. "
                "/OpenAction y /AA se autoejecutan al abrir; /JavaScript, /JS y /Launch ejecutan "
                "código o programas; /EmbeddedFile puede transportar una carga. No se renderizó "
                "ningún PDF."
            ),
            "recommendation": "Ábrelo solo en un visor aislado con JavaScript deshabilitado.",
        },
        "attach.vt_skipped": {
            "title": "Consulta a VirusTotal omitida (sin clave de API)",
            "description": (
                "attachment.enable_virustotal está activado pero no hay ninguna clave de API "
                "configurada en la variable de entorno '{key_env}'."
            ),
        },
        "attach.vt_error": {
            "title": "La consulta a VirusTotal falló",
            "description": "La consulta del hash dio error: {error}.",
        },
        "attach.vt_unknown": {
            "title": "Hash desconocido para VirusTotal",
            "description": "No se encontró ningún envío previo de este hash de archivo.",
        },
        "attach.vt_malicious": {
            "title": "VirusTotal: {malicious} motores marcan este archivo",
            "description": "{malicious} motores AV clasifican este hash como malicioso.",
            "recommendation": "Hash confirmado como malicioso. Bloquéalo y busca otros destinatarios.",
        },
        "attach.vt_clean": {
            "title": "VirusTotal: ningún motor marca este archivo",
            "description": "El hash es conocido en VirusTotal y actualmente lo marcan 0 motores.",
        },
        "attach.capabilities": {
            "title": "Análisis de adjuntos con el conjunto completo de herramientas",
            "description": "python-magic y oletools están instalados; se usa análisis estático mejorado.",
        },
        "attach.degraded": {
            "title": "Análisis de adjuntos degradado (faltan herramientas opcionales)",
            "description": (
                "Ejecutando alternativas de escaneo estático de bytes; no instalado(s): {missing}. "
                "Instálalas para una detección de tipos más rica y una extracción estructurada de "
                "VBA (pip install python-magic oletools)."
            ),
        },
    },
    "en": {
        "attach.none": {
            "title": "No attachments to analyze",
            "description": "The message carries no non-inline attachments.",
        },
        "attach.inventory": {
            "title": "Attachment inventoried: {name}",
            "description": (
                "{name} — declared '{content_type}', "
                "detected magic '{magic_type}', {size} bytes."
            ),
        },
        "attach.empty_or_truncated": {
            "title": "Empty or truncated attachment: {name}",
            "description": "Attachment has zero bytes (truncated or stripped); cannot inspect content.",
            "recommendation": "Obtain the original message; a stripped body may hide the real payload.",
        },
        "attach.oversized": {
            "title": "Attachment exceeds scan limit: {name}",
            "description": (
                "{size} bytes exceeds max_scan_bytes ({max_bytes}); "
                "skipping deep content parsing."
            ),
            "recommendation": "Raise attachment.max_scan_bytes to inspect large files.",
        },
        "attach.double_extension": {
            "title": "Deceptive double extension: {name}",
            "description": (
                "Filename ends in an executable extension '.{final}' behind a "
                "document-looking one ('.{prev_ext}'). Classic disguise to trick "
                "users who see only the first extension."
            ),
            "recommendation": "Do not open. Treat as executable; block at the gateway.",
        },
        "attach.executable_extension": {
            "title": "Executable attachment: {name}",
            "description": "Attachment carries a directly-executable extension '.{final}'.",
            "recommendation": "Executables are almost never legitimate email attachments.",
        },
        "attach.type_mismatch": {
            "title": "Declared type does not match real bytes: {filename}",
            "description": (
                "Extension '.{final}' implies {expected}, but the leading bytes "
                "identify a '{magic_type}' file. The label is likely forged to bypass "
                "filters or fool the recipient."
            ),
            "recommendation": "Trust the magic bytes, not the extension. Quarantine.",
        },
        "attach.zip_unreadable": {
            "title": "Unreadable ZIP container: {name}",
            "description": "Bytes start like a ZIP but the archive could not be listed: {error}.",
        },
        "attach.macro_autoexec_with_primitive": {
            "title": "Auto-executing macro with execution primitive: {name}",
            "description": (
                "vbaProject.bin contains autoexec trigger(s) {autoexec} together with "
                "execution keyword(s) {suspicious}. An autoexec procedure (e.g. AutoOpen / "
                "Document_Open) runs the moment the document opens, and the paired keyword "
                "gives it a way to launch code — the classic macro-dropper pattern. Detected "
                "by scanning bytes; nothing was executed."
            ),
            "recommendation": "Do not enable content. Detonate only in an isolated sandbox.",
        },
        "attach.macro_autoexec": {
            "title": "Auto-executing macro trigger: {name}",
            "description": (
                "vbaProject.bin contains autoexec trigger(s) {autoexec} that run automatically "
                "on document open. Detected via static byte scan; nothing was executed."
            ),
            "recommendation": "Treat macro-enabled documents from email as hostile by default.",
        },
        "attach.macro_present": {
            "title": "Office macro present: {name}",
            "description": (
                "The OOXML document embeds a VBA project (vbaProject.bin). No autoexec "
                "trigger was seen in a static scan, but macros are a common payload host."
            ),
            "recommendation": "Verify the sender; do not enable macros unless certain.",
        },
        "attach.macro_olevba": {
            "title": "VBA macro analyzed statically (olevba): {filename}",
            "description": (
                "olevba extracted autoexec triggers {triggers} and suspicious "
                "keywords {keywords} without executing the code."
            ),
            "recommendation": "Do not enable content. Sandbox-detonate to confirm behavior.",
        },
        "attach.archive_encrypted": {
            "title": "Password-protected archive: {name}",
            "description": (
                "Archive is encrypted, so its contents cannot be inspected statically. "
                "Password-protected archives are frequently used to smuggle malware past "
                "scanners (the password is supplied in the email body)."
            ),
            "recommendation": "Cannot inspect. Treat with suspicion; the password in-body is a tell.",
        },
        "attach.archive_executable_entry": {
            "title": "Archive contains executable/masquerading entries: {name}",
            "description": (
                "Zip entries with executable or double extensions: {bad_entries}. "
                "Archiving an executable is a common way to bypass attachment filters."
            ),
            "recommendation": "Block. Do not extract or run.",
        },
        "attach.archive_nested": {
            "title": "Nested archive inside {name}",
            "description": (
                "Archive contains further archive(s): {nested}. Nesting is used to "
                "frustrate scanners and hide payloads."
            ),
        },
        "attach.ole_macro_autoexec": {
            "title": "Legacy Office macro indicators: {filename}",
            "description": (
                "Legacy OLE document with autoexec trigger(s) {autoexec} in its byte stream — "
                "runs automatically on open. Detected statically."
            ),
            "recommendation": "Do not enable macros. Verify the sender out-of-band.",
        },
        "attach.ole_macro_present": {
            "title": "Legacy Office macro indicators: {filename}",
            "description": (
                "Legacy OLE document appears to contain VBA macro storage (Office 97-2003 format), "
                "a classic macro-malware carrier."
            ),
            "recommendation": "Do not enable macros. Verify the sender out-of-band.",
        },
        "attach.pdf_active_content": {
            "title": "PDF with active/embedded content: {filename}",
            "description": (
                "Static byte scan found dangerous PDF token(s) {found}. /OpenAction and /AA "
                "auto-run on open; /JavaScript, /JS and /Launch execute code or programs; "
                "/EmbeddedFile can carry a payload. No PDF was rendered."
            ),
            "recommendation": "Open only in a sandboxed viewer with JavaScript disabled.",
        },
        "attach.vt_skipped": {
            "title": "VirusTotal lookup skipped (no API key)",
            "description": (
                "attachment.enable_virustotal is on but no API key is set in the "
                "'{key_env}' environment variable."
            ),
        },
        "attach.vt_error": {
            "title": "VirusTotal lookup failed",
            "description": "Hash lookup errored: {error}.",
        },
        "attach.vt_unknown": {
            "title": "Hash unknown to VirusTotal",
            "description": "No prior submission of this file hash was found.",
        },
        "attach.vt_malicious": {
            "title": "VirusTotal: {malicious} engines flag this file",
            "description": "{malicious} AV engines classify this hash as malicious.",
            "recommendation": "Confirmed-bad hash. Block and hunt for other recipients.",
        },
        "attach.vt_clean": {
            "title": "VirusTotal: no engines flag this file",
            "description": "Hash is known to VirusTotal and currently flagged by 0 engines.",
        },
        "attach.capabilities": {
            "title": "Attachment analysis running with full toolset",
            "description": "python-magic and oletools are installed; using enhanced static analysis.",
        },
        "attach.degraded": {
            "title": "Attachment analysis degraded (optional tools missing)",
            "description": (
                "Running static byte-scan fallbacks; not installed: {missing}. "
                "Install for richer type detection and structured VBA extraction "
                "(pip install python-magic oletools)."
            ),
        },
    },
}
