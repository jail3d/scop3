# Scop3: verificador anti-fraude multicanal, explicable y offline-first

> **Una señal, no una prueba.** Scop3 analiza correos, capturas de chat/redes, URLs y dominios de
> forma 100 % **estática y pasiva**, funciona **sin conexión y sin registrarte en nada**, y explica
> *por qué* cada veredicto, con evidencias, factores contribuyentes y mapeo MITRE ATT&CK / D3FEND.

Autor: **pelud1n** (Juan Carlos Curras Gil) · Red/Purple Team · `github.com/jail3d/scop3`

---

## Índice

1. [Qué es Scop3](#1-qué-es-scop3)
2. [Filosofía y principios de diseño](#2-filosofía-y-principios-de-diseño)
3. [Inspiraciones](#3-inspiraciones)
4. [Arquitectura](#4-arquitectura)
5. [Canales soportados](#5-canales-soportados)
6. [Motor de detección: los 9 analizadores](#6-motor-de-detección-los-9-analizadores)
7. [Puntuación explicable (scoring)](#7-puntuación-explicable-scoring)
8. [OCR inteligente](#8-ocr-inteligente)
9. [Inteligencia de amenazas (threat intel)](#9-inteligencia-de-amenazas-threat-intel)
10. [Asistente LLM local](#10-asistente-llm-local)
11. [Informes (HTML / PDF)](#11-informes-html--pdf)
12. [Internacionalización (ES/EN)](#12-internacionalización-eses)
13. [Tecnologías utilizadas](#13-tecnologías-utilizadas)
14. [Instalación](#14-instalación)
15. [Uso por línea de comandos (CLI)](#15-uso-por-línea-de-comandos-cli)
16. [Uso por interfaz gráfica (consola web)](#16-uso-por-interfaz-gráfica-consola-web)
17. [API HTTP](#17-api-http)
18. [Configuración](#18-configuración)
19. [Seguridad, uso responsable y limitaciones](#19-seguridad-uso-responsable-y-limitaciones)
20. [Pruebas](#20-pruebas)
21. [Hoja de ruta](#21-hoja-de-ruta)
22. [Créditos y contacto](#22-créditos-y-contacto)

---

## 1. Qué es Scop3

**Scop3** es un motor de análisis forense **anti-fraude multicanal**: recibe un correo (`.eml`/`.msg`),
la captura de un chat de WhatsApp/SMS/Telegram, un perfil o web de una red social, o directamente una
URL/dominio, y emite un **veredicto explicable** (*benigno / sospechoso / probable phishing*) con una
puntuación 0-100 y el desglose de *por qué*.

Su ángulo diferencial es doble:

- **Multicanal de verdad.** El mismo motor entiende correo, capturas (vía OCR), web y URLs. Todo se
  normaliza a un modelo universal (`MessageArtifact`) y los **9 analizadores corren igual** sobre
  cualquier fuente.
- **Explicable y honesto.** Cada hallazgo lleva evidencia estructurada, confianza, recomendación y
  referencia a **MITRE ATT&CK / D3FEND**. La puntuación se descompone en *factores contribuyentes* para
  que un analista vea exactamente qué dimensión (cabeceras, URL, adjunto, pretexto…) movió el veredicto.
  Y la señal de "escrito por IA" es **probabilística y evadible**: una pista, nunca una prueba.

Además incorpora un **asistente conversacional opcional** (un analista de phishing local sobre Ollama)
que razona con las propias herramientas de Scop3, y genera **informes con marca** en HTML y PDF.

Todo pensado para que **cualquiera lo descargue y funcione sin registrarse en nada**: el núcleo corre
con dependencias ligeras, las capacidades pesadas son extras opcionales y todo lo que toca la red está
**apagado por defecto**.

---

## 2. Filosofía y principios de diseño

- **Estático y pasivo.** No se ejecutan macros, cargas útiles ni JavaScript; no se envían formularios ni
  credenciales; ningún adjunto se "detona". Analizar una muestra es de bajo riesgo por diseño.
- **Offline-first.** El núcleo y la reputación funcionan **sin conexión** (base local + snapshot
  embebido). Las comprobaciones en vivo (DNS/RDAP/CT/TLS/fetch) están **OFF por defecto** y, cuando se
  activan, van protegidas contra SSRF (validación de IP por salto, sin JS, con límite de tamaño).
- **Explicable > caja negra.** Reglas transparentes y auditables; el porqué siempre está a la vista.
- **La estructura manda sobre la vivacidad.** Una reputación desconocida **nunca baja el riesgo**: se
  reporta como "desconocida" y decide el humano. Un feed caído da "unknown", no "limpio".
- **Degradación elegante.** Si falta una dependencia opcional o no hay red, el analizador afectado emite
  un `INFO` explicando qué se saltó, y el análisis nunca se rompe ni oculta huecos.
- **Privacidad y cero fricción.** Sin cuentas, sin telemetría, sin claves para lo esencial. Los secretos
  (si los usas) se leen **solo de variables de entorno**, jamás del fichero de configuración ni de la UI.
- **Bilingüe (ES/EN).** Interfaz e informes en español por defecto, con selector a inglés en caliente.

---

## 3. Inspiraciones

- **Estética DEDSEC / 1-bit (Watch Dogs, hacktivismo DIY).** La identidad visual es sobria y brutalista:
  negro tinta `#0A0A0B`, hueso `#ECE7DB` y rojo sangre `#B5202C`, tipografía pixel *Silkscreen*, cromo
  estilo Win9x, texturas dither, scanlines/CRT y glitch de canal, **sin neón**.
- **"Entiendo el ataque tan bien que lo detecto".** El proyecto nace de estudiar phishing/scam a fondo y
  volcarlo en un **detector explicable**, en vez de publicar un motor de ataque.
- **Herramientas forenses y de threat intel de referencia** (dnstwist para typosquats, análisis de
  cabeceras/received-chain, feeds abiertos de phishing, taxonomías MITRE ATT&CK / D3FEND).
- **Detección de autoría por IA** (estilometría, burstiness, perplejidad) como señal orthogonal para la
  ola de fraude generado con modelos de lenguaje.

---

## 4. Arquitectura

**Pipeline** (orquestado en `scop3/pipeline.py`):

```
entrada (.eml/.msg | imagen | URL | texto)
        │
        ▼
  ingest / parser  ──►  MessageArtifact  (modelo universal, source_type: email/chat/web/social/url)
        │
        ▼
  9 analizadores  (cada uno: Artifact → list[Finding])
        │
        ▼
  risk_engine  (noisy-OR + atribución explicable)  ──►  AnalysisResult (score, verdict, contribuciones, IOCs)
        │
        ▼
  reporting  (HTML + PDF con marca, ES/EN)
```

**Modelo de datos universal** (`scop3/core/models.py`, pydantic v2):

- `MessageArtifact` / `EmailArtifact`: sobre (from/to/reply-to/return-path/sender), asunto/fechas,
  cuerpo (texto y HTML), `urls` (con `href` y `display_text` separados), adjuntos (nombre, MIME, tamaño,
  SHA-256, bytes), cabeceras, `received_chain` (saltos con IP/host/timestamps/delays), `auth_results`
  (SPF/DKIM/DMARC declarados y revalidados), y campos multicanal (`phones`, `handles`, `image_sha256`,
  `ocr_engine`, `ocr_confidence`, `ocr_theme`, `sender_hint`).
- `Finding`: `id` estable (p. ej. `HEADER_FROM_RETURNPATH_MISMATCH`), `category`, `severity`, `title`,
  `description`, `evidence`, `confidence`, `recommendation`, `tags`, `attack_technique` (MITRE),
  `defense_ref` (D3FEND) e `i18n_key`/`i18n_params` para traducción.
- `AnalysisResult`: `findings`, `score` (0-100), `verdict`, `contributions` (atribución por categoría),
  `authorship` (opcional), `summary`, `iocs`, `analyzer_status` (ok / skipped / degraded / error).

**Enumeraciones:** `Severity` (info/low/medium/high/critical) · `Verdict`
(benign/suspicious/likely_phishing) · `Category` (header/auth/url/attachment/content/ai_authorship/
scam/web/brand/intel/other) · `SourceType` (email/chat/web/social/url).

**Estructura de paquetes** (`scop3/`):

| Módulo | Rol |
|---|---|
| `core/` | Modelos, parser RFC822, config, dominios, IOCs, utilidades de texto, i18n, settings runtime |
| `ingest/` | Normalización multicanal → artefacto (OCR inteligente, layout, tipos) |
| `analyzers/` | Los 9 analizadores de detección |
| `intel/` | `ThreatIntelStore`: reputación offline-first (SQLite) + APIs opcionales con clave |
| `scoring/` | `risk_engine`: agregación noisy-OR + atribución explicable |
| `reporting/` | Informes HTML/PDF con marca + plantillas + assets servidos en `/assets` |
| `api/` | Servicio FastAPI: rutas de análisis + consola web |
| `llm/` | Asistente local opcional (cliente Ollama/OpenAI/mock, herramientas, sesiones, búsqueda web) |
| `eval/` | Benchmark sintético + métricas (ROC, matriz de confusión) |
| `pipeline.py` · `cli.py` | Orquestación y línea de comandos |

---

## 5. Canales soportados

- **Correo** (`.eml` RFC822, `.msg` de Outlook con el extra `[msg]`): forense de cabeceras completo,
  URLs, adjuntos, pretexto y autoría IA.
- **Chat / redes (capturas)**: OCR inteligente de WhatsApp/SMS/Telegram, DMs o perfiles → biblioteca de
  patrones de estafa (ES+EN), URLs, marca e intel.
- **Web / URL**: verificación de dominio contra plataformas oficiales, typosquat/homoglifos y, si lo
  activas, DNS/RDAP/TLS/CT y estructura segura de la página.

Sea cual sea el origen, todo se normaliza al mismo `MessageArtifact` y **los 9 analizadores corren igual**.

---

## 6. Motor de detección: los 9 analizadores

Orden fijo del pipeline: cabeceras → URLs → adjuntos → contenido → autoría IA → estafa → marca → web en
vivo → threat intel. Cada analizador va envuelto en `try/except`: si falla, se registra en
`analyzer_status` y el análisis continúa.

### 6.1 Forense de cabeceras (`header_forensics`)
Reconstruye la **cadena Received** y valida autenticación.
- **Ruta de entrega:** `HEADER_RECEIVED_PATH` (info), saltos sin fecha, **delay negativo** ("viaje en el
  tiempo", MEDIUM), hueco >6 h, **zigzag de IP privada** entre públicas (inyección de cabeceras), origen
  privado.
- **Autenticación declarada:** `HEADER_SPF_FAIL` / `SPF_SOFTFAIL`, `HEADER_DKIM_UNVERIFIED`,
  `HEADER_DMARC_FAIL` (HIGH si el `From` es una marca).
- **Revalidación independiente** (opcional, extra `[headers]`): SPF/DKIM/DMARC re-verificados; si faltan
  deps o los bytes RFC822, se emite `HEADER_AUTH_REVALIDATION_SKIPPED`.
- **Desalineación:** `HEADER_FROM_RETURNPATH_MISMATCH`, `HEADER_REPLYTO_MISMATCH`, `HEADER_SENDER_MISMATCH`.
- **Suplantación de marca:** `HEADER_DISPLAY_NAME_BRAND_SPOOF` (el *display name* dice "PayPal" pero el
  dominio no), `HEADER_LOOKALIKE_SENDER_DOMAIN` (dominio a ≤2 ediciones de la marca u homoglifo).

### 6.2 Análisis de URLs (`url_analyzer`)
- `URL_DISPLAY_HREF_MISMATCH` (HIGH): el texto dice un host y el `href` va a otro.
- `URL_BRAND_IN_SUBDOMAIN` (HIGH): `paypal.com.secure-desk.com`.
- `URL_PUNYCODE_HOST`, `URL_HOMOGLYPH_BRAND` (spoofing visual), `URL_TYPOSQUAT` (a 1-2 ediciones).
- `URL_SHORTENER`, `URL_DANGEROUS_SCHEME` (`data:`/`javascript:`/`file:`), `URL_IP_HOST`,
  `URL_USERINFO_AUTHORITY` (`http://paypal.com@evil.com`), `URL_EXCESSIVE_SUBDOMAINS`,
  `URL_NONSTANDARD_PORT`, `URL_ENCODED_HOST`, `URL_LURE_DOMAIN` (dominio de palabras cebo:
  secure/verify/account/login…).
- **Resolución segura de redirecciones** (opcional, OFF): solo `HEAD`, sin JS ni cuerpo, valida cada
  salto contra IP privada (guardia SSRF), con tope de saltos; detecta destino real oculto y bloqueos
  internos.
- Todos los `href` se muestran **defanged** (neutralizados) en los informes: nunca se renderiza un enlace
  vivo.

### 6.3 Análisis de adjuntos (`attachment_analyzer`)
- **Estructura y magic-bytes:** inventario por adjunto (nombre, MIME, tipo real por firma, tamaño),
  vacío/truncado, sobredimensionado.
- **Extensiones peligrosas:** `ATTACH_DOUBLE_EXTENSION` (`factura.pdf.exe`), `ATTACH_EXECUTABLE_EXTENSION`.
- **Tipo declarado ≠ real:** `ATTACH_TYPE_MISMATCH` (dice PDF, es un ejecutable PE).
- **Macros Office (OOXML y OLE legado):** `ATTACH_MACRO_AUTOEXEC` (HIGH/CRITICAL con disparadores
  AutoOpen/Document_Open + primitivas Shell/powershell/URLDownloadToFile…), `ATTACH_MACRO_PRESENT`.
- **PDF con contenido activo:** `/OpenAction`, `/JavaScript`, `/Launch`, `/EmbeddedFile`…
- **Archivos comprimidos:** cifrados, con ejecutables dentro, anidados.
- **VirusTotal** (opcional, solo *lookup* de hash, nunca sube el fichero): `ATTACH_VT_MALICIOUS` (CRITICAL
  si ≥5 motores).
- Sin `python-magic` ni `oletools`, usa tablas de firmas y escaneo de bytes propios (degradación elegante).

### 6.4 NLP de contenido / pretexto (`content_nlp`)
Familias de señal (bilingües EN+ES), con **peso por co-ocurrencia** (una sola señal suave = MEDIUM/LOW;
varias juntas escalan a HIGH):
- Petición de credenciales/OTP, suplantación de autoridad ("equipo de seguridad"), urgencia fabricada,
  amenaza/consecuencia, cebo financiero, saludo genérico ("Estimado cliente"), y **texto oculto** (CSS
  `display:none`, blanco sobre blanco…).

### 6.5 Autoría por IA (`ai_authorship`): señal probabilística
Ensamble de señales para estimar P(escrito por un LLM):
- **Burstiness** (variación de longitud de frase; el humano es "irregular", el LLM uniforme),
  **estilometría** (boilerplate de asistente, contracciones, faltas, riqueza léxica), **perplejidad**
  (opcional, GPT-2, extra `[ai]`) y **juez LLM** (opcional).
- Etiqueta *human / uncertain / ai*, con encogimiento en textos cortos para no sobre-afirmar. **Tope
  MEDIUM**: es una pista, nunca prueba. Hallazgo `AI_AUTHORSHIP_LIKELY`.

### 6.6 Patrones de estafa (`scam_patterns`): bilingüe ES+EN
Nueve familias con severidad que escala según señales coercitivas co-ocurrentes:
`SCAM_PARCEL_SMISHING` (paquetería/tasa), `SCAM_BANK_OTP_BIZUM`, `SCAM_FAMILY_IN_DISTRESS`
("hijo en apuros"/número nuevo), `SCAM_INVESTMENT_CRYPTO`, `SCAM_PRIZE_LOTTERY`, `SCAM_TECH_SUPPORT`,
`SCAM_ROMANCE`, `SCAM_FAKE_JOB`, `SCAM_FAKE_RENTAL`, y **`SCAM_QUISHING`** (QR malicioso, HIGH) que salta
incluso en imágenes sin texto. Detecta remitente anómalo (freemail que dice ser un banco, prefijo raro).

### 6.7 Verificación de marca (`platform_verify`)
Dataset **`data/official_domains.yaml`** (dominios oficiales por marca, 100 % offline, auditable):
- `BRAND_IMPERSONATION` (HIGH): el host evoca una marca pero el dominio registrable no está en su lista.
- `BRAND_TYPOSQUAT_PERMUTATION` (HIGH): generación de permutaciones estilo **dnstwist** (borrados,
  inserciones, transposiciones, homoglifos/leet, cambios de TLD), caza `paypa1.com`, `paypal.co`, etc.
- `BRAND_VERIFIED_OFFICIAL` (info): el dominio es oficial (nunca baja el riesgo por sí solo).
- Chequeo de registro en vivo (DNS/RDAP) opcional y apagado por defecto.

### 6.8 Web en vivo (`web_live`): todo OFF por defecto
Con `allow_network=true` y toggles individuales: **edad del dominio** (RDAP; `WEB_DOMAIN_VERY_YOUNG` <90
días), **TLS** (reciente/autofirmado/caducado/CN-SAN mismatch), **Certificate Transparency** (crt.sh),
y **fetch seguro** (`HEAD`, sin JS ni envío de formularios) que detecta formularios de credenciales, JS
ofuscado y wrappers de redirección. Guardia SSRF por salto, timeouts y tope de tamaño.

### 6.9 Threat intel (`threat_intel`)
Reputación **offline-first** (SQLite) de dominio/URL/IP contra feeds gratis (OpenPhish,
Phishing.Database, phishunt, PhishStats, Tranco como allowlist) y, opcionalmente, APIs con clave
(VirusTotal/URLhaus/AbuseIPDB/Safe Browsing). `INTEL_MALICIOUS_*` (HIGH), `INTEL_ALLOWLIST` (info),
`INTEL_NO_HITS` (info). Lo desconocido se reporta como desconocido, nunca como limpio.

---

## 7. Puntuación explicable (scoring)

`scop3/scoring/risk_engine.py` combina los hallazgos como evidencia independiente (**noisy-OR**):

```
p_i          = min(0.99, puntos_severidad × confianza × peso_categoría / 100)
p_final      = 1 − ∏ (1 − p_i)          (rendimientos decrecientes)
score        = round(100 × p_final, 1)
```

- **Puntos por severidad:** info 0, low 6, medium 16, high 30, critical 55 (antes de pesar por categoría).
- **Pesos por categoría** configurables (p. ej. marca 1.3×, intel 1.35×, adjunto 1.25×, autoría IA 0.6×).
- **Atribución explicable:** para cada categoría se calcula su contribución marginal
  (`score − score_sin_esa_categoría`), se renormaliza y se devuelven los **5 factores principales**.
- **Umbrales de veredicto:** `≥ likely_phishing_threshold` (60) → *probable phishing*;
  `≥ suspicious_threshold` (30) → *sospechoso*; si no, *benigno*.
- Cada hallazgo lleva **MITRE ATT&CK** (T1566.002 phishing, T1656 suplantación, T1660 smishing…) y
  **D3FEND** (D3-URLA, D3-DNRA, D3-MA, D3-HS), más **IOCs** residuales (dominios/URLs/IPs/emails) con
  reputación para escalar a un equipo.

---

## 8. OCR inteligente

Ingesta de capturas (`scop3/ingest/`), extra opcional `[ocr]`:
- **Motores** conmutables: **EasyOCR** (por defecto) o **Tesseract**; salida estructurada por token
  (texto + bbox + confianza).
- **Modo oscuro automático:** inversión previa si la imagen es de tema oscuro.
- **Orden de lectura** reconstruido (agrupa tokens en líneas y ordena de arriba-abajo, izquierda-derecha).
- **Atribución de remitente** desde la cabecera del chat (@handle en el 18 % superior, o teléfono).
- **Decodificación de QR** (quishing) con OpenCV → las URLs entran al pipeline y disparan `SCAM_QUISHING`.
- **Corrección difusa de URLs** (rn→m, 0↔o, 1↔l…) validada contra dominios registrables reales.
- **Propagación de confianza:** la confianza mediana del OCR atenúa la confianza de los hallazgos cuando
  la calidad es baja (con un `OCR_LOW_CONFIDENCE` informativo).

---

## 9. Inteligencia de amenazas (threat intel)

`ThreatIntelStore` (`scop3/intel/threat_intel.py`): SQLite local con **snapshot embebido** para
funcionar desde el primer arranque sin red. `scop3 feeds update` sincroniza feeds **gratis y sin clave**;
las APIs con clave son opcionales y están apagadas. Búsquedas indexadas e instantáneas; un feed caído
degrada a "unknown", nunca baja el riesgo.

---

## 10. Asistente LLM local

Un **analista de phishing conversacional opcional** sobre **Ollama**, **apagado por defecto** y sin
claves. Razona con las herramientas de Scop3, recuerda la conversación (sesiones persistentes),
trabaja sobre archivos que adjuntas y, si lo permites, busca/lee en la web y ve imágenes.

**Cómo activarlo:**
1. `ollama pull llama3.1`
2. `ollama create scop3-phish -f docs/scop3-phish.Modelfile`
3. En la consola → **Ajustes**: `enable_assistant` on, `backend=ollama`, `model=scop3-phish`. Para
   visión: `allow_vision` on + `vision_model=llama3.2-vision`. Para web: `allow_network` on + los toggles
   `allow_web_search`/`allow_web_fetch` y añade las herramientas a `allowed_tools`.

**Backends:** `ollama` (local, recomendado), `openai` (API compatible; clave por env `OPENAI_API_KEY`),
`mock` (offline, para tests, sin GPU).

**Herramientas permisadas (7):**

| Herramienta | Permiso | Qué hace |
|---|---|---|
| `analyze_content` | siempre | Analiza texto/URL/eml o un **artefacto adjunto** por `artifact_id` |
| `lookup_reputation` | siempre | Reputación offline (dominio/URL/IP) |
| `check_brand` | siempre | Verifica marca/typosquat contra dominios oficiales |
| `generate_typosquats` | siempre | Permutaciones estilo dnstwist |
| `geoip` | `allow_network` | Geolocaliza una IP (sin clave) |
| `fetch_page` | `allow_network`+`allow_web_fetch` | Descarga segura de la estructura de una página (sin JS, SSRF-safe) |
| `web_search` | `allow_network`+`allow_web_search` | Búsqueda web sin clave (DuckDuckGo / SearXNG) |

El modelo **solo ve** las herramientas que están en `allowed_tools` **y** permitidas por los toggles;
las de red exigen además el maestro `allow_network`. Las herramientas nunca lanzan: devuelven
`{"error": …}`.

**Sesiones y memoria:** SQLite (`data/scop3_sessions.sqlite`) con sesiones renombrables + auto-título;
los adjuntos se analizan una vez al subirlos y su **veredicto se inyecta al contexto** para que el modelo
lo use directamente. **Visión:** adjunta imágenes y, con `allow_vision`, se pasan al modelo multimodal.
**Streaming SSE** con eventos `status / token / tool_call / tool_result / done / error` y una **línea de
razonamiento en vivo** (pasos de herramienta). El *system prompt* es defensivo: nunca redacta phishing,
trata todo contenido descargado como hostil, y cierra con veredicto + razones + una acción segura.

---

## 11. Informes (HTML / PDF)

Cada análisis genera un **informe con marca** (HTML autocontenido y PDF vía ReportLab) que incluye:
resumen ejecutivo (veredicto + medidor de score + recuento por severidad), **factores contribuyentes**,
forense de cabeceras, URLs, adjuntos, señal de autoría IA, estafa/web/marca/intel, **IOCs**, apéndice con
todos los hallazgos (colapsables por severidad, con MITRE/D3FEND) y un disclaimer de alcance. Paleta
DEDSEC (ink/bone/blood), y **traducción ES/EN** (`GET /report/{id}?format=pdf&lang=es|en`).

---

## 12. Internacionalización (ES/EN)

**Español por defecto**, inglés disponible con el selector de la consola (cambia UI e idioma de análisis
en caliente). La detección es **neutral al idioma**: los analizadores guardan el inglés en el objeto y
además un `i18n_key`; la traducción ocurre **solo al renderizar** (catálogo `scop3/core/i18n/`), con
reserva a inglés si falta una clave. Se traducen veredictos, severidades, categorías, la interfaz y el
texto de los hallazgos.

---

## 13. Tecnologías utilizadas

**Núcleo (siempre; el pipeline funciona solo con esto):** Python ≥ 3.10, **pydantic v2** (modelos y
validación), **FastAPI** + **uvicorn** (API y consola), **Jinja2** (plantillas), **ReportLab** (PDF),
**PyYAML** (config), **requests** (fetch seguro), `python-multipart` (subidas).

**Extras opcionales (degradación elegante; instala solo lo que necesites):**

| Extra | Desbloquea |
|---|---|
| `[headers]` | Revalidación SPF/DKIM/DMARC (`dnspython`, `pyspf`, `dkimpy`) |
| `[urls]` | TLD parsing, WHOIS, homoglifos, Levenshtein, BeautifulSoup |
| `[attachments]` | Macros Office (`oletools`) y tipo real (`python-magic`) |
| `[ai]` | Perplejidad de autoría IA (`transformers`, `torch`, `scikit-learn`, `numpy`) |
| `[ocr]` | OCR de capturas (`easyocr`, `opencv-python-headless`, `pillow`, `pytesseract`) |
| `[msg]` | Correos `.msg` de Outlook (`extract-msg`) |
| `[web]` | DNS/RDAP/TLS/CT en vivo (`dnspython`) |
| `[llm]` | Juez/asistente vía OpenAI (`openai`). *Ollama no requiere dep* |
| `[plots]` | Gráficas de evaluación (`matplotlib`) |
| `[dev]` | Tests (`pytest`, `httpx`) |
| `[all]` | Todo lo anterior |

**Front-end de la consola** (offline, vendorizado en local): **GSAP** (animaciones), fuentes woff2
self-host (Silkscreen, Saira, Saira Condensed, JetBrains Mono, VT323), texturas y logos del kit DEDSEC,
y un **fondo procedural** (canvas plasma-mosh). **Sistemas externos opcionales:** **Tesseract** (OCR
fallback) y **Ollama** (asistente).

---

## 14. Instalación

Requiere **Python ≥ 3.10**. En Windows (PowerShell):

```powershell
git clone https://github.com/jail3d/scop3
cd scop3
python -m venv .venv
.venv\Scripts\activate

# Instalación base (pipeline completo, sin deps pesadas)
pip install -e .

# O todo de golpe
pip install -e ".[all]"

# O extras concretos (elige lo que necesites)
pip install -e ".[ocr]"          # OCR de capturas
pip install -e ".[headers]"      # revalidación SPF/DKIM/DMARC
pip install -e ".[urls]"         # inteligencia de URLs
pip install -e ".[attachments]"  # macros y tipo real de adjuntos
pip install -e ".[ai]"           # perplejidad de autoría IA
pip install -e ".[msg]"          # correos .msg de Outlook

# Desarrollo / tests
pip install -e ".[dev]"
```

**Tesseract (OCR fallback):** instálalo aparte (Windows: instalador de UB-Mannheim o `choco install
tesseract`) y ponlo en el `PATH`, o indica la ruta en `config.yaml` → `ocr.tesseract_cmd`.

**Ollama (asistente):** instala desde `ollama.ai`, luego:
```bash
ollama pull llama3.1
ollama create scop3-phish -f docs/scop3-phish.Modelfile
```
Corre en `http://localhost:11434` por defecto (configurable).

---

## 15. Uso por línea de comandos (CLI)

El punto de entrada es `scop3` (equivale a `scop3.cli:main`). Flag global `-v`/`--verbose` para logs DEBUG.

### `scop3 scan <objetivo>`: analizador universal
Enruta por tipo (imagen → OCR; `.eml`/`.msg` → parser; URL → ingest) y ejecuta el pipeline completo.
Flags: `--config <ruta>`, `--json <ruta>`, `--html <ruta>`, `--pdf <ruta>`.
```bash
scop3 scan mail.eml --html informe.html --pdf informe.pdf
scop3 scan captura_chat.png --json resultado.json
scop3 scan "https://paypal.com.secure-verify-desk.com/login"
scop3 scan mensaje.txt
```

### `scop3 analyze <email>`: alias específico de correo
Igual que `scan` pero valida que el fichero `.eml`/`.msg` exista primero.
```bash
scop3 analyze muestra_phishing.eml --pdf informe.pdf
scop3 analyze outlook.msg --html informe.html --json resultado.json
```

### `scop3 feeds <status|update>`: inteligencia de amenazas
```bash
scop3 feeds status          # ruta de la BD, nº de indicadores por tipo, última sync
scop3 feeds update          # sincroniza los feeds gratis (requiere red)
```

### `scop3 serve`: consola web + API
Flags: `--host` (por defecto `127.0.0.1`), `--port` (por defecto `8000`), `--reload` (desarrollo).
```bash
scop3 serve
scop3 serve --port 9000
scop3 serve --host 0.0.0.0 --port 8000
```

---

## 16. Uso por interfaz gráfica (consola web)

Arranca con `scop3 serve` y abre `http://127.0.0.1:8000`. La consola es DEDSEC/Win9x, con animaciones
GSAP y fondo plasma; **offline-first**. En la barra lateral: el wordmark **pelud1n**, la navegación, el
**selector ES/EN** y el pie. Secciones:

- **Correo:** arrastra o elige un `.eml`/`.msg` y pulsa *Analizar*. Salida: ventana de veredicto
  (color), medidor de score, metadatos OCR (si aplica), P(LLM) de autoría, **factores contribuyentes**
  (barras), hallazgos colapsables por severidad, tabla de IOCs, y botones de **Informe HTML / PDF**.
- **Captura (OCR):** suelta una imagen (PNG/JPG/WebP/GIF/BMP). Muestra motor OCR, confianza, tema
  (claro/oscuro) y remitente detectado, además del análisis.
- **URL / Web:** pega un enlace y pulsa *Escanear* (Enter también).
- **Asistente:** (si está habilitado) chat con el analista LLM: badge de estado (backend/modelo/
  visión/red/listo), rail de sesiones (renombrar con ✎, nueva, borrar), historial con markdown y
  **línea de razonamiento** (pasos de herramienta con spinner→✓), adjuntar archivo (.eml/imagen/texto),
  y composer (Enter envía, Shift+Enter salto).
- **Fuentes de amenazas:** estado de la BD de intel y sincronización manual.
- **Ajustes:** habilita el asistente y sus permisos (toggles de `enable_assistant`, `allow_network`,
  `allow_web_search`, `allow_web_fetch`, `allow_vision`, `memory_enabled`, `stream`), backend/modelo/
  visión/URL base, proveedor de búsqueda y la **lista de herramientas permitidas**. Los **secretos no se
  ponen aquí**: solo por variables de entorno.
- **Acerca de:** alcance, cobertura y los enlaces del creador.

El selector **ES/EN** cambia interfaz e informes en caliente (persiste en `data/scop3_settings.json`).

---

## 17. API HTTP

Todas las rutas que sirve `scop3 serve`:

| Método · Ruta | Uso |
|---|---|
| `GET /healthz` | Liveness (`{status, version, cached}`) |
| `POST /analyze` | Sube `.eml`/`.msg` → `{id, report_html, report_pdf, result}` |
| `GET /result/{id}` | `AnalysisResult` cacheado (LRU 64) |
| `GET /report/{id}?format=html\|pdf&lang=es\|en` | Informe HTML o PDF |
| `POST /scan/image` | Sube imagen → resultado + bloque `ocr` |
| `POST /scan/url` | `url=<str>` → resultado |
| `GET /feeds/status` · `POST /feeds/update` | Estado / sincronización de intel |
| `GET /assistant/status` | Estado y permisos del asistente |
| `GET·POST /assistant/sessions` · `GET·PATCH·DELETE /assistant/session/{id}` | Sesiones |
| `POST /assistant/upload` | Adjuntar archivo a una sesión (devuelve veredicto) |
| `POST /assistant/chat` | Chat **SSE** (`status/token/tool_call/tool_result/done/error` + `[DONE]`) |
| `GET·PATCH /settings` | Ajustes efectivos / editar (sin secretos) |
| `GET /` · `GET /assets/…` | Consola web + estáticos locales |

---

## 18. Configuración

Fuente de verdad: **`config.yaml`** (solo-lectura). Un **overlay runtime** editable desde la UI se guarda
en `data/scop3_settings.json` (gitignorado) y se aplica encima. **Los secretos son solo variables de
entorno**, nunca en el fichero ni en la UI.

Secciones principales: `language` (default `es`); `analyzers` (toggles de los 9); `scoring` (pesos por
categoría, puntos por severidad, umbrales 30/60, `enable_ml`); `url` (redirecciones OFF, timeouts,
allowlist); `attachment` (VirusTotal OFF, tamaño máx.); `ai_authorship` (perplejidad/juez OFF,
`min_chars`); `llm_judge`; `ocr` (orden de motores, idiomas, QR, umbral de modo oscuro, umbrales de
confianza); `web_live` (**todo egress OFF**, timeouts, tamaño máx.); `platform_verify`
(dominios oficiales, permutaciones); `threat_intel` (BD, snapshot, feeds gratis, APIs con clave OFF,
proveedores geoip); `assistant` (**todo OFF**: enable, backend, modelos, permisos, herramientas,
búsqueda, almacenamiento); `secrets` (nombres de variables de entorno, no los valores); y `brands`
(lista de marcas para suplantación).

**Secretos por entorno** (todos opcionales): `VIRUSTOTAL_API_KEY`, `OPENAI_API_KEY`, `URLHAUS_AUTH_KEY`,
`ABUSEIPDB_API_KEY`, `GOOGLE_SAFEBROWSING_KEY`.

---

## 19. Seguridad, uso responsable y limitaciones

- **Análisis 100 % estático y pasivo.** No se ejecuta nada, no se envían formularios ni credenciales.
- **Egress OFF por defecto**; lo que toca la red va con **guardia SSRF** (validación de IP por salto,
  sin JS, con límite de tamaño y timeouts).
- **URLs siempre defanged** en los informes: nunca un enlace vivo y clicable.
- **La señal de autoría IA es probabilística y evadible:** una pista, no una prueba.
- **Sin scraping de perfiles** ni automatizaciones ofensivas: es una herramienta **defensiva**.
- **Analiza solo contenido que hayas recibido o gestiones con permiso.**
- El asistente LLM es opcional, apagado por defecto, con permisos por herramienta y prompt defensivo.

---

## 20. Pruebas

Suite con **más de 180 tests** (pytest) que cubren parser, los 9 analizadores, OCR, scoring, pipeline,
informes, i18n, el asistente (con backend `mock`, sin Ollama) y regresiones. Corren sobre la instalación
base (los extras pesados están mockeados/saltados).

```bash
pip install -e ".[dev]"
pytest                       # toda la suite
pytest -v                    # detallado
pytest tests/test_ocr_ingest.py
pytest -k "ai_authorship"
```

---

## 21. Hoja de ruta

- Modo *"por qué esto es fraude"* narrado para no técnicos.
- Reglas Sigma / export a SIEM desde los IOCs y hallazgos.
- Extensión de navegador para verificación in situ.
- Más marcas y dominios oficiales; feeds adicionales; corpus de evaluación ampliado.

---

## 22. Créditos y contacto

Hecho por **pelud1n** (Juan Carlos Curras Gil), Red/Purple Team.

- GitHub: https://github.com/jail3d
- LinkedIn: https://www.linkedin.com/in/pelud1n/
- Instagram: https://www.instagram.com/gotz7z/
- YouTube: https://www.youtube.com/@pelud1n
- Web: https://jail3d.github.io/plud1n-github.io/
- Email: gotz7z@proton.me

> **Scop3 · una señal, no una prueba.** Úsalo para entender el ataque, no para ejecutarlo.
