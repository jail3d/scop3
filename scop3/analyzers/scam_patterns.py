"""Localised (ES + EN) messaging-scam pattern library, tuned for fraud in Spain.

Where the ``content_nlp`` analyzer scores *generic* pretext cues (urgency, authority,
credential-asks), this analyzer recognises the concrete **scam scripts** that flood Spanish
inboxes, SMS and WhatsApp: Correos/DHL/SEUR parcel smishing, Bizum/OTP bank fraud, the
"hijo en apuros / número nuevo" family-in-distress con, romance and crypto-investment lures,
fake prize/lottery, tech-support, money-mule job offers and fake rentals. It runs over the
**universal** artifact, so an ``.eml``, an OCR'd WhatsApp screenshot, a pasted chat or a bare
URL are all scored the same way — the operator profile behind Scop3 works ES + EN markets, so
every family carries bilingual triggers.

WHY these cue *combinations* are the highest-signal (severity scales with co-occurrence of
*independent* coercion signals, never with a single keyword):

  * FAMILY-IN-DISTRESS is the sharpest single script in Spain right now. The tell is not one
    phrase but the stack: a **new/unknown number** ("número nuevo", "se me rompió el móvil",
    "hi mum") + a **money move** (Bizum / transfer) + **urgency** + a **secrecy** nudge
    ("no se lo digas a papá"). That specific combination is almost never benign, so it reaches
    HIGH on its own.
  * PARCEL smishing wins on **brand + fee/hold + urgency + off-brand link**: a courier name,
    a "paquete retenido / tasa aduanera / redelivery fee" hook, a deadline, and a link whose
    registrable domain is NOT the courier's. Brand + parcel words alone (a real shipping
    notice) stay quiet; it is the *payment/fee under a deadline pointing off-domain* that
    escalates to HIGH.
  * BANK / OTP / BIZUM wins on **credential/OTP-or-transfer ask + urgency/threat**. Sharing a
    one-time code or "confirming your data" via a link is the literal objective of the fraud;
    a legitimate bank never asks for it out of band.
  * INVESTMENT/CRYPTO, ROMANCE, PRIZE, TECH-SUPPORT, FAKE-JOB, FAKE-RENTAL each need their
    core script phrase; severity then scales with corroborating coercion signals (a link, a
    money/credential ask, an anomalous sender — freemail from_addr, foreign/short-code phone).

Detection is pure, read-only and needs no network. It reads only text the ingest layer has
already extracted (``body_text`` + subject, ``from_addr``, ``phones``, ``handles``, ``urls``),
so it runs unchanged on the fully INSTALLED base stack. When there is simply no text to score
it emits a single INFO finding and never raises. Every surfaced link is defanged so a report
can never render a live destination.

MITRE mapping: phishing via a service/message -> ``T1566.002`` (spearphishing via service),
with ``T1660`` (mobile "Phishing" over SMS/chat) when the artifact arrived on a chat/SMS
channel. Defensive ref ``D3-MA`` (Message Analysis).
"""

from __future__ import annotations

import re
from typing import Optional

from scop3.analyzers.base import BaseAnalyzer
from scop3.core.config import Config
from scop3.core.domains import (
    domain_of_email,
    is_private_ip,
    registered_domain,
)
from scop3.core.models import (
    Category,
    EmailArtifact,
    Finding,
    Severity,
    SourceType,
)
from scop3.core.textutils import defang

# Free webmail providers: a "your bank / a courier" that writes from one of these is an
# anomalous-sender signal (no real institution uses freemail for customer notices).
_FREEMAIL = {
    "gmail.com", "googlemail.com", "hotmail.com", "outlook.com", "live.com",
    "yahoo.com", "yahoo.es", "hotmail.es", "outlook.es", "protonmail.com",
    "proton.me", "gmx.com", "gmx.es", "icloud.com", "mail.com", "aol.com",
    "yandex.com", "zoho.com",
}

# Courier / marketplace brands abused by parcel smishing in Spain.
_PARCEL_BRANDS = {
    "correos", "correos express", "dhl", "seur", "mrw", "gls", "ups", "fedex",
    "amazon", "aliexpress", "glovo", "inpost", "ctt", "nacex", "tipsa",
    "royal mail", "usps", "post office", "an post",
}
# Banks / payment rails abused by OTP/Bizum fraud (ES-heavy, plus generic terms).
_BANK_BRANDS = {
    "bizum", "santander", "bbva", "caixabank", "la caixa", "ing", "sabadell",
    "bankinter", "unicaja", "kutxabank", "abanca", "openbank", "evo banco",
    "ruralvia", "cajamar", "paypal", "revolut", "n26", "wise", "banco",
    "hacienda", "agencia tributaria", "aeat", "seguridad social",
}


def _rx(*patterns: str) -> list[re.Pattern[str]]:
    return [re.compile(p, re.IGNORECASE) for p in patterns]


def _match(text: str, patterns: list[re.Pattern[str]]) -> list[str]:
    """Distinct matched phrases for a pattern set, order-preserving."""
    seen: list[str] = []
    for rx in patterns:
        m = rx.search(text)
        if m:
            phrase = " ".join(m.group(0).split())
            if phrase.lower() not in {p.lower() for p in seen}:
                seen.append(phrase)
    return seen


# --------------------------------------------------------------------------- #
# Shared coercion signals (bilingual). These corroborate a family script.
# --------------------------------------------------------------------------- #
_URGENCY = _rx(
    r"\burgent(?:e|ly)?\b",
    r"\binmediat(?:o|amente)\b",
    r"\bimmediately\b",
    r"\ben\s+las\s+pr[oó]ximas\s+\d+\s*h(?:oras)?\b",
    r"\bantes\s+de\s+(?:las\s+)?\d{1,2}\s*h\b",
    r"\bantes\s+de\s+las\s+\d{1,2}(?::\d{2})?\b",
    r"\bwithin\s+\d+\s+hours?\b",
    r"\b24\s*h(?:oras)?\b",
    r"\bahora\s+mismo\b",
    r"\bcuanto\s+antes\b",
    r"\bahora\b(?=.*\b(paga|pago|verifica|confirm|c[oó]digo|bizum)\b)",
    r"\bnow\b(?=.*\b(pay|verify|confirm|code)\b)",
)
# The money / credential / OTP objective — the actual point of the con.
_MONEY = _rx(
    r"\bbizum\b",
    r"\btransferencia\b",
    r"\btransfer\b",
    r"\bpaga(?:r|s)?\b",
    r"\bpago\b",
    r"\bpay(?:ment)?\b",
    r"\btasa\s+aduaner[ao]\b",
    r"\bcustoms?\s+fee\b",
    r"\bredelivery\s+fee\b",
    r"\btarifa\b",
    r"\b\d+[.,]\d{2}\s*(?:eur|€|usd|\$|gbp|£)\b",
    r"[€$£]\s*\d",
)
_CREDENTIAL = _rx(
    r"\botp\b",
    r"\bc[oó]digo\s+(?:de\s+)?(?:verificaci[oó]n|seguridad|un\s+solo\s+uso|sms|otp)\b",
    r"\bone[-\s]?time\s+(?:code|password)\b",
    r"\bverifica(?:r)?\s+tu\s+(?:cuenta|identidad|datos)\b",
    r"\bconfirma(?:r)?\s+tus?\s+datos\b",
    r"\bverify\s+your\s+(?:account|identity|details)\b",
    r"\bconfirm\s+your\s+(?:details|account|identity)\b",
    r"\bintroduce\s+tu\s+(?:pin|contrase[ñn]a|c[oó]digo)\b",
)


def _host_of(url_item) -> Optional[str]:
    return (url_item.host or "").lower() or None


class ScamPatternsAnalyzer(BaseAnalyzer):
    """Detect concrete ES+EN messaging-scam scripts and score them by co-occurring coercion.

    Emits at most one finding per detected family (SCAM_PARCEL_SMISHING,
    SCAM_BANK_OTP_BIZUM, SCAM_FAMILY_IN_DISTRESS, SCAM_INVESTMENT_CRYPTO,
    SCAM_PRIZE_LOTTERY, SCAM_TECH_SUPPORT, SCAM_ROMANCE, SCAM_FAKE_JOB,
    SCAM_FAKE_RENTAL). Severity is a function of how many *independent* coercion signals
    co-fire alongside the family's core script, so a lone brand word or a benign shipping
    notice never reaches HIGH.
    """

    name = "scam_patterns"
    category = Category.SCAM

    # -- family core scripts (each list is the family's defining triggers) ----
    _PARCEL = _rx(
        r"\bpaquete\s+(?:retenido|pendiente|no\s+entregad[oa])\b",
        r"\bpaquete\b(?=.*\b(retenid|aduan|entrega|tasa|almac[eé]n)\b)",
        r"\breprogram[ae]r?\s+(?:la\s+)?entrega\b",
        r"\btasa\s+aduaner[ao]\b",
        r"\benv[ií]o\s+(?:retenido|pendiente)\b",
        r"\bpackage\s+(?:is\s+)?on\s+hold\b",
        r"\bpackage\s+(?:could\s+not|couldn't)\s+be\s+delivered\b",
        r"\bredelivery\s+fee\b",
        r"\bschedule\s+(?:your\s+)?(?:re)?delivery\b",
        r"\bcustoms?\s+(?:fee|charge|duty)\b",
        r"\bunpaid\s+shipping\b",
    )
    _BANK = _rx(
        r"\bbizum\b",
        r"\bverifica(?:r)?\s+tu\s+cuenta\b",
        r"\bconfirma(?:r)?\s+tus?\s+datos\b",
        r"\btu\s+cuenta\s+(?:ha\s+sido\s+)?(?:bloquead|suspendid|limitad)",
        r"\bmovimiento\s+(?:sospechoso|no\s+reconocido)\b",
        r"\bc[oó]digo\s+(?:de\s+)?(?:verificaci[oó]n|seguridad|un\s+solo\s+uso|otp|sms)\b",
        r"\botp\b",
        r"\bone[-\s]?time\s+(?:code|password)\b",
        r"\bverify\s+your\s+account\b",
        r"\bconfirm\s+your\s+(?:banking\s+)?details\b",
        r"\baccount\s+(?:has\s+been\s+)?(?:blocked|suspended|locked)\b",
        r"\bsuspicious\s+(?:transaction|activity|login)\b",
        r"\bdevuelve(?:le)?\b(?=.*\b(bizum|dinero|importe)\b)",
    )
    # New-number / broken-phone opener.
    _NEW_NUMBER = _rx(
        r"\bn[uú]mero\s+nuevo\b",
        r"\bnuevo\s+n[uú]mero\b",
        r"\bdesde\s+(?:este|otro|un)\s+n[uú]mero\b",
        r"\bse\s+me\s+(?:ha\s+)?(?:roto|rompi[oó]|estropead)",
        r"\bcambi[eé]\s+de\s+(?:m[oó]vil|tel[eé]fono|n[uú]mero)\b",
        r"\bthis\s+is\s+my\s+new\s+number\b",
        r"\bi\s+(?:got|have)\s+a\s+new\s+(?:phone|number)\b",
        r"\bmy\s+phone\s+(?:broke|is\s+broken)\b",
        r"\bg[uú][aá]rda(?:lo|me)\b",
    )
    # Claiming to be a close relative.
    _KINSHIP = _rx(
        r"\bmam[aá]\s+soy\s+yo\b",
        r"\bpap[aá]\s+soy\s+yo\b",
        r"\bsoy\s+tu\s+(?:hij[oa]|madre|padre|herma[nñ][oa])\b",
        r"\bhola\s+mam[aá]\b",
        r"\bhola\s+pap[aá]\b",
        r"\bhi\s+mum\b",
        r"\bhi\s+mom\b",
        r"\bhey\s+dad\b",
        r"\bit'?s\s+(?:me\s*,?\s*)?your\s+(?:son|daughter)\b",
    )
    _SECRECY = _rx(
        r"\bno\s+se\s+lo\s+digas\s+a\b",
        r"\bque\s+no\s+se\s+entere\b",
        r"\bdon'?t\s+tell\b",
        r"\bentre\s+nosotros\b",
    )
    _INVEST = _rx(
        r"\binversi[oó]n\s+(?:garantizada|segura|sin\s+riesgo)\b",
        r"\brentabilidad\s+(?:garantizada|del?\s+\d+\s*%)\b",
        r"\bcripto(?:moneda|activo)?\b",
        r"\bcrypto\b",
        r"\btrading\b",
        r"\bbitcoin\b",
        r"\bguaranteed\s+(?:returns?|profit)\b",
        r"\broi\s+of\s+\d+\s*%\b",
        r"\bdobla\s+tu\s+(?:dinero|inversi[oó]n)\b",
        r"\bdouble\s+your\s+(?:money|investment)\b",
        r"\bganancias?\s+(?:diarias|garantizadas)\b",
    )
    _PRIZE = _rx(
        r"\bha\s+(?:sido\s+)?(?:ganad[oa]|seleccionad[oa])\b",
        r"\bhas\s+ganado\b",
        r"\bpremio\b",
        r"\bloter[ií]a\b",
        r"\bsorteo\b",
        r"\btarjeta\s+regalo\b",
        r"\byou'?ve\s+won\b",
        r"\byou\s+have\s+won\b",
        r"\b(?:free\s+)?gift\s+card\b",
        r"\blottery\b",
        r"\bclaim\s+your\s+prize\b",
        r"\breclama\s+tu\s+premio\b",
    )
    _TECH = _rx(
        r"\bsoporte\s+t[eé]cnico\b",
        r"\bvirus\s+(?:detectad|en\s+su)\b",
        r"\bsu\s+(?:ordenador|equipo|dispositivo)\s+(?:est[aá]\s+)?(?:infectad|comprometid)",
        r"\bmicrosoft\s+support\b",
        r"\btech(?:nical)?\s+support\b",
        r"\byour\s+(?:computer|device|pc)\s+(?:is\s+)?(?:infected|compromised|at\s+risk)\b",
        r"\bwe\s+detected\s+(?:a\s+)?virus\b",
        r"\bllame?\s+(?:ya\s+)?a\s+este\s+n[uú]mero\b(?=.*\b(t[eé]cnic|soporte|virus)\b)",
        r"\bcall\s+(?:this\s+number|support)\s+(?:now|immediately)\b",
    )
    _ROMANCE = _rx(
        r"\bmi\s+(?:amor|cari[ñn]o|vida)\b(?=.*\b(dinero|env[ií]a|ayuda|transfer|bizum)\b)",
        r"\bnunca\s+nos\s+hemos\s+(?:visto|conocido)\b",
        r"\bsoldado\s+(?:destinad|en\s+misi[oó]n)\b",
        r"\bmilitary\s+(?:base|deployment|mission)\b",
        r"\bmy\s+(?:love|darling|dear)\b(?=.*\b(money|send|help|transfer|customs)\b)",
        r"\bwe'?ve\s+never\s+met\b",
        r"\bwidow(?:er)?\b(?=.*\b(inheritance|fund|money)\b)",
    )
    _JOB = _rx(
        r"\btrabajo\s+desde\s+casa\b(?=.*\b(\d|euros?|€|d[ií]a|semana)\b)",
        r"\bgana\s+(?:hasta\s+)?\d+\s*(?:eur|€)?\s*(?:al?\s+d[ií]a|por\s+d[ía]a|diarios)\b",
        r"\boferta\s+de\s+(?:empleo|trabajo)\b(?=.*\b(whatsapp|telegram|sin\s+experiencia)\b)",
        r"\bagente\s+financiero\b",
        r"\bintermediari[oa]\s+de\s+pagos\b",
        r"\bwork\s+from\s+home\b(?=.*\b(\$|\d+\s*(?:usd|per\s+day|daily|weekly))\b)",
        r"\bearn\s+(?:up\s+to\s+)?\$?\d+\s*(?:per\s+day|daily|a\s+day)\b",
        r"\bmoney\s+mule\b",
        r"\bpayment\s+(?:agent|processor)\b(?=.*\b(commission|home)\b)",
        r"\bsin\s+experiencia\b(?=.*\b(gana|euros?|€|whatsapp|telegram)\b)",
    )
    _RENTAL = _rx(
        r"\balquil[oe]\s+(?:mi\s+)?(?:piso|apartamento|habitaci[oó]n|casa)\b",
        r"\bfianza\b(?=.*\b(transfer|bizum|western|anticip|se[ñn]al|pago)\b)",
        r"\bno\s+puedo\s+ense[ñn]ar\s+(?:el\s+)?piso\b",
        r"\bestoy\s+(?:en\s+el\s+)?extranjero\b(?=.*\b(piso|alquil|llave|fianza)\b)",
        r"\bwestern\s+union\b(?=.*\b(rent|deposit|apartment|keys?)\b)",
        r"\bi'?m\s+(?:currently\s+)?abroad\b(?=.*\b(apartment|flat|rent|keys?|deposit)\b)",
        r"\bcan'?t\s+show\s+(?:you\s+)?the\s+(?:apartment|flat)\b",
        r"\bsend\s+the\s+deposit\b(?=.*\b(before|keys?|abroad|western)\b)",
    )

    # ------------------------------------------------------------------ #
    def analyze(self, artifact: EmailArtifact, config: Config) -> list[Finding]:
        qr = self._qr_findings(artifact)  # quishing: fires even on a text-less QR screenshot
        text = self._scored_text(artifact)
        if not text.strip():
            return qr or [self._skip("no text body to evaluate for scam patterns")]

        # --- shared corroborating signals (computed once) ------------------
        urgency = _match(text, _URGENCY)
        money = _match(text, _MONEY)
        credential = _match(text, _CREDENTIAL)
        link_ev = self._link_evidence(artifact)
        sender = self._sender_anomaly(artifact)

        has_link = bool(link_ev)
        has_money = bool(money)
        has_cred = bool(credential)
        has_urgency = bool(urgency)
        has_sender_anom = bool(sender)

        findings: list[Finding] = list(qr)

        # ============================ PARCEL ==============================
        parcel = _match(text, self._PARCEL)
        parcel_brand = self._brands_present(text, _PARCEL_BRANDS)
        # A courier notice needs a scam hook (fee/hold/reschedule wording), not just a name.
        if parcel:
            # A legitimate courier notice virtually always carries the courier's OWN tracking
            # link, so the mere presence of a link is not a scam signal — only an OFF-brand link
            # (offdomain) is. Counting any link here made real Correos/DHL notices escalate to HIGH.
            signals = self._count(
                brand=bool(parcel_brand), urgency=has_urgency,
                money=has_money, sender=has_sender_anom,
                offdomain=self._link_offbrand(artifact, _PARCEL_BRANDS),
            )
            sev = self._scale(signals, floor=Severity.MEDIUM)
            findings.append(self._make(
                artifact,
                id="SCAM_PARCEL_SMISHING",
                severity=sev,
                title="Parcel-delivery smishing script (courier fee / held package)",
                description=(
                    "The message mimics a courier (Correos/DHL/SEUR/Amazon…) claiming a held "
                    "or undeliverable parcel that needs a small fee or a redelivery reschedule "
                    "through a link — the dominant SMS/WhatsApp fraud in Spain. Real couriers "
                    "do not collect customs fees via a texted link."
                ),
                evidence={
                    "matched_phrases": parcel, "brands": parcel_brand,
                    "signals": self._signal_names(signals),
                    "urgency": urgency, "money_terms": money, **link_ev,
                },
                confidence=0.85,
                recommendation="Do not pay or open the link. Track the parcel only from the "
                               "courier's official app/site typed by hand.",
                tags=["scam", "smishing", "parcel", "es"],
                mobile=self._is_mobile(artifact),
                i18n_key="scam.parcel_smishing",
            ))

        # ========================= BANK / OTP / BIZUM =====================
        bank = _match(text, self._BANK)
        bank_brand = self._brands_present(text, _BANK_BRANDS)
        if bank or (bank_brand and (has_cred or has_money)):
            # A link to the bank's OWN domain is not a coercion signal — a real "suspicious
            # activity, review your account" alert links to the bank. Only an off-brand link
            # corroborates.
            off_brand = self._link_offbrand(artifact, _BANK_BRANDS)
            signals = self._count(
                brand=bool(bank_brand),
                link=(has_link and off_brand),
                urgency=has_urgency, credential=has_cred, money=has_money,
                sender=has_sender_anom,
            )
            sev = self._scale(signals, floor=Severity.MEDIUM)
            # A bank name + a 'verify your account' phrase alone reads exactly like a legitimate
            # bank security alert. Require a HARD tell (off-brand link, OTP/money ask, urgency, or
            # anomalous sender) before calling it HIGH; otherwise cap at MEDIUM.
            hard = off_brand or has_money or has_urgency or has_sender_anom
            if not hard and sev == Severity.HIGH:
                sev = Severity.MEDIUM
            findings.append(self._make(
                artifact,
                id="SCAM_BANK_OTP_BIZUM",
                severity=sev,
                title="Bank / OTP / Bizum fraud script",
                description=(
                    "The message impersonates a bank or payment rail (Bizum, Santander, BBVA, "
                    "CaixaBank, PayPal…) and pushes the recipient to share an OTP, 'confirm "
                    "their data', or move money. Banks never request one-time codes or "
                    "transfers out of band."
                ),
                evidence={
                    "matched_phrases": (bank or []) + credential, "brands": bank_brand,
                    "signals": self._signal_names(signals),
                    "urgency": urgency, "money_terms": money, **link_ev,
                },
                confidence=0.85,
                recommendation="Never share an OTP or confirm data via a link. Contact the "
                               "bank through its official app or the number on your card.",
                tags=["scam", "bank", "otp", "bizum", "es"],
                mobile=self._is_mobile(artifact),
                i18n_key="scam.bank_otp_bizum",
            ))

        # ======================= FAMILY IN DISTRESS =======================
        new_number = _match(text, self._NEW_NUMBER)
        kinship = _match(text, self._KINSHIP)
        secrecy = _match(text, self._SECRECY)
        if kinship or new_number:
            # This script's DNA: relative claim OR new-number opener, plus a money move.
            signals = self._count(
                kinship=bool(kinship), new_number=bool(new_number),
                money=has_money, urgency=has_urgency, secrecy=bool(secrecy),
            )
            # Money move (Bizum/transfer/amount) is what turns this from a text into a con.
            core = bool(kinship or new_number)
            sev = Severity.LOW
            if core and has_money:
                sev = Severity.HIGH if (has_urgency or secrecy or (kinship and new_number)) else Severity.MEDIUM
            elif core and (kinship and new_number):
                sev = Severity.MEDIUM
            findings.append(self._make(
                artifact,
                id="SCAM_FAMILY_IN_DISTRESS",
                severity=sev,
                title="Family-in-distress / new-number scam ('hijo en apuros')",
                description=(
                    "The message poses as a close relative writing from a new/unknown number "
                    "(broken phone) and urgently asks for money — typically a Bizum or "
                    "transfer — often with a plea for secrecy. This 'hijo en apuros' script is "
                    "a top WhatsApp/SMS fraud in Spain."
                ),
                evidence={
                    "kinship_claim": kinship, "new_number_opener": new_number,
                    "secrecy_plea": secrecy, "money_terms": money, "urgency": urgency,
                    "signals": self._signal_names(signals),
                    "sender_phones": artifact.phones[:5],
                },
                confidence=0.85 if (bool(kinship or new_number) and has_money) else 0.6,
                recommendation="Call the relative on their known number before sending "
                               "anything. Verify with a question only they could answer.",
                tags=["scam", "family-in-distress", "bizum", "es"],
                mobile=self._is_mobile(artifact),
                i18n_key="scam.family_in_distress",
            ))

        # ======================= INVESTMENT / CRYPTO ======================
        invest = _match(text, self._INVEST)
        if invest:
            signals = self._count(
                script=True, money=has_money, link=has_link, urgency=has_urgency,
                sender=has_sender_anom,
            )
            sev = self._scale(signals, floor=Severity.LOW)
            findings.append(self._make(
                artifact,
                id="SCAM_INVESTMENT_CRYPTO",
                severity=sev,
                title="Investment / crypto 'guaranteed returns' lure",
                description=(
                    "The message promises guaranteed or unrealistic returns from crypto or "
                    "trading. Guaranteed profit does not exist; this is the entry hook of "
                    "pig-butchering and fake-broker fraud."
                ),
                evidence={
                    "matched_phrases": invest, "signals": self._signal_names(signals),
                    "money_terms": money, "urgency": urgency, **link_ev,
                },
                confidence=0.7,
                recommendation="Ignore unsolicited investment offers; verify any 'broker' "
                               "against the CNMV register before engaging.",
                tags=["scam", "investment", "crypto"],
                mobile=self._is_mobile(artifact),
                i18n_key="scam.investment_crypto",
            ))

        # =========================== PRIZE / LOTTERY ======================
        prize = _match(text, self._PRIZE)
        if prize:
            signals = self._count(
                script=True, link=has_link, urgency=has_urgency,
                credential=has_cred, sender=has_sender_anom,
            )
            sev = self._scale(signals, floor=Severity.LOW)
            findings.append(self._make(
                artifact,
                id="SCAM_PRIZE_LOTTERY",
                severity=sev,
                title="Prize / lottery / gift-card lure",
                description=(
                    "The message claims the recipient won a prize, lottery, or gift card they "
                    "never entered — an advance-fee / data-harvesting hook."
                ),
                evidence={
                    "matched_phrases": prize, "signals": self._signal_names(signals),
                    "urgency": urgency, **link_ev,
                },
                confidence=0.65,
                recommendation="You cannot win a lottery you never entered. Do not click or "
                               "provide any personal or payment details.",
                tags=["scam", "prize", "lottery"],
                mobile=self._is_mobile(artifact),
                i18n_key="scam.prize_lottery",
            ))

        # ============================ TECH SUPPORT ========================
        tech = _match(text, self._TECH)
        if tech:
            signals = self._count(
                script=True, link=has_link, urgency=has_urgency,
                phone=bool(artifact.phones), sender=has_sender_anom,
            )
            sev = self._scale(signals, floor=Severity.LOW)
            findings.append(self._make(
                artifact,
                id="SCAM_TECH_SUPPORT",
                severity=sev,
                title="Fake tech-support / 'your device is infected' scare",
                description=(
                    "The message claims the recipient's device is infected/compromised and "
                    "urges calling a number or clicking a link for 'support' — a classic "
                    "tech-support scam to seize remote access or payment."
                ),
                evidence={
                    "matched_phrases": tech, "signals": self._signal_names(signals),
                    "callback_phones": artifact.phones[:5], **link_ev,
                },
                confidence=0.65,
                recommendation="Legitimate vendors do not cold-contact you about infections. "
                               "Do not call the number or grant remote access.",
                tags=["scam", "tech-support"],
                mobile=self._is_mobile(artifact),
                i18n_key="scam.tech_support",
            ))

        # =============================== ROMANCE ==========================
        romance = _match(text, self._ROMANCE)
        if romance:
            signals = self._count(script=True, money=has_money, urgency=has_urgency)
            sev = Severity.MEDIUM if has_money else Severity.LOW
            findings.append(self._make(
                artifact,
                id="SCAM_ROMANCE",
                severity=sev,
                title="Romance-scam script (affection + eventual money ask)",
                description=(
                    "The message pairs romantic/affectionate language with a never-met "
                    "premise (deployed soldier, stuck abroad, widow) leading toward a money "
                    "request — the romance-scam pattern."
                ),
                evidence={
                    "matched_phrases": romance, "signals": self._signal_names(signals),
                    "money_terms": money,
                },
                confidence=0.6,
                recommendation="Never send money to someone you have not met in person. Reverse-"
                               "image-search their photos.",
                tags=["scam", "romance"],
                mobile=self._is_mobile(artifact),
                i18n_key="scam.romance",
            ))

        # ============================== FAKE JOB ==========================
        job = _match(text, self._JOB)
        if job:
            signals = self._count(
                script=True, money=has_money, link=has_link,
                handle=bool(artifact.handles), sender=has_sender_anom,
            )
            sev = self._scale(signals, floor=Severity.LOW)
            findings.append(self._make(
                artifact,
                id="SCAM_FAKE_JOB",
                severity=sev,
                title="Fake job offer (money-mule / easy-money recruitment)",
                description=(
                    "The message advertises implausible easy earnings, work-from-home with no "
                    "experience, or a 'payment agent' role — recruitment for money-muling or "
                    "an advance-fee job scam."
                ),
                evidence={
                    "matched_phrases": job, "signals": self._signal_names(signals),
                    "contact_handles": artifact.handles[:5], **link_ev,
                },
                confidence=0.6,
                recommendation="Do not accept roles that route money through your account. "
                               "Verify the employer independently.",
                tags=["scam", "fake-job", "money-mule"],
                mobile=self._is_mobile(artifact),
                i18n_key="scam.fake_job",
            ))

        # ============================= FAKE RENTAL ========================
        rental = _match(text, self._RENTAL)
        if rental:
            signals = self._count(script=True, money=has_money, urgency=has_urgency)
            sev = Severity.MEDIUM if has_money else Severity.LOW
            findings.append(self._make(
                artifact,
                id="SCAM_FAKE_RENTAL",
                severity=sev,
                title="Fake rental (deposit-before-viewing) scam",
                description=(
                    "The listing/message asks for a deposit or 'fianza' before viewing, with "
                    "the owner conveniently abroad and unable to show the property — the fake-"
                    "rental advance-fee pattern."
                ),
                evidence={
                    "matched_phrases": rental, "signals": self._signal_names(signals),
                    "money_terms": money,
                },
                confidence=0.6,
                recommendation="Never pay a deposit before viewing in person. Off-platform "
                               "payment requests are a red flag.",
                tags=["scam", "fake-rental"],
                mobile=self._is_mobile(artifact),
                i18n_key="scam.fake_rental",
            ))

        return findings

    # ================================================================== #
    # Signal helpers
    # ================================================================== #
    def _scored_text(self, artifact: EmailArtifact) -> str:
        """Text we search: body + subject (both channels put the hook in the body)."""
        parts = [artifact.body_text or "", artifact.subject or ""]
        return "\n".join(p for p in parts if p)

    @staticmethod
    def _count(**flags: bool) -> dict[str, bool]:
        """Keep the named signal flags; ``_scale`` counts the True ones."""
        return dict(flags)

    @staticmethod
    def _signal_names(signals: dict[str, bool]) -> list[str]:
        return [k for k, v in signals.items() if v]

    def _scale(self, signals: dict[str, bool], *, floor: Severity) -> Severity:
        """Escalate severity with the number of independent signals that fired.

        ``floor`` is the family's minimum once its core script matched. Two corroborating
        signals -> HIGH; one -> MEDIUM (never below the floor).
        """
        n = sum(1 for v in signals.values() if v)
        if n >= 3:
            return Severity.HIGH
        if n >= 2:
            return Severity.HIGH if floor.rank >= Severity.MEDIUM.rank else Severity.MEDIUM
        if n >= 1:
            return floor if floor.rank >= Severity.MEDIUM.rank else Severity.MEDIUM
        return floor

    def _brands_present(self, text: str, brands: set[str]) -> list[str]:
        low = text.lower()
        return [b for b in sorted(brands) if b in low]

    def _link_evidence(self, artifact: EmailArtifact) -> dict:
        """Defanged links present in the artifact (never a live href in a report)."""
        hrefs = []
        for u in artifact.urls:
            if u.href:
                hrefs.append(defang(u.href))
        return {"links_defanged": hrefs} if hrefs else {}

    def _link_offbrand(self, artifact: EmailArtifact, brands: set[str]) -> bool:
        """True if a link's registrable domain does NOT contain any named brand token.

        A courier/bank whose link points off its own domain is a strong tell. We compare on
        the registrable domain so ``correos.es-reprogramar-envio.com`` (registrable domain
        ``es-reprogramar-envio.com``) is correctly seen as NOT Correos, even though the string
        ``correos`` appears as a subdomain label.
        """
        brand_tokens = {b.split()[0] for b in brands}
        for u in artifact.urls:
            host = _host_of(u)
            if not host or is_private_ip(host):
                continue
            reg = registered_domain(host) or host
            if not any(tok in reg for tok in brand_tokens):
                return True
        return False

    def _sender_anomaly(self, artifact: EmailArtifact) -> list[str]:
        """Anomalous-sender signals: freemail from_addr, or a foreign / short-code phone."""
        notes: list[str] = []
        dom = registered_domain(domain_of_email(artifact.from_addr))
        if dom and dom in _FREEMAIL:
            notes.append(f"freemail-sender:{dom}")
        for raw in artifact.phones:
            digits = re.sub(r"\D", "", raw)
            if not digits:
                continue
            # Short-codes (SMS sender shortcodes) are 4-6 digits with no country prefix.
            if raw.strip().startswith("+") and not digits.startswith("34"):
                notes.append(f"foreign-number:{raw.strip()}")
            elif 4 <= len(digits) <= 6:
                notes.append(f"short-code:{raw.strip()}")
        return notes

    def _is_mobile(self, artifact: EmailArtifact) -> bool:
        return artifact.source_type in (SourceType.CHAT, SourceType.SOCIAL)

    # ================================================================== #
    # Finding construction (built directly so we can carry MITRE refs even
    # though the frozen base.finding() helper predates those kwargs).
    # ================================================================== #
    def _make(
        self,
        artifact: EmailArtifact,
        *,
        id: str,
        severity: Severity,
        title: str,
        description: str,
        evidence: dict,
        confidence: float,
        recommendation: str,
        tags: list[str],
        mobile: bool,
        i18n_key: Optional[str] = None,
        i18n_params: Optional[dict] = None,
    ) -> Finding:
        return Finding(
            id=id,
            analyzer=self.name,
            category=self.category,
            severity=severity,
            title=title,
            description=description,
            evidence=evidence,
            confidence=confidence,
            recommendation=recommendation,
            tags=tags,
            attack_technique="T1660" if mobile else "T1566.002",
            defense_ref="D3-MA",
            i18n_key=i18n_key,
            i18n_params=i18n_params or {},
        )

    def _qr_findings(self, artifact: EmailArtifact) -> list[Finding]:
        """Flag URLs recovered from a QR code in a screenshot (quishing)."""
        qr_urls = [u for u in artifact.urls if u.source == "qr"]
        if not qr_urls:
            return []
        return [self._make(
            artifact,
            id="SCAM_QR_URL",
            severity=Severity.MEDIUM,
            title="QR code in the image links out (possible quishing)",
            description=(
                "The screenshot contains a QR code that resolves to a link. QR codes hide the "
                "destination from the human eye and increasingly route victims to credential or "
                "payment pages ('quishing'). Score the destination host below."
            ),
            evidence={"qr_urls": [defang(u.href) for u in qr_urls]},
            confidence=0.6,
            recommendation="Do not scan the QR. Read the destination host before trusting it.",
            tags=["scam", "qr", "quishing"],
            mobile=self._is_mobile(artifact),
            i18n_key="scam.qr_url",
        )]

    def _skip(self, reason: str) -> Finding:
        """Single INFO finding when there is nothing to score. Never raises."""
        return Finding(
            id="SCAM_PATTERNS_SKIPPED",
            analyzer=self.name,
            category=self.category,
            severity=Severity.INFO,
            title="Scam-pattern analysis skipped",
            description=f"Scam-pattern scoring was skipped: {reason}.",
            evidence={"reason": reason},
            confidence=1.0,
            tags=["degraded", "scam"],
            defense_ref="D3-MA",
            i18n_key="scam.patterns_skipped",
            i18n_params={"reason": reason},
        )
