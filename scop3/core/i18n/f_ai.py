"""ES/EN finding catalog for the AI-authorship analyzer (namespace ``ai``).

The English entries mirror the analyzer's inline English byte-for-byte (with the
runtime values captured as ``{placeholders}``); the Spanish entries are a faithful,
natural es-ES translation of the same meaning and placeholders.

The single finding site (``AI_AUTHORSHIP_LIKELY``) picks its key by ``label``:
``ai.likely_ai`` / ``ai.likely_uncertain`` / ``ai.likely_human`` share one description
and recommendation but carry a label-specific title. ``ai.limitations`` translates the
default ``AuthorshipResult.limitations`` string used by the reports renderer.

Interpolated params (set on the Finding): ``p_ai``/``confidence`` (floats, formatted in
template), ``label``, ``signals_clause`` (the ``", perplexity" / ", and LLM-judge"`` tail),
and ``note`` (skipped-signal diagnostics). ``signals_clause`` and ``note`` are runtime
diagnostic English carried through verbatim.
"""

from __future__ import annotations

_DESC_EN = (
    "Estimated P(AI-written) = {p_ai:.2f} "
    "(confidence {confidence:.2f}, label '{label}'). "
    "Ensemble of statistical stylometry{signals_clause}.{note}"
)
_REC_EN = (
    "Treat as a soft supporting signal only. Corroborate with header, "
    "URL, and attachment findings before acting; do not accuse authorship "
    "on this alone."
)

_DESC_ES = (
    "P(escrito por IA) estimada = {p_ai:.2f} "
    "(confianza {confidence:.2f}, etiqueta '{label}'). "
    "Conjunto de estilometría estadística{signals_clause}.{note}"
)
_REC_ES = (
    "Trátalo solo como una señal de apoyo débil. Corrobóralo con los hallazgos "
    "de cabeceras, URL y adjuntos antes de actuar; no atribuyas la autoría "
    "basándote únicamente en esto."
)

ENTRIES = {
    "es": {
        "ai.likely_ai": {
            "title": "El cuerpo del correo probablemente lo escribió un LLM",
            "description": _DESC_ES,
            "recommendation": _REC_ES,
        },
        "ai.likely_uncertain": {
            "title": "Autoría del cuerpo del correo incierta",
            "description": _DESC_ES,
            "recommendation": _REC_ES,
        },
        "ai.likely_human": {
            "title": "El cuerpo del correo parece escrito por una persona",
            "description": _DESC_ES,
            "recommendation": _REC_ES,
        },
        "ai.limitations": {
            "description": (
                "Probabilístico y evadible. Los textos cortos, la traducción automática y "
                "el contenido de IA editado por una persona reducen la fiabilidad. Trátalo "
                "como una señal, no como una prueba."
            ),
        },
    },
    "en": {
        "ai.likely_ai": {
            "title": "Email body likely written by an LLM",
            "description": _DESC_EN,
            "recommendation": _REC_EN,
        },
        "ai.likely_uncertain": {
            "title": "Email body authorship uncertain",
            "description": _DESC_EN,
            "recommendation": _REC_EN,
        },
        "ai.likely_human": {
            "title": "Email body reads as human-written",
            "description": _DESC_EN,
            "recommendation": _REC_EN,
        },
        "ai.limitations": {
            "description": (
                "Probabilistic and evadable. Short texts, machine translation, and human-edited "
                "AI output all reduce reliability. Treat as a signal, not evidence."
            ),
        },
    },
}
