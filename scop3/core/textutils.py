"""Text/URL indicators shared across analyzers: homoglyph skeletons, edit distance, defang.

``ascii_skeleton`` maps confusable characters (Cyrillic/Greek lookalikes, fullwidth forms,
and common leet substitutions) down to a canonical ASCII form. Two strings that render
alike collapse to the same skeleton, which is how ``paypа1.com`` (Cyrillic 'а' + digit '1')
gets caught next to ``paypal.com``. ``confusable_homoglyphs`` is used when installed.
"""

from __future__ import annotations

import unicodedata

# Confusable -> ASCII. Kept deliberately focused on brand-spoofing lookalikes.
_CONFUSABLES = {
    # Cyrillic homoglyphs
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y",
    "к": "k", "м": "m", "н": "h", "т": "t", "в": "b", "і": "i", "ј": "j",
    "ѕ": "s", "ԁ": "d", "ԛ": "q", "ա": "w", "ո": "n", "г": "r",
    # Greek homoglyphs
    "ο": "o", "α": "a", "ε": "e", "ρ": "p", "τ": "t", "υ": "u", "ν": "v",
    "ι": "i", "κ": "k", "μ": "m", "χ": "x",
    # Common leet substitutions used in typosquats
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b",
    "@": "a", "$": "s", "!": "i", "|": "l",
}


def ascii_skeleton(text: str) -> str:
    """Collapse a string to a canonical ASCII skeleton for lookalike comparison."""
    if not text:
        return ""
    try:  # prefer the library's curated confusable table when available
        from confusable_homoglyphs import confusables  # type: ignore

        # Normalise each char to its most common ASCII confusable if one exists.
        out = []
        for ch in unicodedata.normalize("NFKC", text.lower()):
            info = confusables.is_confusable(ch, greedy=False, preferred_aliases=["latin"])
            if info and info[0].get("homoglyphs"):
                out.append(info[0]["homoglyphs"][0]["c"].lower())
            else:
                out.append(_CONFUSABLES.get(ch, ch))
        return "".join(out)
    except Exception:
        pass

    normalized = unicodedata.normalize("NFKC", text.lower())
    return "".join(_CONFUSABLES.get(ch, ch) for ch in normalized)


def levenshtein(a: str, b: str) -> int:
    """Edit distance. Uses python-Levenshtein when installed, else a pure-python DP."""
    try:
        import Levenshtein  # type: ignore

        return int(Levenshtein.distance(a, b))
    except ImportError:
        pass
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def defang(url: str) -> str:
    """Render a URL non-clickable for safe display in reports/logs."""
    if not url:
        return url
    return (
        url.replace("http://", "hxxp://")
        .replace("https://", "hxxps://")
        .replace("ftp://", "fxp://")
        .replace(".", "[.]")
        .replace("@", "[at]")
    )


def refang(url: str) -> str:
    """Inverse of :func:`defang` — normalise an already-defanged indicator."""
    if not url:
        return url
    return (
        url.replace("hxxps://", "https://")
        .replace("hxxp://", "http://")
        .replace("fxp://", "ftp://")
        .replace("[.]", ".")
        .replace("(.)", ".")
        .replace("[at]", "@")
        .replace("[dot]", ".")
    )
