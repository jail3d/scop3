"""Structured OCR representation shared by the ingest pipeline.

Pure Python (no numpy/opencv) so it imports on the base install. Engine adapters in
``ocr_ingest`` all normalise to :class:`OcrToken`/:class:`OcrResult`, which is what lets us
filter by per-token confidence, reconstruct reading order, and attribute a sender — instead of
collapsing every engine to a flat string and throwing the structure away.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional


@dataclass
class OcrToken:
    """One recognised text span. ``bbox`` is ``(x, y, w, h)`` with a top-left origin."""

    text: str
    bbox: tuple[int, int, int, int]
    conf: Optional[float] = None  # 0..1, or None when the engine gives no per-token score


@dataclass
class OcrResult:
    """Normalised OCR output for one image."""

    tokens: list[OcrToken] = field(default_factory=list)
    text: str = ""
    mean_confidence: Optional[float] = None
    engine: Optional[str] = None
    theme: str = "unknown"  # 'light' | 'dark' | 'unknown'
