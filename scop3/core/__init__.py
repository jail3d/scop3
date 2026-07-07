"""Core: data model, config, logging, and the email parser."""

from scop3.core.config import Config, load_config
from scop3.core.models import (
    IOC,
    AnalysisResult,
    Attachment,
    AuthResults,
    AuthorshipResult,
    Category,
    EmailArtifact,
    Finding,
    InlineImage,
    MessageArtifact,
    ReceivedHop,
    Severity,
    SignalContribution,
    SourceType,
    UrlItem,
    Verdict,
)

__all__ = [
    "Config",
    "load_config",
    "AnalysisResult",
    "Attachment",
    "AuthResults",
    "AuthorshipResult",
    "Category",
    "EmailArtifact",
    "Finding",
    "IOC",
    "InlineImage",
    "MessageArtifact",
    "ReceivedHop",
    "Severity",
    "SignalContribution",
    "SourceType",
    "UrlItem",
    "Verdict",
]
