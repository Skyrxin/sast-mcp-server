"""Typed data models for SAST findings."""

from dataclasses import dataclass, field
from enum import Enum


class SeverityLevel(str, Enum):
    """Severity levels for SAST findings."""
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ConfidenceLevel(str, Enum):
    """Confidence levels for SAST findings."""
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


SEVERITY_ORDER = {
    SeverityLevel.LOW: 1,
    SeverityLevel.MEDIUM: 2,
    SeverityLevel.HIGH: 3,
    SeverityLevel.CRITICAL: 4,
}

CONFIDENCE_ORDER = {
    ConfidenceLevel.LOW: 1,
    ConfidenceLevel.MEDIUM: 2,
    ConfidenceLevel.HIGH: 3,
}


@dataclass
class DataFlowStep:
    """A single step in a data-flow trace."""
    file: str
    line: int
    code_snippet: str


@dataclass
class Finding:
    """A single SAST finding with all enrichment data."""
    scanner: str
    title: str
    message: str
    file: str
    line_start: int
    line_end: int
    severity: SeverityLevel
    confidence: ConfidenceLevel
    context: str
    finding_hash: str
    language: str = ""
    data_flow: list[DataFlowStep] = field(default_factory=list)

    def to_dict(self) -> dict:
        """Serialize to a plain dict for MCP output formatting."""
        result = {
            "scanner": self.scanner,
            "title": self.title,
            "message": self.message,
            "file": self.file,
            "line_start": self.line_start,
            "line_end": self.line_end,
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "context": self.context,
            "finding_hash": self.finding_hash,
            "language": self.language,
        }
        if self.data_flow:
            result["data_flow"] = [
                {"file": s.file, "line": s.line, "code_snippet": s.code_snippet}
                for s in self.data_flow
            ]
        return result


def meets_severity_threshold(item_level: str, threshold: str) -> bool:
    """Check if a severity level meets the minimum threshold."""
    try:
        item = SeverityLevel(item_level.upper())
        thresh = SeverityLevel(threshold.upper())
    except ValueError:
        return True  # If we can't parse, include the finding
    return SEVERITY_ORDER[item] >= SEVERITY_ORDER[thresh]


def meets_confidence_threshold(item_level: str, threshold: str) -> bool:
    """Check if a confidence level meets the minimum threshold."""
    try:
        item = ConfidenceLevel(item_level.upper())
        thresh = ConfidenceLevel(threshold.upper())
    except ValueError:
        return True
    return CONFIDENCE_ORDER[item] >= CONFIDENCE_ORDER[thresh]
