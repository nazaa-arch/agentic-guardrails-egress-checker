"""Data models for agentic guardrails audit findings and reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


SEVERITY_PENALTY = {
    Severity.CRITICAL: 30,
    Severity.HIGH: 20,
    Severity.MEDIUM: 10,
    Severity.LOW: 5,
}


@dataclass
class Finding:
    """Single policy or security guardrail finding."""

    rule_id: str
    severity: Severity
    category: str
    file_path: str
    message: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["severity"] = self.severity.value
        return payload


@dataclass
class AuditReport:
    """Aggregated guardrails compliance report for a repository."""

    target_dir: str
    score: int
    passed: bool
    files_scanned: int
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_dir": self.target_dir,
            "score": self.score,
            "passed": self.passed,
            "files_scanned": self.files_scanned,
            "finding_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
        }
