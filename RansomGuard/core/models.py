"""Data models shared across modules."""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime
from typing import Any, Dict, List, Optional


class Severity:
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"
    OK = "OK"

    ORDER = {CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4, OK: 5}


@dataclass
class Finding:
    """A single check result."""
    module: str
    check: str
    title: str
    severity: str
    detail: str = ""
    evidence: str = ""
    remediation: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ModuleResult:
    """Result set produced by one module."""
    module: str
    findings: List[Finding] = field(default_factory=list)
    error: Optional[str] = None
    elapsed_ms: int = 0

    def add(self, finding: Finding) -> None:
        self.findings.append(finding)

    @property
    def worst(self) -> str:
        if not self.findings:
            return Severity.INFO
        return min((f.severity for f in self.findings),
                   key=lambda s: Severity.ORDER.get(s, 99))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "module": self.module,
            "error": self.error,
            "elapsed_ms": self.elapsed_ms,
            "worst": self.worst,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class ScanReport:
    host: str
    started_at: str
    finished_at: str = ""
    results: List[ModuleResult] = field(default_factory=list)

    @staticmethod
    def now() -> str:
        return datetime.now().astimezone().isoformat(timespec="seconds")

    @property
    def all_findings(self) -> List[Finding]:
        out: List[Finding] = []
        for r in self.results:
            out.extend(r.findings)
        return out

    @property
    def worst(self) -> str:
        findings = self.all_findings
        if not findings:
            return Severity.INFO
        return min((f.severity for f in findings),
                   key=lambda s: Severity.ORDER.get(s, 99))

    def counts(self) -> Dict[str, int]:
        c: Dict[str, int] = {}
        for f in self.all_findings:
            c[f.severity] = c.get(f.severity, 0) + 1
        return c

    def to_dict(self) -> Dict[str, Any]:
        return {
            "host": self.host,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "worst": self.worst,
            "counts": self.counts(),
            "results": [r.to_dict() for r in self.results],
        }
