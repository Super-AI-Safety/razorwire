from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path

from .rules import RULES, SEVERITIES

CONFIDENCES = ["low", "medium", "high"]


@dataclass
class Finding:
    rule_id: str
    path: str  # relative, forward slashes
    line: int
    col: int
    message: str
    snippet: str = ""
    confidence: str = "medium"
    severity: str | None = None  # None = rule default
    trace: list[str] = field(default_factory=list)
    fingerprint: str = ""

    @property
    def rule(self):
        return RULES[self.rule_id]

    @property
    def effective_severity(self) -> str:
        return self.severity or self.rule.severity

    def sort_key(self):
        return (-SEVERITIES.index(self.effective_severity), -CONFIDENCES.index(self.confidence), self.path, self.line)

    def to_dict(self) -> dict:
        r = self.rule
        return {
            "rule_id": self.rule_id,
            "rule": r.name,
            "severity": self.effective_severity,
            "confidence": self.confidence,
            "cwe": f"CWE-{r.cwe}",
            "owasp": r.owasp_name,
            "path": self.path,
            "line": self.line,
            "column": self.col,
            "message": self.message,
            "snippet": self.snippet,
            "trace": self.trace,
            "fix": r.fix,
            "fingerprint": self.fingerprint,
        }


def fingerprint(f: Finding, occurrence: int) -> str:
    norm = re.sub(r"\s+", " ", f.snippet.strip())
    h = hashlib.sha256(f"{f.rule_id}|{f.path}|{norm}|{occurrence}".encode()).hexdigest()
    return h[:20]


@dataclass
class ProjectContext:
    """Facts gathered across the whole scan, used by rules that need more than one file."""

    root: Path
    global_antiforgery: bool = False
    global_authorization: bool = False
    target_frameworks: dict[str, list[str]] = field(default_factory=dict)  # project dir -> frameworks

    def frameworks_for(self, path: Path) -> list[str]:
        best, best_len = [], -1
        for proj_dir, fws in self.target_frameworks.items():
            try:
                path.relative_to(proj_dir)
            except ValueError:
                continue
            if len(proj_dir) > best_len:
                best, best_len = fws, len(proj_dir)
        return best
