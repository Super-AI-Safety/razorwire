"""Credential and key detection. Values are always redacted in findings."""

from __future__ import annotations

import re

from ..model import Finding

PLACEHOLDER = re.compile(
    r"(?i)^\s*(?:"
    r"\{[^}]*\}|\$\{[^}]*\}|%[^%]+%|<[^>]+>|\[[^\]]+\]|\$\(.+\)|#\{.+\}|"
    r"x{3,}|\*{3,}|\.{3,}|-+|"
    r"(?:your|enter|insert|replace)[\s_-][\w\s-]*|(?:your|enter)\w*|"
    r"(?:placeholder|example|sample|dummy|todo|tbd|none|null|empty|redacted|hidden)"
    r")\s*$"
)

TOKEN_PATTERNS = [
    ("RW703", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), "AWS access key ID"),
    ("RW703", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), "GitHub token"),
    ("RW703", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{60,}\b"), "GitHub fine-grained token"),
    ("RW703", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"), "Slack token"),
    ("RW703", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "Google API key"),
    ("RW703", re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b"), "Stripe live key"),
    ("RW703", re.compile(r"(?i)\bAccountKey=[A-Za-z0-9+/]{60,}={0,2}"), "Azure storage account key"),
    ("RW703", re.compile(r"(?i)\bSharedAccessKey=[A-Za-z0-9+/]{30,}={0,2}"), "Azure shared access key"),
    ("RW703", re.compile(r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b"), "SendGrid API key"),
    ("RW703", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_\-]{32,}\b"), "AI provider API key"),
    ("RW704", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"), "private key"),
]


def is_placeholder(value: str) -> bool:
    v = value.strip().strip("'\"")
    if not v:
        return True
    return bool(PLACEHOLDER.match(v))


def redact(value: str) -> str:
    v = value.strip()
    if len(v) <= 4:
        return "****"
    return v[:2] + "*" * min(8, len(v) - 2)


def scan_tokens(rel: str, text: str) -> list[Finding]:
    out = []
    lines = text.splitlines()
    for rule, pat, label in TOKEN_PATTERNS:
        for m in pat.finditer(text):
            line = text.count("\n", 0, m.start()) + 1
            snippet = lines[line - 1].replace(m.group(0), redact(m.group(0))).strip()[:240] if line <= len(lines) else ""
            out.append(
                Finding(
                    rule_id=rule,
                    path=rel,
                    line=line,
                    col=m.start() - (text.rfind("\n", 0, m.start()) + 1) + 1,
                    message=f"{label} found ({redact(m.group(0))}).",
                    snippet=snippet,
                    confidence="high",
                )
            )
    return out
