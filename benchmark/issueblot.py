"""Benchmark razorwire against CodeThreat IssueBlot.NET, a purposely vulnerable C# app built for SAST testing.

IssueBlot marks ground truth in comments:

    // CTSECISSUE: SQLInjection         <- the next statement is vulnerable
    // CTSECNONISSUE:OpenRedirect       <- the next statement looks similar but is safe

That gives *line-level* ground truth with negatives, so both recall (marked issues found) and
false alarms (safe look-alikes flagged) can be measured. A marked issue counts as detected when
razorwire reports a mapped rule on the marked statement (up to the end of the statement).

    git clone https://github.com/CodeThreat/IssueBlot.NET /tmp/IssueBlot.NET
    python benchmark/issueblot.py /tmp/IssueBlot.NET --json benchmark/results/issueblot.json --markdown benchmark/results/issueblot.md

Three "Bulk" files repeat one statement thousands of times; they are reported separately so they
do not dominate the totals. Marker types that are not security vulnerabilities (resource release,
divide by zero, manual GC...) or that razorwire does not model are listed as out of scope.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

from razorwire.scanner import ScanOptions, scan

# normalised marker type -> (class label, rules that count as a detection)
MAPPING: dict[str, tuple[str, set[str]]] = {}


def _m(label: str, rules: set[str], *types: str) -> None:
    for t in types:
        MAPPING[re.sub(r"[^a-z0-9]", "", t.lower())] = (label, rules)


_m("SQL injection", {"RW101", "RW102"}, "SQLInjection", "SqlInjection", "NHibernateSQLInjection")
_m("OS command injection", {"RW103"}, "OSCommandInjection", "Command Injection", "Command")
_m("Code / executable injection", {"RW106", "RW107"}, "ExecutableInjection", "RemoteClientSideCodeInjection_server")
_m("Path traversal", {"RW120"}, "DirectoryTraversal")
_m("LDAP injection", {"RW104"}, "LDAPInjection", "LDAPResourceInjection")
_m("XPath injection", {"RW105"}, "XPathInjection")
_m("Connection-string injection", {"RW111"}, "ConnectionStringInjection")
_m("Cross-site scripting", {"RW201", "RW202", "RW203"}, "ReflectedXSS", "ReflectedCrossSiteScripting", "StoredXSS")
_m("Open redirect", {"RW131"}, "OpenRedirect", "OpenRedirectInternal", "OpenInternalRedirect")
_m("SSRF / network target injection", {"RW130"}, "Server Side Request Forgery", "NetworkConnectionIdentifierInjection")
_m("Cookie / header injection", {"RW110"}, "HTTPCookieInjection")
_m("XXE", {"RW310", "RW311"}, "XMLExternalEntityParsing", "XMLExternalEntityParsingDirective")
_m("Weak hash", {"RW401"}, "InsecureCryptographicHash")
_m("User-chosen algorithm", {"RW409"}, "UserDrivenInsecureHashAlgorithm")
_m("ECB mode", {"RW403"}, "InsecureSymmetricEncryptionMode-ECB")
_m("Weak PBKDF2", {"RW406"}, "InsecurePBEWorkFactor")
_m("Unsafe reflection", {"RW107"}, "InsecureReflection")
_m(
    "Certificate validation disabled",
    {"RW420"},
    "WCFUnsafeCertificateValidation",
    "CustomSSLValidation",
    "InsecureCertificateValidationMode",
)
_m("Insecure LDAP bind", {"RW507"}, "InsecureLDAPSimpleBind")
_m("Legacy password storage", {"RW410", "RW701"}, "InsecurePasswordStorageFormsAuthentication")
_m("Request validation disabled", {"RW204"}, "DisabledRequestValidation")
_m("ViewState MAC disabled", {"RW604"}, "DisabledViewStateMACValidation")
_m("ViewState not encrypted", {"RW605"}, "DisabledViewStateEncryption")
_m(
    "Hard-coded / empty credentials",
    {"RW701", "RW422"},
    "HardcodedPasswordInConfiguration",
    "EmptyPasswordInConfiguration",
    "InsecureDatabaseConnectionStrings",
)
_m("Weak password / lockout policy", {"RW506", "RW508"}, "WeakPasswordPolicy", "WeakAccountPolicy")
_m("CSRF", {"RW510", "RW511"}, "CrossSiteRequestForgery")
_m(
    "Insecure cookie flags",
    {"RW504", "RW606", "RW607"},
    "MissingSecureCookieAttribute",
    "MissingHttpOnlyCookieAttribute",
    "MissingCookieProtection",
)
_m("ReDoS", {"RW108"}, "UseofDangerousRegularExpressions")
_m("Unrestricted upload", {"RW121", "RW120"}, "PossibleInsecureFileUpload", "PotentialUnsafeContentTypeCheck")
_m(
    "Debug / trace / error disclosure",
    {"RW601", "RW602", "RW603", "RW611"},
    "UnsafeDebugDirective",
    "UnsafeTraceDirective",
    "WCFUnsafeDebugDirective",
)
_m("Log injection", {"RW109"}, "NLogForging", "Nlog", "Log4NetInjection", "Log4netForging")
_m("Code / executable injection", {"RW106", "RW107"}, "CodeInjection")
_m(
    "Insecure deserialization",
    {"RW301", "RW302", "RW303", "RW304", "RW305"},
    "InsecureDeserialization-Binary",
    "Insecure Deserialization - Binary",
    "InsecureDeserialization-Json",
    "InsecureDeserializationXML",
)
_m("Weak hash", {"RW401"}, "InsecureCryptographicHash2", "InsecureCryptographicHash3")
_m("RSA PKCS#1 v1.5 padding", {"RW404"}, "InsecureRSAPadding")
_m("Insecure randomness", {"RW407"}, "InsecureRandomNumberGenerator")
_m("Small RSA key", {"RW405"}, "InsufficientEncryptionKeySize")
_m("Cookie / header injection", {"RW110"}, "Header Manipulation")
_m("CORS", {"RW514", "RW515"}, "Insecure CORS Configuration")
_m("Unrestricted upload", {"RW121", "RW120"}, "Insecure File Upload", "InsecureFileUpload")
_m(
    "Hardening switches (ASP.NET / IIS / WCF)",
    {"RW615", "RW611", "RW603", "RW204", "RW604"},
    "InsecureSignatureValidationDirective",
    "InsecureLegacyFormsAuthenticationTicketCompatibilityDirective",
    "InsecureRelaxedHttpUserNameDirective",
    "InsecureRelaxedRelativeUrlDirective",
    "InsecureJSAmpersandEncodeDirective",
    "InsecureMaxHttpCollectionKeysDirective",
    "InsecureMaxJsonDeserializerMembersDirective",
    "InsecureScriptResourceAllowNonJsFilesDirective",
    "InsecureHostHeaderForRequestUrlDirective",
    "InsecureAllowAnonymousImpersonationDirective",
    "InsecureAllowRelaxedUnicodeDecodingDirective",
    "InsecureAllowUtf7RequestContentEncodingDirective",
    "InsecureDirectoryBrowseDirective",
    "DisabledEventValidation",
    "InsecureEnableHeaderChecking",
    "UnsafeVersionLeakageDirective",
    "InsecureServiceMetadataDirective",
    "WCFUnsafeMetadataPublishing",
    "InsecureIncludeExceptionDetailInFaultsDirective",
    "InsecureTraceDirective",
    "InsecureRequestValidationMode",
    "DisabledViewStateMac",
)
_m(
    "WCF security disabled",
    {"RW616"},
    "InsecureMSMQAuthenticationMode",
    "InsecurePrincipalPermissionMode",
    "InsecureWSHTTPBindingSecurityMode",
    "InsecureWSHTTPBindingClientCredentialType",
)
_m("Certificate validation disabled", {"RW420"}, "InsecureCertificateRevocationMode")
_m("Insecure cookie flags", {"RW504", "RW606", "RW607", "RW609"}, "Cookie not Sent Over SSL", "DisabledSessionCookies")

MARKER = re.compile(r"CTSEC(?P<non>NON)?ISSUE\s*:\s*(?P<type>[A-Za-z0-9_ \-]+?)\s*(?:--|-->|\*@|$)", re.M)
BULK = re.compile(r"(?i)/Bulk/")


def _target_lines(lines: list[str], idx: int) -> range:
    """The statement a marker on line idx (0-based) refers to, as 1-based line numbers."""
    after = lines[idx].split("CTSEC", 1)[0]
    if re.search(r"[;{)]\s*$|\w\s*\(", after) and not after.strip().startswith(("//", "<!--", "@*", "/*")):
        return range(idx + 1, idx + 2)  # marker trails the code on the same line
    j = idx + 1
    in_block = "/*" in lines[idx] and "*/" not in lines[idx].split("/*", 1)[1]
    while j < len(lines):
        t = lines[j].strip()
        if in_block:
            in_block = "*/" not in t
            j += 1
            continue
        if t.startswith("/*") and "*/" not in t:
            in_block = True
            j += 1
            continue
        if not t or t.startswith(("//", "<!--", "@*", "*", "/*")):
            j += 1
            continue
        break
    # follow the statement to its end, including object initialisers ({ ... };)
    depth, end = 0, j
    while end < len(lines) and end - j < 25:
        code = re.sub(r'"(?:[^"\\]|\\.)*"', '""', lines[end].split("//", 1)[0])
        depth += code.count("{") - code.count("}")
        if depth <= 0 and re.search(r";\s*$|/>\s*$|>\s*$|\)\s*$", code.rstrip()):
            break
        if depth <= 0 and end > j and code.strip() in ("{", "}"):
            break
        end += 1
    return range(j + 1, end + 2)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("root")
    ap.add_argument("--json")
    ap.add_argument("--markdown")
    a = ap.parse_args(argv)
    root = Path(a.root).resolve()
    result = scan(root, ScanOptions(include_tests=True))
    found = defaultdict(set)
    for f in result.findings:
        found[(f.path, f.line)].add(f.rule_id)

    stats = defaultdict(lambda: {"issues": 0, "detected": 0, "missed": []})
    bulk = defaultdict(lambda: {"issues": 0, "detected": 0})
    negatives = {"total": 0, "flagged": 0, "flagged_at": []}
    out_of_scope = defaultdict(int)
    for p in sorted(root.rglob("*")):
        if p.suffix.lower() not in (".cs", ".config", ".aspx", ".cshtml", ".ascx", ".master") or re.search(r"/(bin|obj)/", p.as_posix()):
            continue
        rel = p.relative_to(root).as_posix()
        lines = p.read_text(encoding="utf-8-sig", errors="replace").splitlines()
        for i, line in enumerate(lines):
            for mk in MARKER.finditer(line):
                key = re.sub(r"[^a-z0-9]", "", mk.group("type").lower())
                if key not in MAPPING:
                    key = re.sub(r"\d+$", "", key)
                if key not in MAPPING:
                    if not mk.group("non"):
                        out_of_scope[mk.group("type").strip()] += 1
                    continue
                label, rules = MAPPING[key]
                span = _target_lines(lines, i)
                hit = any(found.get((rel, ln), set()) & rules for ln in span)
                if mk.group("non"):
                    negatives["total"] += 1
                    if hit:
                        negatives["flagged"] += 1
                        negatives["flagged_at"].append(f"{rel}:{span.start} ({label})")
                    continue
                target = bulk if BULK.search("/" + rel) else stats
                target[label]["issues"] += 1
                if hit:
                    target[label]["detected"] += 1
                elif target is stats:
                    stats[label]["missed"].append(f"{rel}:{span.start}")

    tot = sum(s["issues"] for s in stats.values())
    hit = sum(s["detected"] for s in stats.values())
    report = {
        "issueblot_commit": _commit(root),
        "marked_issues": tot,
        "detected": hit,
        "recall": round(hit / tot, 3) if tot else None,
        "safe_lookalikes": negatives,
        "by_class": {k: {"issues": v["issues"], "detected": v["detected"], "missed": v["missed"]} for k, v in sorted(stats.items())},
        "bulk_files": {k: dict(v) for k, v in sorted(bulk.items())},
        "out_of_scope_markers": dict(sorted(out_of_scope.items(), key=lambda kv: -kv[1])),
        "total_findings": len(result.findings),
        "files_scanned": result.files_scanned,
    }
    md = [
        "| Weakness class | Marked issues | Detected | Recall |",
        "|---|---:|---:|---:|",
        *[f"| {k} | {v['issues']} | {v['detected']} | {v['detected'] / v['issues']:.0%} |" for k, v in sorted(stats.items())],
        f"| **Total (excluding bulk files)** | **{tot}** | **{hit}** | **{hit / max(tot, 1):.0%}** |",
        "",
        "Bulk stress files: " + ", ".join(f"{k} {v['detected']:,}/{v['issues']:,}" for k, v in sorted(bulk.items())) + ".",
        "",
        f"Safe look-alikes (CTSECNONISSUE) flagged: {negatives['flagged']} of {negatives['total']}.",
    ]
    text = "\n".join(md)
    print(text)
    print("\nout of scope: " + ", ".join(f"{k} ({v})" for k, v in report["out_of_scope_markers"].items()))
    for k, v in sorted(stats.items()):
        for m in v["missed"]:
            print(f"  missed [{k}] {m}", file=sys.stderr)
    for m in negatives["flagged_at"]:
        print(f"  false alarm {m}", file=sys.stderr)
    if a.json:
        Path(a.json).write_text(json.dumps(report, indent=2) + "\n")
    if a.markdown:
        Path(a.markdown).write_text(text + "\n")
    return 0


def _commit(root: Path) -> str | None:
    head = root / ".git" / "HEAD"
    try:
        ref = head.read_text().strip()
        if ref.startswith("ref:"):
            return (root / ".git" / ref.split(" ", 1)[1]).read_text().strip()
        return ref
    except OSError:
        return None


if __name__ == "__main__":
    sys.exit(main())
