"""Walk a source tree, dispatch files to analyzers, apply suppressions, baseline and filters."""

from __future__ import annotations

import datetime as dt
import fnmatch
import json
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from .analyzers.config import analyze_appsettings, analyze_project, analyze_webconfig
from .analyzers.csharp_rules import CSharpAnalyzer
from .analyzers.deps import PackageRef, query_osv
from .analyzers.secrets import scan_tokens
from .analyzers.views import analyze_razor, analyze_webforms
from .model import CONFIDENCES, Finding, ProjectContext, fingerprint
from .rules import RULES, SEVERITIES

DEFAULT_EXCLUDES = [
    "**/bin/**",
    "**/obj/**",
    "**/.git/**",
    "**/node_modules/**",
    "**/packages/**",
    "**/.vs/**",
    "**/wwwroot/lib/**",
    "**/TestResults/**",
    "**/*.min.js",
    "**/*.Designer.cs",
    "**/*.designer.cs",
]
MAX_FILE_BYTES = 2_000_000
SUPPRESS = re.compile(r"razorwire-ignore(?:\s*[:=]?\s*(?P<ids>RW\d{3}(?:\s*,\s*RW\d{3})*))?", re.I)
TOKEN_EXTS = {
    ".cs",
    ".cshtml",
    ".razor",
    ".aspx",
    ".ascx",
    ".master",
    ".config",
    ".json",
    ".xml",
    ".yml",
    ".yaml",
    ".env",
    ".ps1",
    ".sh",
    ".pem",
    ".key",
    ".pfx.txt",
    ".js",
    ".ts",
    ".asmx",
    ".svc",
    ".asax",
    ".settings",
}


@dataclass
class ScanOptions:
    excludes: list[str] = field(default_factory=list)
    disabled_rules: set[str] = field(default_factory=set)
    min_severity: str = "info"
    min_confidence: str = "low"
    online: bool = False
    today: dt.date | None = None
    include_tests: bool = False


@dataclass
class ScanResult:
    root: str
    findings: list[Finding]
    files_scanned: int
    suppressed: int = 0
    baselined: int = 0
    errors: list[str] = field(default_factory=list)
    online_checked: bool = False

    def counts(self) -> dict[str, int]:
        c = Counter(f.effective_severity for f in self.findings)
        return {s: c.get(s, 0) for s in reversed(SEVERITIES)}


def load_config(root: Path) -> ScanOptions:
    opts = ScanOptions()
    for name in (".razorwire.yml", ".razorwire.yaml"):
        p = root / name
        if p.exists():
            import yaml

            cfg = yaml.safe_load(p.read_text()) or {}
            opts.excludes = list(cfg.get("exclude", []))
            opts.disabled_rules = set(cfg.get("disable", []))
            opts.min_severity = cfg.get("min_severity", opts.min_severity)
            opts.min_confidence = cfg.get("min_confidence", opts.min_confidence)
            opts.include_tests = bool(cfg.get("include_tests", False))
    return opts


def _excluded(rel: str, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatch("/" + rel, "*" + p.lstrip("*")) or fnmatch.fnmatch(rel, p) for p in patterns)


def iter_files(root: Path, opts: ScanOptions):
    patterns = DEFAULT_EXCLUDES + opts.excludes
    if root.is_file():
        yield root
        return
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(root).as_posix()
        if _excluded(rel, patterns):
            continue
        yield p


def _read(p: Path) -> str | None:
    try:
        if p.stat().st_size > MAX_FILE_BYTES:
            return None
        data = p.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:4096]:
        return None
    for enc in ("utf-8-sig", "utf-16", "latin-1"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return None


def _is_test_path(rel: str) -> bool:
    return bool(
        re.search(r"(?i)(^|/)(tests?|specs?|testing)(/|$)|(^|/)[\w.-]*[._-]tests?(/|$)", rel) or re.search(r"(^|/)[\w.]*Tests?(/|$)", rel)
    )


def _suppressed(f: Finding, lines: list[str]) -> bool:
    for ln in (f.line, f.line - 1):
        if 1 <= ln <= len(lines):
            m = SUPPRESS.search(lines[ln - 1])
            if m and (not m.group("ids") or f.rule_id in re.split(r"\s*,\s*", m.group("ids").upper())):
                return True
    return False


def _prepass(root: Path, files: list[Path], ctx: ProjectContext, texts: dict[Path, str]) -> None:
    for p in files:
        name = p.name.lower()
        text = texts.get(p)
        if text is None:
            continue
        if name.endswith(".csproj"):
            _, fws, _ = analyze_project("", text)
            if fws:
                ctx.target_frameworks[str(p.parent)] = fws
        elif p.suffix.lower() == ".cs":
            if re.search(r"AutoValidateAntiforgeryTokenAttribute|ValidateAntiForgeryTokenAttribute\s*\(\s*\)", text):
                ctx.global_antiforgery = True
            if re.search(
                r"FallbackPolicy\s*=|\.RequireAuthorization\s*\(|new\s+AuthorizeFilter\s*\(|Filters\s*\.\s*Add\s*\(\s*new\s+AuthorizeAttribute",
                text,
            ):
                ctx.global_authorization = True


def scan(path: str | Path, opts: ScanOptions | None = None) -> ScanResult:
    root = Path(path).resolve()
    opts = opts or load_config(root if root.is_dir() else root.parent)
    base = root if root.is_dir() else root.parent
    ctx = ProjectContext(root=base)
    files = list(iter_files(root, opts))
    texts = {p: t for p in files if (t := _read(p)) is not None}
    _prepass(base, files, ctx, texts)
    cs = CSharpAnalyzer(ctx)
    findings: list[Finding] = []
    errors: list[str] = []
    package_refs: list[PackageRef] = []
    scanned = 0
    suppressed = 0
    for p, text in texts.items():
        rel = p.relative_to(base).as_posix() if p != base else p.name
        if not opts.include_tests and _is_test_path(rel):
            continue
        suffix = p.suffix.lower()
        name = p.name.lower()
        local: list[Finding] = []
        try:
            if suffix == ".cs":
                local += cs.analyze(rel, text, ctx.frameworks_for(p))
            elif suffix in (".cshtml", ".razor"):
                local += analyze_razor(rel, text)
            elif suffix in (".aspx", ".ascx", ".master"):
                local += analyze_webforms(rel, text)
            elif suffix == ".config" and name != "packages.config" and not name.startswith("nuget"):
                local += analyze_webconfig(rel, text)
            elif name.startswith("appsettings") and suffix == ".json":
                local += analyze_appsettings(rel, text)
            if suffix in (".csproj", ".props") or name == "packages.config":
                pf, _, pkgs = analyze_project(rel, text, opts.today)
                local += pf
                lines = text.splitlines()
                for pkg, ver, off in pkgs:
                    ln = text.count("\n", 0, off) + 1
                    package_refs.append(PackageRef(pkg, ver, rel, ln, lines[ln - 1].strip()))
            if suffix in TOKEN_EXTS or name.endswith(".config"):
                local += scan_tokens(rel, text)
        except Exception as e:  # noqa: BLE001 - one bad file must not stop the scan
            errors.append(f"{rel}: {type(e).__name__}: {e}")
            continue
        scanned += 1
        lines = text.splitlines()
        for f in local:
            if _suppressed(f, lines):
                suppressed += 1
            else:
                findings.append(f)
    online = False
    if opts.online and package_refs:
        try:
            vulns = query_osv(package_refs)
            online = True
            for ref in package_refs:
                for v in vulns.get((ref.name, ref.version), []):
                    ids = ", ".join([v["id"], *v.get("aliases", [])])
                    findings.append(
                        Finding(
                            "RW902",
                            ref.path,
                            ref.line,
                            1,
                            f"{ref.name} {ref.version}: {ids} {v.get('summary', '')}".strip(),
                            ref.snippet,
                            "high",
                            trace=[f"advisory: https://osv.dev/vulnerability/{v['id']}"],
                        )
                    )
        except Exception as e:  # noqa: BLE001
            errors.append(f"OSV lookup failed: {e}")
    findings = _dedupe(findings)
    findings = [
        f
        for f in findings
        if f.rule_id not in opts.disabled_rules
        and SEVERITIES.index(f.effective_severity) >= SEVERITIES.index(opts.min_severity)
        and CONFIDENCES.index(f.confidence) >= CONFIDENCES.index(opts.min_confidence)
    ]
    occurrences: Counter = Counter()
    for f in sorted(findings, key=lambda x: (x.path, x.line, x.rule_id)):
        key = (f.rule_id, f.path, re.sub(r"\s+", " ", f.snippet.strip()))
        f.fingerprint = fingerprint(f, occurrences[key])
        occurrences[key] += 1
    findings.sort(key=Finding.sort_key)
    return ScanResult(str(root), findings, scanned, suppressed, 0, errors, online)


def _dedupe(findings: list[Finding]) -> list[Finding]:
    """Keep the strongest finding when one line triggers overlapping rules (e.g. RW101 and RW102)."""
    overlaps = {("RW102", "RW101"), ("RW202", "RW203"), ("RW515", "RW514"), ("RW107", "RW106"), ("RW701", "RW703")}
    by_line = {}
    for f in findings:
        by_line.setdefault((f.path, f.line), set()).add(f.rule_id)
    return [f for f in findings if not any(weak == f.rule_id and strong in by_line[(f.path, f.line)] for weak, strong in overlaps)]


def apply_baseline(result: ScanResult, baseline_path: str | Path) -> ScanResult:
    data = json.loads(Path(baseline_path).read_text())
    known = set(data.get("fingerprints", []))
    kept = [f for f in result.findings if f.fingerprint not in known]
    result.baselined = len(result.findings) - len(kept)
    result.findings = kept
    return result


def write_baseline(result: ScanResult, path: str | Path) -> None:
    Path(path).write_text(
        json.dumps(
            {
                "tool": "razorwire",
                "created": dt.date.today().isoformat(),
                "fingerprints": sorted(f.fingerprint for f in result.findings),
            },
            indent=2,
        )
        + "\n"
    )


def known_rule(rule_id: str) -> bool:
    return rule_id in RULES
