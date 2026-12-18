"""razorwire command line."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .model import CONFIDENCES
from .rules import RULES, SEVERITIES
from .scanner import apply_baseline, load_config, scan, write_baseline


def cmd_scan(a: argparse.Namespace) -> int:
    root = Path(a.path)
    if not root.exists():
        print(f"razorwire: {root} does not exist", file=sys.stderr)
        return 2
    opts = load_config(root if root.is_dir() else root.parent)
    if a.min_severity:
        opts.min_severity = a.min_severity
    if a.min_confidence:
        opts.min_confidence = a.min_confidence
    if a.disable:
        opts.disabled_rules |= {r.strip().upper() for r in a.disable.split(",")}
    if a.exclude:
        opts.excludes += a.exclude
    opts.online = a.online
    opts.include_tests = opts.include_tests or a.include_tests
    result = scan(root, opts)
    if a.write_baseline:
        write_baseline(result, a.write_baseline)
        print(f"razorwire: wrote baseline with {len(result.findings)} findings to {a.write_baseline}", file=sys.stderr)
        return 0
    if a.baseline:
        result = apply_baseline(result, a.baseline)
    from .reporters import FORMATS

    text = FORMATS[a.format](result)
    if a.output:
        Path(a.output).write_text(text + ("\n" if not text.endswith("\n") else ""))
        if a.format != "console":
            from .reporters import console

            print(console(result).splitlines()[-1], file=sys.stderr)
    else:
        print(text)
    if (
        a.fail_on
        and a.fail_on != "none"
        and any(SEVERITIES.index(f.effective_severity) >= SEVERITIES.index(a.fail_on) for f in result.findings)
    ):
        return 1
    return 0


def cmd_rules(a: argparse.Namespace) -> int:
    for r in sorted(RULES.values(), key=lambda r: r.id):
        print(f"{r.id}  {r.severity:8s}  CWE-{r.cwe:<5} {r.owasp}  {r.name:38s} {r.summary}")
    return 0


def cmd_explain(a: argparse.Namespace) -> int:
    r = RULES.get(a.rule.upper())
    if not r:
        print(f"unknown rule {a.rule}", file=sys.stderr)
        return 2
    print(
        f"{r.id} {r.name}\n\n{r.summary}\n\nSeverity: {r.severity}\nCWE-{r.cwe}: https://cwe.mitre.org/data/definitions/{r.cwe}.html\n"
        f"OWASP: {r.owasp_name}\n\nFix: {r.fix}"
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="razorwire", description="Static security scanner for ASP.NET, ASP.NET Core and Web Forms code.")
    ap.add_argument("--version", action="version", version=f"razorwire {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("scan", help="scan a directory or file")
    p.add_argument("path", nargs="?", default=".")
    p.add_argument("-f", "--format", choices=["console", "json", "sarif", "markdown", "html"], default="console")
    p.add_argument("-o", "--output", help="write the report to a file")
    p.add_argument("--min-severity", choices=SEVERITIES)
    p.add_argument("--min-confidence", choices=CONFIDENCES)
    p.add_argument("--fail-on", choices=[*SEVERITIES, "none"], help="exit 1 if any finding is at or above this severity (default: none)")
    p.add_argument("--disable", help="comma-separated rule ids to skip")
    p.add_argument("--exclude", action="append", help="glob to exclude (repeatable)")
    p.add_argument("--baseline", help="ignore findings recorded in this baseline file")
    p.add_argument("--write-baseline", help="record current findings as a baseline and exit 0")
    p.add_argument("--online", action="store_true", help="check NuGet packages against OSV.dev (sends package names and versions)")
    p.add_argument("--include-tests", action="store_true", help="also scan test projects")
    p.set_defaults(func=cmd_scan)
    p = sub.add_parser("rules", help="list all rules")
    p.set_defaults(func=cmd_rules)
    p = sub.add_parser("explain", help="explain one rule")
    p.add_argument("rule")
    p.set_defaults(func=cmd_explain)
    a = ap.parse_args(argv)
    return a.func(a)


if __name__ == "__main__":
    sys.exit(main())
