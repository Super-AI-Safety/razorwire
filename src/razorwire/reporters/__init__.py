"""Output formats: console, json, sarif, markdown, html."""

from __future__ import annotations

import html
import json
import os
import sys
from collections import Counter

from .. import __version__
from ..rules import OWASP_2025, RULES, SECURITY_SEVERITY, SEVERITIES
from ..scanner import ScanResult

COLORS = {"critical": "\033[1;97;41m", "high": "\033[1;31m", "medium": "\033[33m", "low": "\033[36m", "info": "\033[37m"}
RESET, DIM, BOLD = "\033[0m", "\033[2m", "\033[1m"


def console(result: ScanResult, color: bool | None = None) -> str:
    color = sys.stdout.isatty() and not os.environ.get("NO_COLOR") if color is None else color

    def c(code: str, s: str) -> str:
        return f"{code}{s}{RESET}" if color else s

    out = []
    for f in result.findings:
        sev = f.effective_severity
        r = f.rule
        out.append(
            f"{c(COLORS[sev], f' {sev.upper():8s}')} {c(BOLD, f.rule_id)} {r.name}  "
            f"{c(DIM, f'CWE-{r.cwe} · {r.owasp} · confidence {f.confidence}')}"
        )
        out.append(f"  {f.path}:{f.line}:{f.col}  {f.message}")
        if f.snippet:
            out.append(c(DIM, f"  │ {f.snippet}"))
        out.append(c(DIM, f"  fix: {r.fix}"))
        out.append("")
    counts = result.counts()
    summary = ", ".join(f"{n} {s}" for s, n in counts.items() if n) or "no findings"
    extra = []
    if result.suppressed:
        extra.append(f"{result.suppressed} suppressed inline")
    if result.baselined:
        extra.append(f"{result.baselined} in baseline")
    out.append(c(BOLD, f"razorwire {__version__}: {result.files_scanned} files, {summary}") + (f" ({'; '.join(extra)})" if extra else ""))
    for e in result.errors:
        out.append(c(DIM, f"warning: {e}"))
    return "\n".join(out)


def to_json(result: ScanResult) -> str:
    return json.dumps(
        {
            "tool": "razorwire",
            "version": __version__,
            "root": result.root,
            "files_scanned": result.files_scanned,
            "summary": result.counts(),
            "suppressed": result.suppressed,
            "baselined": result.baselined,
            "findings": [f.to_dict() for f in result.findings],
            "errors": result.errors,
        },
        indent=2,
    )


def sarif(result: ScanResult) -> str:
    used = sorted({f.rule_id for f in result.findings})
    rule_index = {rid: i for i, rid in enumerate(used)}
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    rules = []
    for rid in used:
        r = RULES[rid]
        rules.append(
            {
                "id": rid,
                "name": r.name,
                "shortDescription": {"text": r.summary},
                "fullDescription": {"text": f"{r.summary} {r.owasp_name}."},
                "help": {
                    "text": r.fix,
                    "markdown": f"**Fix:** {r.fix}\n\n[CWE-{r.cwe}](https://cwe.mitre.org/data/definitions/{r.cwe}.html) · {r.owasp_name}",
                },
                "helpUri": f"https://cwe.mitre.org/data/definitions/{r.cwe}.html",
                "defaultConfiguration": {"level": level[r.severity]},
                "properties": {
                    "tags": ["security", f"external/cwe/cwe-{r.cwe}", f"owasp-{r.owasp}:2025"],
                    "security-severity": SECURITY_SEVERITY[r.severity],
                    "precision": "high" if rid not in ("RW102", "RW512", "RW407") else "medium",
                },
            }
        )
    results = []
    for f in result.findings:
        results.append(
            {
                "ruleId": f.rule_id,
                "ruleIndex": rule_index[f.rule_id],
                "level": level[f.effective_severity],
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.path, "uriBaseId": "%SRCROOT%"},
                            "region": {"startLine": f.line, "startColumn": max(1, f.col)},
                        }
                    }
                ],
                "partialFingerprints": {"razorwire/v1": f.fingerprint, "primaryLocationLineHash": f.fingerprint},
                "properties": {"confidence": f.confidence, "severity": f.effective_severity, "trace": f.trace},
            }
        )
    return json.dumps(
        {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "razorwire",
                            "version": __version__,
                            "informationUri": "https://github.com/Super-AI-Safety/razorwire",
                            "rules": rules,
                        }
                    },
                    "results": results,
                    "columnKind": "unicodeCodePoints",
                }
            ],
        },
        indent=2,
    )


def markdown(result: ScanResult, limit: int = 200) -> str:
    counts = result.counts()
    out = [
        "## razorwire security scan",
        "",
        f"{result.files_scanned} files scanned · " + " · ".join(f"**{n}** {s}" for s, n in counts.items() if n),
        "",
    ]
    if not result.findings:
        out.append("No findings.")
        return "\n".join(out)
    by_owasp = Counter(f.rule.owasp for f in result.findings)
    out.append("| OWASP Top 10:2025 | Findings |\n|---|---:|")
    out += [f"| {OWASP_2025[k]} | {v} |" for k, v in sorted(by_owasp.items())]
    out.append("")
    out.append("| Severity | Rule | Location | Finding |\n|---|---|---|---|")
    for f in result.findings[:limit]:
        msg = f.message.replace("|", "\\|")
        out.append(f"| {f.effective_severity} | `{f.rule_id}` {f.rule.name} | `{f.path}:{f.line}` | {msg} |")
    if len(result.findings) > limit:
        out.append(f"\n…and {len(result.findings) - limit} more (see the SARIF/JSON report).")
    return "\n".join(out)


def to_html(result: ScanResult) -> str:
    counts = result.counts()
    sev_color = {"critical": "#b91c1c", "high": "#dc2626", "medium": "#d97706", "low": "#0891b2", "info": "#64748b"}
    rows = []
    for f in result.findings:
        r = f.rule
        rows.append(
            f'<tr data-sev="{f.effective_severity}"><td><span class="sev" style="background:{sev_color[f.effective_severity]}">'
            f'{f.effective_severity}</span></td><td><b>{f.rule_id}</b><br><span class="muted">{html.escape(r.name)}</span></td>'
            f'<td><code>{html.escape(f.path)}:{f.line}</code><br><span class="muted">CWE-{r.cwe} · {r.owasp} · {f.confidence} confidence</span></td>'
            f'<td>{html.escape(f.message)}<pre>{html.escape(f.snippet)}</pre><div class="fix">Fix: {html.escape(r.fix)}</div></td></tr>'
        )
    cards = "".join(
        f'<div class="card"><div class="n" style="color:{sev_color[s]}">{n}</div><div>{s}</div></div>' for s, n in counts.items()
    )
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>razorwire report</title><style>
body{{font:14px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;margin:0;background:#f8fafc;color:#0f172a}}
header{{background:#0b1220;color:#e2e8f0;padding:24px 32px}}h1{{margin:0;font-size:22px}}.muted{{color:#64748b;font-size:12px}}
main{{padding:24px 32px}}.cards{{display:flex;gap:12px;margin-bottom:20px}}.card{{background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:12px 18px;min-width:90px}}
.n{{font-size:26px;font-weight:700}}table{{width:100%;border-collapse:collapse;background:#fff;border:1px solid #e2e8f0}}
td{{border-top:1px solid #e2e8f0;padding:10px;vertical-align:top}}.sev{{color:#fff;border-radius:999px;padding:2px 10px;font-size:12px;text-transform:uppercase}}
pre{{background:#0f172a;color:#e2e8f0;padding:8px;border-radius:6px;white-space:pre-wrap;font-size:12px}}.fix{{color:#047857;font-size:13px}}
</style></head><body><header><h1>razorwire security report</h1><div class="muted">{html.escape(result.root)} · {result.files_scanned} files · razorwire {__version__}</div></header>
<main><div class="cards">{cards}</div><table>{"".join(rows) or "<tr><td>No findings.</td></tr>"}</table></main></body></html>"""


FORMATS = {"console": console, "json": to_json, "sarif": sarif, "markdown": markdown, "html": to_html}
__all__ = ["FORMATS", "SEVERITIES"]
