"""Intraprocedural taint tracking for C# methods.

Within one method body, statements are processed in order. A variable becomes tainted when it
is assigned from an expression that contains a taint *source* (Request.Query, Request.Form,
cookies, headers, action parameters bound from the request, Web Forms input controls,
Console.ReadLine) or another tainted variable. Sanitisers specific to a sink category
(HtmlEncode for XSS, int.Parse for SQL, Path.GetFileName for paths...) are removed from an
expression before it is checked, so `int.Parse(Request.Query["id"])` is not SQL-injectable.

This is deliberately simpler than a full data-flow engine: no inter-procedural flow, no
aliasing, no path sensitivity. Its job is to rank findings by evidence, not to prove absence.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .lexer import matching

REQUEST_SOURCE = re.compile(
    r"(?<![\w.])(?:(?:HttpContext|this|Context|System\.Web\.HttpContext\.Current|HttpContext\.Current)\s*\.\s*)?"
    r"Request\s*(?:\.\s*(?:Unvalidated\s*\.\s*)?(?:QueryString|Query|Form|Params|Cookies|Headers|Body|InputStream|"
    r"RawUrl|PathInfo|RouteValues|ServerVariables|Files|UrlReferrer|UserAgent|BodyReader)\b|\s*\[)"
)
OTHER_SOURCES = re.compile(
    r"(?<![\w.])(?:System\s*\.\s*)?(?:RouteData\s*\.\s*Values|Console\s*\.\s*(?:ReadLine|In\s*\.\s*ReadLine)\s*\(|"
    r"Environment\s*\.\s*GetCommandLineArgs\s*\(|ReadFormAsync\s*\(|HttpUtility\s*\.\s*ParseQueryString\s*\()"
)
WEBFORMS_SOURCE = re.compile(
    r"(?<![\w.])(?:(?:txt|tb|tbx|textBox|TextBox|input|hf|hdn|hidden)\w*\s*\.\s*(?:Text|Value)\b|\w+\s*\.\s*SelectedValue\b|"
    r"\w+\s*\.\s*PostedFile\s*\.\s*FileName\b|(?:fu|file|upload)\w*\s*\.\s*FileName\b)"
)

IDENT = re.compile(r"(?<![\w.])(?:this\s*\.\s*)?([A-Za-z_]\w*)((?:\s*\.\s*[A-Za-z_]\w*)*)")

NUMERIC_SANITIZERS = [
    r"(?:int|long|short|Int32|Int64|Int16|decimal|double|float|Guid|DateTime|bool|byte)\s*\.\s*Parse",
    r"Convert\s*\.\s*To(?:Int\d+|Decimal|Double|Boolean|DateTime|Byte|Single)",
    r"Guid\s*\.\s*(?:Parse|ParseExact)",
    r"\.\s*Count\s*\(?",
    r"\.\s*Length\b",
]
SANITIZERS: dict[str, list[str]] = {
    "sql": NUMERIC_SANITIZERS,
    "cmd": NUMERIC_SANITIZERS,
    "path": NUMERIC_SANITIZERS + [r"Path\s*\.\s*GetFileName(?:WithoutExtension)?", r"Path\s*\.\s*GetExtension"],
    "xss": NUMERIC_SANITIZERS
    + [
        r"\w*Html(?:Attribute)?Encode",
        r"Encoder\s*\.\s*\w*Encode",
        r"\.\s*Encode",
        r"JavaScriptStringEncode",
        r"AntiXssEncoder\s*\.\s*\w+",
        r"Sanitize\w*",
        r"UrlEncode",
    ],
    "redirect": NUMERIC_SANITIZERS,
    "url": NUMERIC_SANITIZERS + [r"UrlEncode", r"Uri\s*\.\s*EscapeDataString"],
    "ldap": NUMERIC_SANITIZERS + [r"\w*Ldap\w*Encode\w*", r"Escape\w*Ldap\w*", r"LdapEscape\w*"],
    "xpath": NUMERIC_SANITIZERS + [r"\w*XPath\w*Escape\w*"],
    "regex": NUMERIC_SANITIZERS + [r"Regex\s*\.\s*Escape"],
    "log": NUMERIC_SANITIZERS + [r"\.\s*Replace"],
    "header": NUMERIC_SANITIZERS + [r"UrlEncode", r"\.\s*Replace"],
    "code": NUMERIC_SANITIZERS,
    "any": NUMERIC_SANITIZERS,
}


def _squash(s: str) -> str:
    return re.sub(r"\s+", "", s)


def strip_calls(expr: str, patterns: list[str]) -> str:
    """Replace calls/members matching any pattern (with their argument lists) by a constant."""
    for pat in patterns:
        while True:
            m = re.search(pat, expr)
            if not m:
                break
            end = m.end()
            rest = expr[end:]
            pm = re.match(r"\s*\(", rest)
            if pm:
                close = matching(expr, end + pm.end() - 1)
                expr = expr[: m.start()] + " 0 " + expr[close + 1 :]
            else:
                expr = expr[: m.start()] + " 0 " + expr[end:]
    return expr


@dataclass
class TaintState:
    tainted: dict[str, str] = field(default_factory=dict)  # variable -> origin description
    webforms: bool = False
    clean_for: dict[str, frozenset] = field(default_factory=dict)  # variable -> categories it was sanitised for

    def copy(self) -> TaintState:
        return TaintState(dict(self.tainted), self.webforms, dict(self.clean_for))

    def taint(self, name: str, origin: str, rhs: str) -> None:
        self.tainted[name] = origin
        clean = frozenset(c for c in SANITIZERS if c != "any" and self.check(rhs, c) is None)
        if clean:
            self.clean_for[name] = clean
        else:
            self.clean_for.pop(name, None)

    def check(self, expr: str, category: str = "any") -> str | None:
        """Return a description of the taint origin if expr is tainted for this category."""
        cleaned = strip_calls(expr, SANITIZERS.get(category, SANITIZERS["any"]))
        m = REQUEST_SOURCE.search(cleaned)
        if m:
            return "HTTP request data (" + _squash(m.group(0)).rstrip("[") + ")"
        m = OTHER_SOURCES.search(cleaned)
        if m:
            src = _squash(m.group(0)).rstrip("(")
            return f"console input ({src})" if "Console" in src else f"external input ({src})"
        if self.webforms:
            m = WEBFORMS_SOURCE.search(cleaned)
            if m:
                return "Web Forms control value (" + _squash(m.group(0)) + ")"
        for m in IDENT.finditer(cleaned):
            base = m.group(1)
            if base in self.tainted and category not in self.clean_for.get(base, ()):
                return self.tainted[base]
        return None


ASSIGN_RE = re.compile(
    r"^\s*(?:(?:var|[A-Za-z_][\w.]*(?:\s*<[^=;]*?>)?(?:\[\])*\??)\s+)?(?P<lhs>[A-Za-z_][\w.]*(?:\s*\[[^\]]*\])?)\s*"
    r"(?P<op>\+=|\?\?=|=)(?![=>])\s*(?P<rhs>.*)$",
    re.S,
)
FOREACH_RE = re.compile(r"foreach\s*\(\s*(?:var|[\w.<>\[\]?]+)\s+(\w+)\s+in\s+(.+)\)\s*$", re.S)
APPEND_RE = re.compile(r"(?<![\w.])([A-Za-z_]\w*)\s*\.\s*(?:Append|AppendLine|AppendFormat|Add|Insert|Concat)\s*\(")
OUT_RE = re.compile(r"\bout\s+(?:var|[\w.<>]+)\s+(\w+)")


def update(state: TaintState, stmt: str) -> None:
    """Update taint state for one statement (masked text)."""
    s = stmt.strip()
    if not s:
        return
    fm = FOREACH_RE.search(s)
    if fm:
        origin = state.check(fm.group(2))
        if origin:
            state.tainted[fm.group(1)] = origin
        return
    # `using (var x = ...)` / `if (x = ...)` style wrappers
    s = re.sub(r"^(?:using|lock|fixed)\s*\(\s*", "", s)
    s = re.sub(r"^await\s+", "", s)
    m = ASSIGN_RE.match(s)
    if m and "=>" not in m.group("lhs"):
        lhs = re.sub(r"\s+", "", m.group("lhs"))
        base = re.sub(r"^this\.", "", lhs).split(".")[0].split("[")[0]
        rhs = m.group("rhs")
        origin = state.check(rhs)
        if origin:
            if "." in lhs or "[" in lhs or m.group("op") != "=":
                state.tainted[base] = origin
            else:
                state.taint(base, origin, rhs)
        elif m.group("op") == "=" and "." not in lhs and "[" not in lhs:
            state.tainted.pop(base, None)
            state.clean_for.pop(base, None)
        return
    for am in APPEND_RE.finditer(s):
        open_paren = am.end() - 1
        args = s[open_paren + 1 : matching(s, open_paren)]
        origin = state.check(args)
        if origin:
            state.tainted[am.group(1)] = origin
    for om in OUT_RE.finditer(s):
        state.tainted.pop(om.group(1), None)
