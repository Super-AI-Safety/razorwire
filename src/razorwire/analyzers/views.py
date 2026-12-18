"""Razor (.cshtml, .razor) and Web Forms markup (.aspx, .ascx, .master) checks."""

from __future__ import annotations

import re

from ..model import Finding
from ..rules import RULES

RAZOR_COMMENT = re.compile(r"@\*.*?\*@", re.S)
HTML_COMMENT = re.compile(r"<!--.*?-->", re.S)
WEBFORMS_COMMENT = re.compile(r"<%--.*?--%>", re.S)

RAW_CALL = re.compile(r"(?:@|\b)(?:Html\s*\.\s*Raw|new\s+HtmlString|new\s+MvcHtmlString|MvcHtmlString\s*\.\s*Create)\s*\(")
MARKUP_CAST = re.compile(r"\(\s*MarkupString\s*\)")
UNENCODED_EXPR = re.compile(r"<%=(?!=)\s*(.*?)\s*%>", re.S)
SAFE_EXPR = re.compile(
    r"^(?:Html\s*\.|Url\s*\.|ResolveUrl\s*\(|ResolveClientUrl\s*\(|Page\s*\.\s*ResolveUrl|\w+\s*\.\s*ClientID\b|"
    r"DateTime\s*\.|Resources\.|Scripts\s*\.\s*Render|Styles\s*\.\s*Render|System\s*\.\s*Web\s*\.\s*Optimization|"
    r"HttpUtility\s*\.\s*(?:Html|JavaScriptString|Url)\w*Encode|Server\s*\.\s*HtmlEncode|\"[^\"]*\"\s*$)"
)
PAGE_DIRECTIVE = re.compile(r"<%@\s*(?:Page|Control|Master)\b[^%]*%>", re.S | re.I)


def _blank(text: str, pattern: re.Pattern) -> str:
    return pattern.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), text)


def _line(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _finding(rule: str, rel: str, text: str, offset: int, message: str = "", confidence: str = "medium") -> Finding:
    line = _line(text, offset)
    lines = text.splitlines()
    return Finding(
        rule_id=rule,
        path=rel,
        line=line,
        col=offset - (text.rfind("\n", 0, offset) + 1) + 1,
        message=message or RULES[rule].summary,
        snippet=lines[line - 1].strip()[:240] if line <= len(lines) else "",
        confidence=confidence,
    )


def _paren_arg(text: str, open_pos: int) -> str:
    depth = 0
    for j in range(open_pos, min(len(text), open_pos + 2000)):
        if text[j] == "(":
            depth += 1
        elif text[j] == ")":
            depth -= 1
            if depth == 0:
                return text[open_pos + 1 : j]
    return text[open_pos + 1 : open_pos + 200]


def analyze_razor(rel: str, text: str) -> list[Finding]:
    code = _blank(_blank(text, RAZOR_COMMENT), HTML_COMMENT)
    out = []
    for m in RAW_CALL.finditer(code):
        arg = _paren_arg(code, m.end() - 1).strip()
        if re.fullmatch(r'@?"[^"]*"', arg) or not arg:
            continue
        user = re.search(r"Request\s*\.|Query\s*\[|Form\s*\[|ViewBag\.|ViewData\[|QueryString", arg)
        out.append(
            _finding(
                "RW201",
                rel,
                text,
                m.start(),
                f"{RULES['RW201'].summary} Expression: {arg[:80]}",
                "high" if user else "medium",
            )
        )
    for m in MARKUP_CAST.finditer(code):
        out.append(_finding("RW201", rel, text, m.start(), "(MarkupString) cast renders the value as raw HTML.", "medium"))
    return out


def analyze_webforms(rel: str, text: str) -> list[Finding]:
    code = _blank(_blank(text, WEBFORMS_COMMENT), HTML_COMMENT)
    out = []
    for m in UNENCODED_EXPR.finditer(code):
        expr = m.group(1).strip()
        if not expr or SAFE_EXPR.match(expr):
            continue
        user = re.search(r"\bRequest\b|QueryString|\.Form\b|\.Text\b", expr)
        out.append(
            _finding(
                "RW202",
                rel,
                text,
                m.start(),
                f"{RULES['RW202'].summary} Expression: {expr[:80]}",
                "high" if user else "low",
            ),
        )
        if user:
            out[-1].rule_id = "RW203"
            out[-1].message = f"{RULES['RW203'].summary} <%= {expr[:80]} %> writes request data without encoding."
    for d in PAGE_DIRECTIVE.finditer(code):
        tag = d.group(0)
        if re.search(r'ValidateRequest\s*=\s*"false"', tag, re.I):
            out.append(_finding("RW204", rel, text, d.start(), 'Page directive sets ValidateRequest="false".', "high"))
        if re.search(r'EnableViewStateMac\s*=\s*"false"', tag, re.I):
            out.append(_finding("RW604", rel, text, d.start(), 'Page directive sets EnableViewStateMac="false".', "high"))
        if re.search(r'\bTrace\s*=\s*"true"', tag, re.I):
            out.append(_finding("RW603", rel, text, d.start(), 'Page directive enables tracing (Trace="true").', "high"))
        if re.search(r'EnableEventValidation\s*=\s*"false"', tag, re.I):
            out.append(
                _finding("RW615", rel, text, d.start(), 'Page directive disables event validation (EnableEventValidation="false").', "high")
            )
        if re.search(r'ViewStateEncryptionMode\s*=\s*"Never"', tag, re.I):
            out.append(_finding("RW605", rel, text, d.start(), confidence="high"))
    return out
