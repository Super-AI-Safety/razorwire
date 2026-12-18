"""Lightweight C# structure recovery: classes, methods, attributes, parameters.

Works on the masked source from :mod:`razorwire.lexer`, so braces inside strings and comments
never confuse it. It is deliberately tolerant: partial or non-compiling code still yields
methods, which is what a pre-build scanner needs.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .lexer import Source, matching, split_args

CONTROL_KEYWORDS = {
    "if",
    "for",
    "foreach",
    "while",
    "switch",
    "catch",
    "using",
    "lock",
    "fixed",
    "return",
    "new",
    "else",
    "do",
    "try",
    "finally",
    "checked",
    "unchecked",
    "nameof",
    "typeof",
    "sizeof",
    "default",
    "when",
    "base",
    "this",
    "throw",
    "await",
    "yield",
    "get",
    "set",
    "init",
    "add",
    "remove",
}

SAFE_PARAM_TYPES = {
    "int",
    "long",
    "short",
    "byte",
    "sbyte",
    "uint",
    "ulong",
    "ushort",
    "bool",
    "decimal",
    "double",
    "float",
    "guid",
    "datetime",
    "datetimeoffset",
    "timespan",
    "char",
    "int32",
    "int64",
    "int16",
    "boolean",
    "cancellationtoken",
    "eventargs",
    "object sender",
    "httpcontext",
    "ilogger",
    "dateonly",
    "timeonly",
}

CONTROLLER_BASES = re.compile(r"\b(Controller|ControllerBase|ApiController|ODataController|AsyncController)\b")
PAGE_BASES = re.compile(r"\b(Page|UserControl|MasterPage|System\.Web\.UI\.Page)\b")
PAGEMODEL_BASES = re.compile(r"\bPageModel\b")
HTTP_VERB_ATTR = re.compile(r"\bHttp(Post|Put|Delete|Patch|Get|Head|Options)\b")


SERVICE_TYPE = re.compile(
    r"(?:DbContext|Context|Db|Database|Service|Repository|Repo|Factory|Options|Validator|Configuration|Environment|Logger|"
    r"Provider|Manager|Store|Cache|Mediator|Sender|Publisher|HttpClient|LinkGenerator|IAntiforgery|ClaimsPrincipal|HttpRequest|HttpResponse)"
    r"(?:<[^>]*>)?\??$"
)
MAP_RE = re.compile(r"\.\s*Map(?:Get|Post|Put|Delete|Patch|Methods|Fallback)\s*\(")


@dataclass
class Param:
    name: str
    type: str
    attributes: str

    @property
    def user_controlled(self) -> bool:
        t = self.type.strip().rstrip("?").lower()
        t = re.sub(r"^system\.", "", t)
        if t in SAFE_PARAM_TYPES or t.endswith("cancellationtoken") or "logger" in t:
            return False
        if re.search(r"\[(FromServices|FromKeyedServices)\b", self.attributes):
            return False
        if not re.search(r"\[From(?:Body|Query|Route|Form|Header)\b", self.attributes) and SERVICE_TYPE.search(self.type.strip()):
            return False  # injected service (common in minimal APIs and Razor Pages handlers)
        return True


@dataclass
class Method:
    name: str
    cls: Class
    attributes: str
    modifiers: str
    params: list[Param]
    sig_start: int
    body_start: int  # offset of '{' (or start of expression body)
    body_end: int  # offset of matching '}' (exclusive end of expression body)
    endpoint: bool = False  # registered as a minimal-API handler (app.MapGet/MapPost/...)

    @property
    def is_public(self) -> bool:
        return "public" in self.modifiers.split()

    @property
    def http_verbs(self) -> set[str]:
        return {m.group(1).lower() for m in HTTP_VERB_ATTR.finditer(self.attributes)}

    @property
    def is_entrypoint(self) -> bool:
        c = self.cls
        if self.endpoint:
            return True
        if "NonAction" in self.attributes or "static" in self.modifiers.split():
            return False
        if re.search(r"\[(WebMethod|OperationContract)\b", self.attributes):
            return True
        if c.kind == "controller":
            return self.is_public and self.name != c.name
        if c.kind == "pagemodel":
            return self.name.startswith("On")
        if c.kind == "service":
            if c.is_asmx:
                return False  # ASMX exposes only [WebMethod] methods (handled above)
            return self.is_public and self.name != c.name
        if c.kind == "hub":
            return self.is_public and self.name != c.name and not self.name.startswith("On")
        return False


@dataclass
class Class:
    name: str
    bases: str
    attributes: str
    start: int
    body_start: int
    body_end: int
    methods: list[Method] = field(default_factory=list)
    bound_properties: set[str] = field(default_factory=set)

    @property
    def kind(self) -> str:
        if CONTROLLER_BASES.search(self.bases) or re.search(r"\[(ApiController|Controller)\b", self.attributes):
            return "controller"
        if self.name.endswith("Controller") and self.bases:
            return "controller"
        if re.search(r"\bHub\b|\bHub\s*<", self.bases):
            return "hub"
        if PAGEMODEL_BASES.search(self.bases):
            return "pagemodel"
        if PAGE_BASES.search(self.bases):
            return "webforms"
        if re.search(r"\[(ServiceContract|WebService)\b", self.attributes) or re.search(r"\bWebService\b", self.bases):
            return "service"
        return "other"

    @property
    def is_asmx(self) -> bool:
        return bool(re.search(r"\[\s*WebService\b", self.attributes) or re.search(r"\bWebService\b", self.bases))

    @property
    def is_api(self) -> bool:
        return "ApiController" in self.attributes or re.search(r"\bControllerBase\b|\bApiController\b", self.bases)


CLASS_RE = re.compile(
    r"\b(?:class|record|struct)\s+(?P<name>[A-Za-z_]\w*)\s*(?:<[^>{]*>)?\s*(?:\([^)]*\))?\s*"
    r"(?::\s*(?P<bases>[^{;]+?))?\s*(?:where\s[^{]+)?\{"
)
METHOD_RE = re.compile(
    r"(?P<mods>(?:(?:public|private|protected|internal|static|async|virtual|override|sealed|new|extern|unsafe|partial)\s+)*)"
    r"(?:(?P<ret>[A-Za-z_][\w.]*(?:\s*<[^;{}()]*?>)?(?:\[\])*\??)\s+)?"
    r"(?P<name>[A-Za-z_]\w*)\s*(?:<[^;{}()]*?>)?\s*\("
)
ATTR_BLOCK_RE = re.compile(r"(\s*\[[^\[\]]*(?:\[[^\[\]]*\][^\[\]]*)*\])+\s*$")


def _attributes_before(masked: str, pos: int) -> str:
    """Return the attribute blocks ([...]) immediately preceding pos, skipping modifiers."""
    head = masked[max(0, pos - 2000) : pos]
    head = re.sub(
        r"(?:\b(?:public|private|protected|internal|static|async|virtual|override|sealed|abstract|partial|new|readonly|unsafe)\s+)*$",
        "",
        head,
    )
    m = ATTR_BLOCK_RE.search(head)
    return m.group(0) if m else ""


def _depth_map(masked: str, start: int, end: int) -> list[int]:
    depth = 0
    out = []
    for j in range(start, end):
        c = masked[j]
        if c == "}":
            depth -= 1
        out.append(depth)
        if c == "{":
            depth += 1
    return out


def parse_params(masked: str, text: str, start: int, end: int) -> list[Param]:
    params = []
    for s, e in split_args(masked, start, end):
        raw = masked[s:e].strip()
        if not raw:
            continue
        lead = re.match(r"^\s*(?:\[[^\]]*\]\s*)+", raw)
        attrs = lead.group(0) if lead else ""
        rest = raw[len(attrs) :]
        rest = rest.split("=")[0].strip()
        rest = re.sub(r"^(this|ref|out|in|params|scoped)\s+", "", rest)
        parts = rest.rsplit(None, 1)
        if len(parts) == 2:
            params.append(Param(name=parts[1], type=parts[0], attributes=attrs))
    return params


def parse(src: Source) -> list[Class]:
    masked = src.masked
    classes: list[Class] = []
    for m in CLASS_RE.finditer(masked):
        open_brace = m.end() - 1
        close = matching(masked, open_brace, "{", "}")
        cls = Class(
            name=m.group("name"),
            bases=(m.group("bases") or "").strip(),
            attributes=_attributes_before(masked, m.start()),
            start=m.start(),
            body_start=open_brace,
            body_end=close,
        )
        _parse_members(src, cls)
        classes.append(cls)
    # methods belong to their innermost class: drop methods also claimed by an enclosing class
    for outer in classes:
        inner_spans = [
            (c.body_start, c.body_end)
            for c in classes
            if c is not outer and outer.body_start < c.body_start and c.body_end <= outer.body_end
        ]
        outer.methods = [mt for mt in outer.methods if not any(s < mt.sig_start < e for s, e in inner_spans)]
    _minimal_api(src, classes)
    return classes


def _minimal_api(src: Source, classes: list[Class]) -> None:
    """Mark methods registered with app.MapGet/MapPost/... as entry points and model inline lambda handlers."""
    masked = src.masked
    handlers: set[str] = set()
    holder: Class | None = None
    for m in MAP_RE.finditer(masked):
        open_paren = m.end() - 1
        close = matching(masked, open_paren)
        for a, b in split_args(masked, open_paren + 1, close)[1:]:
            arg = masked[a:b]
            hm = re.fullmatch(r"\s*(?:\(\s*Delegate\s*\)\s*)?(?:[\w.]+\.)?([A-Za-z_]\w*)\s*", arg)
            if hm:
                handlers.add(hm.group(1))
                continue
            lm = re.match(r"\s*(?:\[[^\]]*\]\s*)*(?:static\s+)?(?:async\s+)?\(", arg)
            if not lm:
                continue
            p_open = a + lm.end() - 1
            p_close = matching(masked, p_open)
            am = re.match(r"\s*(?::\s*[\w<>.?]+\s*)?=>\s*", masked[p_close + 1 : b])
            if not am:
                continue
            body = p_close + 1 + am.end()
            if masked[body : body + 1] == "{":
                bstart, bend = body, matching(masked, body, "{", "}")
            else:
                bstart, bend = body - 1, b
            if holder is None:
                holder = Class(name="MinimalApi", bases="", attributes="", start=m.start(), body_start=m.start(), body_end=m.start())
                classes.append(holder)
            line = src.line_of(m.start())
            holder.methods.append(
                Method(
                    name=f"lambda@{line}",
                    cls=holder,
                    attributes="",
                    modifiers="",
                    params=parse_params(masked, src.text, p_open + 1, p_close),
                    sig_start=a,
                    body_start=bstart,
                    body_end=bend,
                    endpoint=True,
                )
            )
    if handlers:
        for cls in classes:
            for mt in cls.methods:
                if mt.name in handlers:
                    mt.endpoint = True


def _parse_members(src: Source, cls: Class) -> None:
    masked = src.masked
    start, end = cls.body_start + 1, cls.body_end
    depths = _depth_map(masked, start, end)
    for m in METHOD_RE.finditer(masked, start, end):
        if depths[m.start() - start] != 0:
            continue
        name = m.group("name")
        if name in CONTROL_KEYWORDS or (m.group("ret") or "") in CONTROL_KEYWORDS:
            continue
        if not m.group("ret") and name != cls.name:
            continue  # a call, not a declaration
        paren = m.end() - 1
        pclose = matching(masked, paren)
        after = masked[pclose + 1 : pclose + 400]
        am = re.match(r"\s*(?::\s*(?:base|this)\s*\([^)]*\)\s*)?(?:where\s[^{=;]+)?(\{|=>)", after)
        if not am:
            continue
        if am.group(1) == "{":
            bstart = pclose + 1 + am.start(1)
            bend = matching(masked, bstart, "{", "}")
        else:
            bstart = pclose + 1 + am.end(1)
            semi = masked.find(";", bstart)
            bend = semi if semi >= 0 else end
        cls.methods.append(
            Method(
                name=name,
                cls=cls,
                attributes=_attributes_before(masked, m.start()),
                modifiers=m.group("mods") or "",
                params=parse_params(masked, src.text, paren + 1, pclose),
                sig_start=m.start(),
                body_start=bstart,
                body_end=bend,
            )
        )
    for pm in re.finditer(r"\[BindProperty[^\]]*\]\s*(?:public\s+)?[\w<>\[\]?.]+\s+(\w+)\s*\{", masked[start:end]):
        cls.bound_properties.add(pm.group(1))
