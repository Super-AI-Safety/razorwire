"""web.config / app.config, appsettings*.json, project files and package manifests."""

from __future__ import annotations

import datetime as dt
import json
import re

from ..model import Finding
from ..rules import RULES
from .secrets import is_placeholder, redact

TAG = re.compile(r"<(?P<name>[A-Za-z][\w.:-]*)\b(?P<attrs>[^<>]*?)/?>", re.S)
ATTR = re.compile(r'([\w:.-]+)\s*=\s*"([^"]*)"|([\w:.-]+)\s*=\s*\'([^\']*)\'')
XML_COMMENT = re.compile(r"<!--.*?-->", re.S)
CONN_PASSWORD = re.compile(r"(?i)(?:^|;)\s*(?:password|pwd)\s*=\s*([^;]*)")
SECRET_KEY = re.compile(
    r"(?i)(password|passwd|pwd|secret|apikey|api[_.-]?key|clientsecret|client[_.-]?secret|token|signingkey|signing[_.-]?key|jwt[_.-]?key|privatekey|accesskey|connectionstring)"
)


def _line(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _f(rule: str, rel: str, text: str, offset: int, message: str = "", confidence: str = "high", severity=None) -> Finding:
    line = _line(text, offset)
    lines = text.splitlines()
    snippet = lines[line - 1].strip() if line <= len(lines) else ""
    return Finding(
        rule_id=rule,
        path=rel,
        line=line,
        col=1,
        message=message or RULES[rule].summary,
        snippet=snippet[:240],
        confidence=confidence,
        severity=severity,
    )


def _attrs(s: str) -> dict[str, str]:
    out = {}
    for m in ATTR.finditer(s):
        k = m.group(1) or m.group(3)
        v = m.group(2) if m.group(1) else m.group(4)
        out[k.lower()] = v
    return out


def analyze_webconfig(rel: str, text: str) -> list[Finding]:
    code = XML_COMMENT.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), text)
    out: list[Finding] = []
    for m in TAG.finditer(code):
        name = m.group("name").lower()
        a = _attrs(m.group("attrs"))
        o = m.start()
        if name == "compilation" and a.get("debug", "").lower() == "true":
            out.append(_f("RW601", rel, text, o))
        elif name == "customerrors" and a.get("mode", "").lower() == "off":
            out.append(_f("RW602", rel, text, o))
        elif name == "httperrors" and a.get("errormode", "").lower() == "detailed":
            out.append(_f("RW602", rel, text, o, 'IIS httpErrors errorMode="Detailed" sends detailed errors to remote users.'))
        elif name == "trace" and a.get("enabled", "").lower() == "true":
            if a.get("localonly", "true").lower() == "false":
                out.append(_f("RW603", rel, text, o, 'Tracing is enabled and visible to remote users (localOnly="false").'))
            else:
                out.append(_f("RW603", rel, text, o, "Tracing is enabled (local only).", "medium", severity="low"))
        elif name == "pages":
            if a.get("enableviewstatemac", "").lower() == "false":
                out.append(_f("RW604", rel, text, o))
            if a.get("viewstateencryptionmode", "").lower() == "never":
                out.append(_f("RW605", rel, text, o))
            if a.get("validaterequest", "").lower() == "false":
                out.append(_f("RW204", rel, text, o, 'Request validation disabled for all pages (<pages validateRequest="false">).'))
            if a.get("enableeventvalidation", "").lower() == "false":
                out.append(
                    _f("RW615", rel, text, o, 'Event validation disabled (enableEventValidation="false"); postback values can be forged.')
                )
        elif name == "httpruntime" and a.get("requestvalidationmode", "") in ("2.0", "2"):
            out.append(_f("RW204", rel, text, o, 'requestValidationMode="2.0" limits request validation to pages only.', "medium"))
        elif name == "httpcookies":
            bad = [k for k in ("httponlycookies", "requiressl") if a.get(k, "").lower() == "false" or k not in a]
            if bad:
                out.append(
                    _f(
                        "RW606",
                        rel,
                        text,
                        o,
                        f'<httpCookies> does not set {" / ".join("httpOnlyCookies" if b == "httponlycookies" else "requireSSL" for b in bad)}="true".',
                        "high",
                    )
                )
        elif name == "forms":
            problems = []
            if a.get("requiressl", "false").lower() != "true":
                problems.append('requireSSL is not "true"')
            if a.get("protection", "").lower() in ("none", "validation", "encryption"):
                problems.append(f'protection="{a["protection"]}"')
            if a.get("cookieless", "").lower() in ("useuri", "true"):
                out.append(_f("RW609", rel, text, o, f'Forms authentication tickets in the URL (cookieless="{a["cookieless"]}").'))
            if problems:
                out.append(
                    _f(
                        "RW607",
                        rel,
                        text,
                        o,
                        f"Forms authentication: {', '.join(problems)}.",
                        "high" if "protection" in " ".join(problems) else "medium",
                    )
                )
        elif name == "sessionstate" and a.get("cookieless", "").lower() in ("true", "useuri"):
            out.append(_f("RW609", rel, text, o))
        elif name == "machinekey":
            problems = []
            for k in ("validationkey", "decryptionkey"):
                v = a.get(k, "")
                if re.fullmatch(r"[0-9A-Fa-f]{16,}", v):
                    problems.append(f"fixed {k.replace('key', 'Key')} ({redact(v)})")
            if a.get("validation", "").upper() in ("MD5", "SHA1", "3DES"):
                problems.append(f'validation="{a["validation"]}"')
            if a.get("decryption", "").upper() in ("DES", "3DES"):
                problems.append(f'decryption="{a["decryption"]}"')
            if problems:
                out.append(_f("RW608", rel, text, o, f"machineKey: {', '.join(problems)}."))
        elif a.get("certificatevalidationmode", "").lower() == "none":
            out.append(_f("RW420", rel, text, o, 'WCF certificateValidationMode="None" disables certificate validation.'))
        elif name == "add" and a.get("key", "").lower() in ASPNET_SWITCHES:
            key = a["key"].lower()
            bad, why = ASPNET_SWITCHES[key]
            val = a.get("value", "").strip().lower()
            if (bad == ">1000" and val.isdigit() and int(val) > 1000) or val == bad:
                out.append(_f("RW615", rel, text, o, f"{a['key']}={a.get('value', '').strip()}: {why}"))
        elif name == "setting" and SECRET_KEY.search(a.get("name", "")):
            vm = re.match(r"\s*<value>([^<]+)</value>", code[m.end() : m.end() + 400])
            if vm and vm.group(1).strip() and not is_placeholder(vm.group(1)):
                out.append(
                    _f(
                        "RW701",
                        rel,
                        text,
                        o,
                        f"Application setting '{a['name']}' holds a hard-coded secret ({redact(vm.group(1))}).",
                        "medium",
                    )
                )
        elif name == "network" and a.get("password", "").strip() and not is_placeholder(a["password"]):
            out.append(_f("RW701", rel, text, o, f"SMTP network credentials in config ({redact(a['password'])})."))
        elif name == "directorybrowse" and a.get("enabled", "").lower() == "true":
            out.append(_f("RW615", rel, text, o, "Directory browsing is enabled, exposing file listings."))
        elif name == "httpruntime" and a.get("enableheaderchecking", "").lower() == "false":
            out.append(_f("RW615", rel, text, o, 'enableHeaderChecking="false" allows CR/LF in response headers (response splitting).'))
        elif name == "httpruntime" and a.get("enableversionheader", "").lower() == "true":
            out.append(_f("RW615", rel, text, o, "X-AspNet-Version header discloses the framework version.", "medium", severity="low"))
        elif name == "rolemanager" and a.get("cookierequiressl", "").lower() == "false":
            out.append(_f("RW606", rel, text, o, 'roleManager cookieRequireSSL="false".'))
        elif name == "servicemetadata" and a.get("httpgetenabled", "").lower() == "true":
            out.append(_f("RW615", rel, text, o, 'WCF metadata is published over HTTP (httpGetEnabled="true").', "medium", severity="low"))
        elif name == "serviceauthorization" and a.get("principalpermissionmode", "").lower() == "none":
            out.append(_f("RW616", rel, text, o, 'WCF principalPermissionMode="None" disables role-based authorization.'))
        elif name == "transport" and a.get("msmqauthenticationmode", "").lower() == "none":
            out.append(_f("RW616", rel, text, o, 'MSMQ msmqAuthenticationMode="None".'))
        elif name in ("transport", "message") and a.get("clientcredentialtype", "").lower() == "none":
            out.append(_f("RW616", rel, text, o, f'WCF {name} clientCredentialType="None" accepts unauthenticated clients.'))
        elif (
            name == "security"
            and a.get("mode", "").lower() == "none"
            and re.search(r"<(?:\w*Binding|binding)\b", code[max(0, o - 600) : o])
        ):
            out.append(_f("RW616", rel, text, o, 'WCF binding security mode="None" (no transport or message security).'))
        elif (
            name in ("authentication", "clientcertificate", "servicecertificate", "certificatevalidation")
            and a.get("revocationmode", "").lower() == "nocheck"
        ):
            out.append(_f("RW420", rel, text, o, 'Certificate revocation checking disabled (revocationMode="NoCheck").', "medium"))
        elif name == "servicedebug" and a.get("includeexceptiondetailinfaults", "").lower() == "true":
            out.append(_f("RW611", rel, text, o))
        elif name == "add" and "connectionstring" in a:
            out += _connection_string(rel, text, o, a.get("name", "?"), a["connectionstring"])
        elif name == "add" and "key" in a and "value" in a:
            if (
                SECRET_KEY.search(a["key"])
                and a["value"].strip()
                and not is_placeholder(a["value"])
                and not re.fullmatch(r"(?i)true|false|\d+", a["value"])
            ):
                out.append(
                    _f("RW701", rel, text, o, f"appSetting '{a['key']}' holds a hard-coded secret ({redact(a['value'])}).", "medium")
                )
        elif name == "credentials" and a.get("passwordformat", "").lower() == "clear":
            out.append(_f("RW701", rel, text, o, 'Forms credentials stored in clear text (passwordFormat="Clear").'))
        elif name == "user" and "password" in a and a["password"] and not is_placeholder(a["password"]):
            out.append(_f("RW701", rel, text, o, f"User '{a.get('name', '?')}' has a password in web.config ({redact(a['password'])})."))
    return out


# Documented ASP.NET appSettings switches that relax a protection: key -> (insecure value, reason)
ASPNET_SWITCHES = {
    "aspnet:uselegacyencryption": ("true", "uses legacy (pre-4.5) cryptography for protected data"),
    "aspnet:uselegacymachinekeyencryption": ("true", "uses legacy machineKey encryption"),
    "aspnet:uselegacyformsauthenticationticketcompatibility": ("true", "accepts legacy forms-authentication tickets"),
    "aspnet:allowrelaxedhttpusername": ("true", "relaxes validation of HTTP user names"),
    "aspnet:allowrelaxedrelativeurl": ("true", "relaxes relative URL validation"),
    "aspnet:javascriptdonotencodeampersand": ("true", "turns off ampersand encoding in JavaScriptStringEncode"),
    "aspnet:scriptresourceallownonjsfiles": ("true", "lets ScriptResource.axd serve non-JavaScript files"),
    "aspnet:usehostheaderforrequesturl": ("true", "builds Request.Url from the client-controlled Host header"),
    "aspnet:allowanonymousimpersonation": ("true", "impersonates the anonymous account"),
    "aspnet:allowrelaxedunicodedecoding": ("true", "relaxes Unicode decoding (validation bypass risk)"),
    "aspnet:allowutf7requestcontentencoding": ("true", "accepts UTF-7 request encoding (XSS filter bypass)"),
    "aspnet:maxhttpcollectionkeys": (">1000", "raises the hash-collision DoS limit (MS11-100)"),
    "aspnet:maxjsondeserializermembers": (">1000", "raises the JSON hash-collision DoS limit"),
}


def _connection_string(rel: str, text: str, offset: int, name: str, cs: str, confidence: str = "high") -> list[Finding]:
    out = []
    pm = CONN_PASSWORD.search(cs)
    integrated = re.search(r"(?i)(integrated\s+security|trusted_connection)\s*=\s*(true|yes|sspi)", cs)
    if pm and pm.group(1).strip() and not is_placeholder(pm.group(1)):
        out.append(_f("RW701", rel, text, offset, f"Connection string '{name}' contains a password ({redact(pm.group(1))}).", confidence))
    elif pm and not pm.group(1).strip() and not integrated:
        out.append(_f("RW701", rel, text, offset, f"Connection string '{name}' uses an empty password.", confidence))
    if re.search(
        r"(?i)(?:^|;)\s*(?:encrypt\s*=\s*(?:false|no)|sslmode\s*=\s*(?:disable|allow|prefer)|trustservercertificate\s*=\s*true)", cs
    ):
        out.append(_f("RW422", rel, text, offset, f"Connection string '{name}' disables encryption or certificate validation.", confidence))
    return out


def _strip_json_comments(text: str) -> str:
    out, i, n, in_str = [], 0, len(text), False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
        elif c == '"':
            in_str = True
            out.append(c)
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            seg = text[i : (n if j < 0 else j + 2)]
            out.append(re.sub(r"[^\n]", " ", seg))
            i = n if j < 0 else j + 2
            continue
        else:
            out.append(c)
        i += 1
    return "".join(out)


def analyze_appsettings(rel: str, text: str) -> list[Finding]:
    out: list[Finding] = []
    try:
        data = json.loads(re.sub(r",(\s*[}\]])", r"\1", _strip_json_comments(text)))
    except (json.JSONDecodeError, ValueError):
        return out
    dev = bool(re.search(r"(?i)appsettings\.(?:development|docker|local|test|testing|ci|e2e|postgresql|sqlite)\b", rel))

    def locate(key: str, value) -> int:
        pat = re.compile(
            r'"'
            + re.escape(key)
            + r'"\s*:\s*'
            + (re.escape(json.dumps(value)) if not isinstance(value, str) else '"' + re.escape(value)[:80])
        )
        m = pat.search(text)
        return m.start() if m else 0

    def walk(node, path: list[str]):
        if isinstance(node, dict):
            for k, v in node.items():
                walk(v, path + [k])
        elif isinstance(node, list):
            for v in node:
                walk(v, path)
        elif isinstance(node, str) and path:
            key = path[-1]
            parent = path[-2] if len(path) > 1 else ""
            if parent.lower() == "connectionstrings" or "connectionstring" in key.lower():
                out.extend(_connection_string(rel, text, locate(key, node), key, node, "medium" if dev else "high"))
                return
            if SECRET_KEY.search(key) and node.strip() and not is_placeholder(node) and len(node) >= 4:
                full = ":".join(path)
                rule = "RW702" if re.search(r"(?i)(jwt|signing|issuersigning)", full) else "RW701"
                out.append(
                    _f(
                        rule,
                        rel,
                        text,
                        locate(key, node),
                        f"'{full}' holds a hard-coded secret ({redact(node)}).",
                        "medium" if dev else "high",
                    )
                )
        elif node is True and path and path[-1].lower() == "detailederrors":
            out.append(_f("RW613", rel, text, locate(path[-1], True), confidence="high"))

    walk(data, [])
    return out


# --- runtimes and packages ---------------------------------------------------------------------

# End-of-support dates (Microsoft .NET and .NET Framework lifecycle), as at December 2026.
EOL = {
    "netcoreapp1.0": "2019-06-27",
    "netcoreapp1.1": "2019-06-27",
    "netcoreapp2.0": "2018-10-01",
    "netcoreapp2.1": "2021-08-21",
    "netcoreapp2.2": "2019-12-23",
    "netcoreapp3.0": "2020-03-03",
    "netcoreapp3.1": "2022-12-13",
    "net5.0": "2022-05-10",
    "net6.0": "2024-11-12",
    "net7.0": "2024-05-14",
    "net8.0": "2026-11-10",
    "net9.0": "2026-11-10",
    # .NET Framework
    "net20": "2011-07-12",
    "net30": "2011-07-12",
    "net40": "2016-01-12",
    "net45": "2016-01-12",
    "net451": "2016-01-12",
    "net452": "2022-04-26",
    "net46": "2022-04-26",
    "net461": "2022-04-26",
}


def normalise_framework(fw: str) -> str:
    fw = fw.strip().lower()
    fw = re.sub(r"-.*$", "", fw)  # net8.0-windows -> net8.0
    m = re.fullmatch(r"v(\d)\.(\d)(?:\.(\d))?", fw)  # TargetFrameworkVersion v4.5.2
    if m:
        return "net" + "".join(g for g in m.groups() if g)
    return fw


def analyze_project(rel: str, text: str, today: dt.date | None = None) -> tuple[list[Finding], list[str], list[tuple[str, str, int]]]:
    """Returns findings, target frameworks, and (package, version, offset) references."""
    today = today or dt.date.today()
    out: list[Finding] = []
    fws: list[str] = []
    for m in re.finditer(r"<TargetFrameworks?>([^<]+)</TargetFrameworks?>|<TargetFrameworkVersion>([^<]+)</TargetFrameworkVersion>", text):
        raw = m.group(1) or m.group(2)
        for fw in raw.split(";"):
            if not fw.strip():
                continue
            norm = normalise_framework(fw)
            fws.append(norm)
            eol = EOL.get(norm)
            if eol and dt.date.fromisoformat(eol) <= today:
                out.append(
                    _f(
                        "RW901",
                        rel,
                        text,
                        m.start(),
                        f"Target framework {fw.strip()} reached end of support on {eol}; it no longer receives security fixes.",
                    )
                )
    pkgs: list[tuple[str, str, int]] = []
    for m in TAG.finditer(text):
        name = m.group("name")
        if name not in ("PackageReference", "PackageVersion", "package"):
            continue
        a = _attrs(m.group("attrs"))
        pkg = a.get("include") or a.get("id") or a.get("update")
        ver = a.get("version", "")
        if not ver:
            vm = re.match(r"\s*<Version>([^<]+)</Version>", text[m.end() : m.end() + 200])
            ver = vm.group(1) if vm else ""
        if not pkg:
            continue
        if ver and ("*" in ver or re.search(r"[\[(][^,\])]*,\s*[\])]", ver) and not re.fullmatch(r"\[[^,]+\]", ver)):
            out.append(_f("RW903", rel, text, m.start(), f"Package {pkg} uses a floating/open version range ({ver}).", "high"))
        elif ver:
            pkgs.append((pkg, ver.strip("[]"), m.start()))
    return out, fws, pkgs
