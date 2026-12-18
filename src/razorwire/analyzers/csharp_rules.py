"""C# analysis: taint sinks, API-misuse patterns, controller-level checks, error handling, secrets."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from ..csharp import Class, Method, parse
from ..lexer import Source, lex, matching, split_args
from ..model import Finding, ProjectContext
from ..rules import RULES
from ..taint import TaintState, update
from .secrets import is_placeholder, redact

# ------------------------------------------------------------------------------------------------
# Taint sinks
# ------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Sink:
    rule: str
    category: str
    pattern: re.Pattern
    args: str | int | tuple = "all"  # "all", index, tuple of indexes, or "assign"
    name: str = ""
    receiver: re.Pattern | None = None  # must match the identifier before the dot
    guard: re.Pattern | None = None  # if the method body matches this, the sink is considered handled


def _p(s: str) -> re.Pattern:
    return re.compile(s)


SQL_CTORS = r"(?:Sql|OleDb|Odbc|MySql|Npgsql|SQLite|Sqlite|Oracle|Db2|Fb)(?:Command|DataAdapter)"
SINKS: list[Sink] = [
    # SQL
    Sink("RW101", "sql", _p(r"\bnew\s+" + SQL_CTORS + r"\s*\("), 0, "ADO.NET command"),
    Sink("RW101", "sql", _p(r"\.\s*CommandText\s*=(?!=)"), "assign", "DbCommand.CommandText"),
    Sink(
        "RW101",
        "sql",
        _p(
            r"\.\s*(?:FromSqlRaw|ExecuteSqlRaw|ExecuteSqlRawAsync|SqlQueryRaw|FromSql|ExecuteSqlCommand|ExecuteSqlCommandAsync|SqlQuery)\s*(?:<[^>]*>)?\s*\("
        ),
        0,
        "EF raw SQL",
    ),
    Sink(
        "RW101",
        "sql",
        _p(
            r"\.\s*(?:Query|QueryAsync|QueryFirst|QueryFirstOrDefault|QueryFirstOrDefaultAsync|QuerySingle|QuerySingleOrDefault|QueryMultiple|Execute|ExecuteAsync|ExecuteScalar|ExecuteScalarAsync|ExecuteReader)\s*(?:<[^>]*>)?\s*\("
        ),
        0,
        "Dapper query",
        receiver=_p(r"(?i)(conn|connection|cnn|db|sql|dapper)\w*$"),
    ),
    Sink(
        "RW101",
        "sql",
        _p(
            r"\.\s*(?:CreateQuery|ExecuteStoreCommand|ExecuteStoreCommandAsync|ExecuteStoreQuery|ExecuteStoreQueryAsync|CreateSQLQuery|CreateSqlQuery|ExecuteSqlCommand|SqlQuery)\s*(?:<[^>]*>)?\s*\("
        ),
        "sqltext",
        "EF6 / NHibernate query",
    ),
    Sink(
        "RW101",
        "sql",
        _p(r"\.\s*(?:ExecuteNonQuery|ExecuteWithResults|ExecuteScalar|ExecuteReader)\s*\("),
        0,
        "SMO / ADO execute with SQL text",
    ),
    Sink("RW101", "sql", _p(r"\bnew\s+ObjectQuery\s*<[^>]*>\s*\("), 0, "ObjectQuery"),
    Sink(
        "RW101",
        "sql",
        _p(r"\.\s*(?:Where|OrderBy|OrderByDescending|ThenBy|ThenByDescending|Select|GroupBy)\s*(?:<[^>]*>)?\s*\((?![^;]*=>)"),
        0,
        "Dynamic LINQ string expression",
    ),
    # OS command
    Sink("RW103", "cmd", _p(r"\bProcess\s*\.\s*Start\s*\("), "all", "Process.Start"),
    Sink("RW103", "cmd", _p(r"\bnew\s+ProcessStartInfo\s*\("), "all", "ProcessStartInfo"),
    Sink(
        "RW103",
        "cmd",
        _p(r"\.\s*(?:FileName|Arguments)\s*=(?!=)"),
        "assign",
        "ProcessStartInfo",
        receiver=_p(r"(?i)(psi|startinfo|info|proc|process|p)\w*$"),
    ),
    # connection strings
    Sink("RW111", "any", _p(r"\bnew\s+(?:Sql|OleDb|Odbc|MySql|Npgsql|SQLite|Sqlite|Oracle)Connection\s*\("), 0, "DB connection"),
    Sink("RW111", "any", _p(r"\.\s*ConnectionString\s*=(?!=)"), "assign", "DbConnection.ConnectionString"),
    # LDAP
    Sink("RW104", "ldap", _p(r"\bnew\s+DirectorySearcher\s*\("), "all", "DirectorySearcher"),
    Sink("RW104", "ldap", _p(r"\bnew\s+DirectoryEntry\s*\("), 0, "DirectoryEntry path"),
    Sink("RW104", "ldap", _p(r"\.\s*Filter\s*=(?!=)"), "assign", "DirectorySearcher.Filter", receiver=_p(r"(?i)(search|ds|searcher)\w*$")),
    Sink("RW104", "ldap", _p(r"\bnew\s+SearchRequest\s*\("), "all", "LDAP SearchRequest"),
    Sink(
        "RW104", "ldap", _p(r"\.\s*Path\s*=(?!=)"), "assign", "DirectoryEntry.Path", receiver=_p(r"(?i)(entry|de|directoryentry|ldap)\w*$")
    ),
    # XPath
    Sink("RW105", "xpath", _p(r"\.\s*(?:SelectNodes|SelectSingleNode|XPathSelectElements?|XPathEvaluate)\s*\("), 0, "XPath query"),
    Sink(
        "RW105", "xpath", _p(r"\.\s*(?:Evaluate|Compile|Select)\s*\("), 0, "XPathNavigator", receiver=_p(r"(?i)(nav|navigator|xpath)\w*$")
    ),
    # code / reflection
    Sink("RW106", "code", _p(r"\.\s*CompileAssemblyFromSource\s*\("), "all", "CodeDom compiler"),
    Sink("RW106", "code", _p(r"\bCSharpScript\s*\.\s*(?:EvaluateAsync|RunAsync|Create)\s*(?:<[^>]*>)?\s*\("), 0, "Roslyn scripting"),
    Sink("RW106", "code", _p(r"\bAssembly\s*\.\s*(?:Load|LoadFrom|LoadFile|UnsafeLoadFrom)\s*\("), 0, "Assembly.Load"),
    Sink(
        "RW106",
        "code",
        _p(r"\.\s*(?:ExecuteAssembly|ExecuteAssemblyByName|CreateInstanceFrom|CreateInstanceFromAndUnwrap)\s*\("),
        0,
        "AppDomain.ExecuteAssembly",
    ),
    Sink("RW107", "code", _p(r"\bType\s*\.\s*GetType\s*\("), 0, "Type.GetType"),
    Sink("RW107", "code", _p(r"\bActivator\s*\.\s*CreateInstance(?:From)?\s*\("), (0, 1), "Activator.CreateInstance"),
    Sink("RW107", "code", _p(r"\.\s*(?:GetMethod|InvokeMember)\s*\("), 0, "reflection method lookup"),
    # regex
    Sink("RW108", "regex", _p(r"\bnew\s+Regex\s*\("), 0, "Regex constructor"),
    Sink("RW108", "regex", _p(r"\bRegex\s*\.\s*(?:IsMatch|Match|Matches|Replace|Split)\s*\("), 1, "Regex pattern"),
    # logging
    Sink(
        "RW109",
        "log",
        _p(r"(?i)(?<![\w.])_?log(?:ger)?\w*\s*\.\s*(?:info|debug|warn|warning|error|fatal|trace|log\w*|information|write\w*)\s*\("),
        0,
        "logger",
    ),
    # headers
    Sink("RW110", "header", _p(r"\bResponse\s*\.\s*(?:AddHeader|AppendHeader)\s*\("), 1, "response header"),
    Sink("RW110", "header", _p(r"\bResponse\s*\.\s*Headers\s*\.\s*(?:Add|Append|TryAdd)\s*\("), 1, "response header"),
    Sink("RW110", "header", _p(r"\bnew\s+(?:HttpCookie|CookieHeaderValue|Cookie)\s*\("), 1, "cookie value"),
    Sink("RW110", "header", _p(r"\bResponse\s*\.\s*Cookies\s*\.\s*Append\s*\("), 1, "cookie value"),
    Sink("RW110", "header", _p(r"\bResponse\s*\.\s*Headers\s*\[[^\]]*\]\s*=(?!=)"), "assign", "response header"),
    Sink("RW110", "header", _p(r"\.\s*Value\s*=(?!=)"), "assign", "cookie value", receiver=_p(r"(?i)cookie\w*$")),
    Sink("RW111", "any", _p(r"\bnew\s+(?:ObjectContext|EntityConnection)\s*\("), 0, "EF connection string"),
    # paths
    Sink(
        "RW120",
        "path",
        _p(
            r"\b(?:System\.IO\.)?File\s*\.\s*(?:ReadAllText|ReadAllBytes|ReadAllLines|ReadLines|WriteAllText|WriteAllBytes|WriteAllLines|AppendAllText|AppendAllLines|Open|OpenRead|OpenWrite|OpenText|Create|CreateText|Delete|Copy|Move|Replace|ReadAllTextAsync|ReadAllBytesAsync|WriteAllTextAsync|WriteAllBytesAsync)\s*\("
        ),
        "all",
        "file API",
        guard=_p(r"GetFullPath[\s\S]*StartsWith|StartsWith[\s\S]*GetFullPath"),
    ),
    Sink(
        "RW120",
        "path",
        _p(r"\bnew\s+(?:FileStream|StreamReader|StreamWriter|FileInfo|DirectoryInfo)\s*\("),
        0,
        "file stream",
        guard=_p(r"GetFullPath[\s\S]*StartsWith|StartsWith[\s\S]*GetFullPath"),
    ),
    Sink(
        "RW120",
        "path",
        _p(r"\bDirectory\s*\.\s*(?:GetFiles|EnumerateFiles|GetDirectories|EnumerateDirectories|Delete|CreateDirectory|Move)\s*\("),
        0,
        "directory API",
        guard=_p(r"GetFullPath[\s\S]*StartsWith|StartsWith[\s\S]*GetFullPath"),
    ),
    Sink("RW120", "path", _p(r"\bResponse\s*\.\s*(?:WriteFile|TransmitFile)\s*\("), 0, "Response.WriteFile"),
    Sink(
        "RW120",
        "path",
        _p(r"(?<![\w.])(?:PhysicalFile|File)\s*\("),
        0,
        "MVC file result",
        guard=_p(r"GetFullPath[\s\S]*StartsWith|StartsWith[\s\S]*GetFullPath"),
    ),
    Sink("RW120", "path", _p(r"\.\s*SaveAs\s*\("), 0, "uploaded file SaveAs"),
    Sink(
        "RW120",
        "path",
        _p(r"\bnew\s+(?:FilePathResult|PhysicalFileResult)\s*\("),
        0,
        "file result",
        guard=_p(r"GetFullPath[\s\S]*StartsWith|StartsWith[\s\S]*GetFullPath"),
    ),
    Sink("RW120", "path", _p(r"\bServer\s*\.\s*MapPath\s*\("), 0, "Server.MapPath"),
    # SSRF
    Sink(
        "RW130",
        "url",
        _p(
            r"\.\s*(?:DownloadString|DownloadData|DownloadFile|OpenRead|OpenWrite|UploadString|UploadData|UploadValues|UploadFile|DownloadStringTaskAsync|DownloadDataTaskAsync|OpenReadTaskAsync|UploadValuesTaskAsync|UploadStringTaskAsync)\s*\("
        ),
        0,
        "WebClient request",
    ),
    Sink(
        "RW130",
        "url",
        _p(r"\bnew\s+(?:TcpClient|UdpClient|SmtpClient)\s*\("),
        0,
        "network connection target",
        guard=_p(r"IsLoopback|AllowedHosts|allowList|AllowList|whitelist|Whitelist"),
    ),
    Sink(
        "RW130",
        "url",
        _p(r"\.\s*(?:Connect|ConnectAsync|BeginConnect)\s*\("),
        0,
        "socket connect",
        receiver=_p(r"(?i)(socket|tcp|udp|client|sock)\w*$"),
    ),
    Sink(
        "RW130",
        "url",
        _p(
            r"\.\s*(?:GetAsync|GetStringAsync|GetByteArrayAsync|GetStreamAsync|PostAsync|PutAsync|DeleteAsync|PatchAsync|GetFromJsonAsync|PostAsJsonAsync)\s*(?:<[^>]*>)?\s*\("
        ),
        0,
        "HttpClient request",
        receiver=_p(r"(?i)(client|http)\w*$"),
    ),
    Sink("RW130", "url", _p(r"\b(?:Http)?WebRequest\s*\.\s*(?:Create|CreateHttp)\s*\("), 0, "WebRequest.Create"),
    Sink("RW130", "url", _p(r"\bnew\s+HttpRequestMessage\s*\("), 1, "HttpRequestMessage"),
    # redirects
    Sink(
        "RW131",
        "redirect",
        _p(r"(?<![\w.])(?:Redirect|RedirectPermanent|RedirectPreserveMethod|RedirectPermanentPreserveMethod)\s*\("),
        0,
        "MVC redirect",
        guard=_p(r"IsLocalUrl\s*\("),
    ),
    Sink(
        "RW131",
        "redirect",
        _p(r"\bResponse\s*\.\s*(?:Redirect|RedirectPermanent)\s*\("),
        0,
        "Response.Redirect",
        guard=_p(r"IsLocalUrl\s*\("),
    ),
    Sink("RW131", "redirect", _p(r"\bnew\s+RedirectResult\s*\("), 0, "RedirectResult", guard=_p(r"IsLocalUrl\s*\(")),
    # XSS from code
    Sink("RW203", "xss", _p(r"\bResponse\s*\.\s*(?:Write|Output\s*\.\s*Write)\s*\("), 0, "Response.Write"),
    Sink("RW203", "xss", _p(r"\bnew\s+(?:HtmlString|MvcHtmlString|MarkupString)\s*\("), 0, "raw HTML string"),
    Sink("RW203", "xss", _p(r"\bMvcHtmlString\s*\.\s*Create\s*\("), 0, "raw HTML string"),
    Sink("RW203", "xss", _p(r"\.\s*InnerHtml\s*=(?!=)"), "assign", "InnerHtml"),
    Sink(
        "RW203", "xss", _p(r"(?<![\w.])(?:lbl|lit|ltl|label|literal|Label|Literal)\w*\s*\.\s*Text\s*=(?!=)"), "assign", "Label/Literal.Text"
    ),
    # deserialisation type chosen by input / crypto algorithm chosen by input
    Sink("RW305", "any", _p(r"\bnew\s+(?:XmlSerializer|DataContractSerializer|DataContractJsonSerializer)\s*\("), 0, "serializer type"),
    Sink(
        "RW409",
        "any",
        _p(r"\b(?:HashAlgorithm|SymmetricAlgorithm|CryptoConfig|KeyedHashAlgorithm)\s*\.\s*(?:Create|CreateFromName)\s*\("),
        0,
        "algorithm factory",
    ),
]

SQL_KEYWORDS = re.compile(r"(?is)\b(select\b.+\bfrom|insert\s+into|update\s+\S+\s+set|delete\s+from|exec(?:ute)?\s+\w|\bwhere\b)")
EF_SAFE_INTERPOLATED = re.compile(
    r"\.\s*(?:FromSql|FromSqlInterpolated|ExecuteSql|ExecuteSqlAsync|ExecuteSqlInterpolated|ExecuteSqlInterpolatedAsync|SqlQuery)\s*(?:<[^>]*>)?\s*\($"
)
INITIALIZER_SINKS = [
    (
        "RW103",
        "cmd",
        re.compile(r"(?<![\w.])(?:FileName|Arguments)\s*=(?!=)"),
        re.compile(r"ProcessStartInfo\s*(?:\(\s*\))?\s*\{[^{}]*$"),
        "ProcessStartInfo initializer",
    ),
    (
        "RW101",
        "sql",
        re.compile(r"(?<![\w.])CommandText\s*=(?!=)"),
        re.compile(r"(?:Command|DbCommand)\s*(?:\([^)]*\))?\s*\{[^{}]*$"),
        "command initializer",
    ),
    (
        "RW101",
        "sql",
        re.compile(r"(?<![\w.])QueryText\s*=(?!=)"),
        re.compile(r"(?:FullTextSqlQuery|KeywordQuery)\s*(?:\([^)]*\))?\s*\{[^{}]*$"),
        "SharePoint search query",
    ),
    (
        "RW104",
        "ldap",
        re.compile(r"(?<![\w.])Filter\s*=(?!=)"),
        re.compile(r"DirectorySearcher\s*(?:\([^)]*\))?\s*\{[^{}]*$"),
        "DirectorySearcher initializer",
    ),
]


# ------------------------------------------------------------------------------------------------
# Pattern rules (no taint needed)
# ------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Pattern:
    rule: str
    pattern: re.Pattern
    confidence: str = "high"
    message: str = ""
    check: Callable[[Source, re.Match], bool | str] | None = None


def _literal_after(src: Source, m: re.Match) -> str:
    lit = src.string_at(m.end() - 1) or next(iter(src.strings_in(m.end() - 1, m.end() + 3)), None)
    return lit.value if lit else ""


def _int_arg(src: Source, m: re.Match, index: int) -> int | None:
    open_paren = m.end() - 1
    spans = split_args(src.masked, open_paren + 1, matching(src.masked, open_paren))
    if len(spans) <= index:
        return None
    raw = src.masked[spans[index][0] : spans[index][1]].strip().replace("_", "")
    raw = re.sub(r"^\w+\s*:\s*", "", raw)
    return int(raw) if raw.isdigit() else None


def _pbkdf2(src: Source, m: re.Match) -> bool | str:
    open_paren = m.end() - 1
    close = matching(src.masked, open_paren)
    spans = split_args(src.masked, open_paren + 1, close)
    args = src.masked[open_paren + 1 : close]
    if "HashAlgorithmName.SHA1" in args.replace(" ", "") or "HashAlgorithmName.MD5" in args.replace(" ", ""):
        return "PBKDF2 uses SHA-1/MD5."
    if len(spans) < 3:
        return "Rfc2898DeriveBytes without an iteration count defaults to 1,000 iterations of SHA-1."
    it = _int_arg(src, m, 2)
    if it is not None and it < 100_000:
        return f"PBKDF2 uses only {it:,} iterations (OWASP recommends 600,000 with SHA-256)."
    return False


def _rsa_small(src: Source, m: re.Match) -> bool | str:
    bits = int(m.group("bits"))
    return f"RSA/DSA key size {bits} bits." if bits < 2048 else False


def _named_algo(names: set[str]):
    def check(src: Source, m: re.Match) -> bool | str:
        v = _literal_after(src, m).strip().upper().replace("-", "")
        return f'Algorithm "{v}" requested by name.' if v in names else False

    return check


def _insecure_random(src: Source, m: re.Match) -> bool | str:
    line = src.line_of(m.start())
    window = " ".join(src.masked.splitlines()[line - 1 : line + 6])
    hit = re.search(
        r"(?i)\b\w*(token|password|passwd|pwd|salt|otp|secret|nonce|apikey|api_key|sessionid|resetcode|verificationcode|confirmationcode|pin|chars|charset|alphabet|characters)\w*\b",
        window,
    )
    return f"System.Random used near '{hit.group(0)}'." if hit else False


def _cors_credentials(src: Source, m: re.Match) -> bool | str:
    window = src.masked[max(0, m.start() - 400) : m.end() + 400]
    return bool(re.search(r"AllowCredentials\s*\(", window))


def _cors_no_credentials(src: Source, m: re.Match) -> bool | str:
    return not _cors_credentials(src, m)


def _cors_star_literal(src: Source, m: re.Match) -> bool | str:
    return _literal_after(src, m).strip() == "*"


def _dev_page(src: Source, m: re.Match) -> bool | str:
    before = src.masked[max(0, m.start() - 600) : m.start()]
    return not re.search(
        r"IsDevelopment\s*\(|IsEnvironment\s*\(|EnvironmentName\s*==|#if\s+DEBUG", before + src.text[max(0, m.start() - 600) : m.start()]
    )


def _hardcoded_key(src: Source, m: re.Match) -> bool | str:
    return True


EVIL_REGEX = re.compile(r"\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)[+*]|\((?:[^()|\\]|\\.)*\|(?:[^()\\]|\\.)*\)[+*]\s*$")


def _evil_regex(src: Source, m: re.Match) -> bool | str:
    """Static ReDoS check: a literal pattern with nested quantifiers and no timeout."""
    open_paren = m.end() - 1
    close = matching(src.masked, open_paren)
    args = src.masked[open_paren + 1 : close]
    if re.search(r"TimeSpan|NonBacktracking|matchTimeout", args):
        return False
    for lit in src.strings_in(open_paren, close):
        if EVIL_REGEX.search(lit.value):
            return f'Pattern "{lit.value[:40]}" has nested quantifiers (catastrophic backtracking) and no timeout.'
    return False


def _cookie_append(src: Source, m: re.Match) -> bool | str:
    open_paren = m.end() - 1
    spans = split_args(src.masked, open_paren + 1, matching(src.masked, open_paren))
    return "Cookie appended without CookieOptions (no Secure/HttpOnly)." if len(spans) == 2 else False


PATTERNS: list[Pattern] = [
    # deserialisation
    Pattern("RW301", _p(r"\bnew\s+(?:BinaryFormatter|SoapFormatter|NetDataContractSerializer|LosFormatter|ObjectStateFormatter)\b")),
    Pattern("RW302", _p(r"\bTypeNameHandling\s*\.\s*(?:All|Auto|Objects|Arrays)\b")),
    Pattern("RW303", _p(r"\bnew\s+JavaScriptSerializer\s*\(\s*new\s+SimpleTypeResolver\b")),
    Pattern(
        "RW304",
        _p(r"\bfastJSON\s*\.\s*JSON\s*\.\s*(?:Instance\s*\.\s*)?ToObject\b|(?<![\w.])JSON\s*\.\s*(?:Instance\s*\.\s*)?ToObject\s*[<(]"),
        "medium",
        "fastJSON deserialises the $type named in the payload.",
    ),
    Pattern("RW304", _p(r"\bnew\s+BinaryMessageFormatter\b"), "high", "MSMQ BinaryMessageFormatter uses BinaryFormatter."),
    # XML
    Pattern("RW310", _p(r"\bDtdProcessing\s*\.\s*Parse\b")),
    Pattern("RW310", _p(r"\bXmlResolver\s*=\s*new\s+(?:XmlUrlResolver|XmlSecureResolver)\b")),
    Pattern("RW310", _p(r"\bXmlResolver\s*=\s*(?!null\b)(?:resolver|urlResolver|xmlResolver)\b"), "medium"),
    Pattern("RW310", _p(r"\bProhibitDtd\s*=\s*false\b")),
    # crypto
    Pattern("RW401", _p(r"\b(?:MD5|SHA1)\s*\.\s*(?:Create|HashData|HashDataAsync)\s*\(")),
    Pattern("RW401", _p(r"\bnew\s+(?:MD5CryptoServiceProvider|SHA1CryptoServiceProvider|SHA1Managed|MD5Cng|SHA1Cng)\b")),
    Pattern("RW401", _p(r"\bnew\s+HMACMD5\b|\bHMACMD5\s*\.\s*HashData\s*\("), "medium", "HMAC-MD5 relies on MD5; prefer HMAC-SHA256."),
    Pattern(
        "RW401",
        _p(r"\b(?:HashAlgorithm|CryptoConfig)\s*\.\s*(?:Create|CreateFromName)\s*\(\s*\""),
        check=_named_algo({"MD5", "SHA1", "SHA", "SYSTEM.SECURITY.CRYPTOGRAPHY.MD5", "SYSTEM.SECURITY.CRYPTOGRAPHY.SHA1"}),
    ),
    Pattern("RW402", _p(r"\b(?:DES|TripleDES|RC2)\s*\.\s*Create\s*\(")),
    Pattern("RW402", _p(r"\bnew\s+(?:DESCryptoServiceProvider|TripleDESCryptoServiceProvider|RC2CryptoServiceProvider)\b")),
    Pattern("RW402", _p(r"\bSymmetricAlgorithm\s*\.\s*Create\s*\(\s*\""), check=_named_algo({"DES", "3DES", "TRIPLEDES", "RC2"})),
    Pattern("RW108", _p(r"\b(?:new\s+Regex|Regex\s*\.\s*(?:IsMatch|Match|Matches|Replace|Split))\s*\("), "medium", check=_evil_regex),
    Pattern("RW422", _p(r"\bTrustServerCertificate\s*=\s*true\b"), "high"),
    Pattern("RW420", _p(r"\bCertificateValidationMode\s*=\s*X509CertificateValidationMode\s*\.\s*None\b")),
    Pattern("RW508", _p(r"\b(?:shouldLockout|lockoutOnFailure)\s*:\s*false\b"), "high"),
    Pattern("RW508", _p(r"\b(?:UserLockoutEnabledByDefault|AllowedForNewUsers)\s*=\s*false\b"), "high"),
    Pattern("RW403", _p(r"\bCipherMode\s*\.\s*ECB\b|\.\s*(?:EncryptEcb|DecryptEcb)\s*\(")),
    Pattern("RW404", _p(r"\bRSAEncryptionPadding\s*\.\s*Pkcs1\b")),
    Pattern(
        "RW404",
        _p(r"(?i)\brsa\w*\s*\.\s*(?:Encrypt|Decrypt)\s*\([^;()]*,\s*false\s*\)"),
        "medium",
        "RSACryptoServiceProvider.Encrypt(data, fOAEP: false) uses PKCS#1 v1.5 padding.",
    ),
    Pattern("RW405", _p(r"\bnew\s+(?:RSACryptoServiceProvider|DSACryptoServiceProvider)\s*\(\s*(?P<bits>\d+)"), check=_rsa_small),
    Pattern("RW405", _p(r"\bRSA\s*\.\s*Create\s*\(\s*(?P<bits>\d+)"), check=_rsa_small),
    Pattern("RW405", _p(r"(?i)\brsa\w*\s*\.\s*KeySize\s*=\s*(?P<bits>\d+)"), check=_rsa_small),
    Pattern("RW406", _p(r"\bnew\s+Rfc2898DeriveBytes\s*\("), check=_pbkdf2),
    Pattern("RW406", _p(r"\bRfc2898DeriveBytes\s*\.\s*Pbkdf2\s*\("), check=_pbkdf2),
    Pattern("RW407", _p(r"\bnew\s+(?:System\s*\.\s*)?Random\s*\("), "medium", check=_insecure_random),
    Pattern(
        "RW408",
        _p(
            r"\.\s*(?:Key|IV)\s*=\s*(?:Encoding\s*\.\s*\w+\s*\.\s*GetBytes\s*\(\s*\"|new\s+byte\s*\[\s*\d*\s*\]\s*\{|Convert\s*\.\s*FromBase64String\s*\(\s*\")"
        ),
    ),
    Pattern("RW408", _p(r"\.\s*Create(?:En|De)cryptor\s*\(\s*(?:Encoding\s*\.\s*\w+\s*\.\s*GetBytes\s*\(\s*\"|new\s+byte\s*\[)")),
    Pattern("RW410", _p(r"\bHashPasswordForStoringInConfigFile\s*\(")),
    Pattern(
        "RW420",
        _p(
            r"\bServerCertificate(?:Custom)?ValidationCallback\s*\+?=\s*(?:\([^)]*\)|\w+|delegate\s*(?:\([^)]*\))?)\s*(?:=>\s*(?:\{\s*return\s+)?true\b|\{\s*return\s+true\b)"
        ),
    ),
    Pattern("RW420", _p(r"\bDangerousAcceptAnyServerCertificateValidator\b")),
    Pattern("RW420", _p(r"\bRemoteCertificateValidationCallback\s*\(\s*\([^)]*\)\s*=>\s*true\b")),
    Pattern("RW421", _p(r"\bSecurityProtocolType\s*\.\s*(?:Ssl3|Tls|Tls11)\b")),
    Pattern("RW421", _p(r"\bSslProtocols\s*\.\s*(?:Ssl2|Ssl3|Tls|Tls11)\b")),
    # auth / tokens
    Pattern("RW501", _p(r"\b(?:ValidateIssuerSigningKey|RequireSignedTokens)\s*=\s*false\b")),
    Pattern("RW501", _p(r"\bSignatureValidator\s*=\s*\("), "medium", "A custom SignatureValidator replaces JWT signature checks."),
    Pattern("RW502", _p(r"\b(?:ValidateLifetime|RequireExpirationTime)\s*=\s*false\b")),
    Pattern("RW503", _p(r"\b(?:ValidateIssuer|ValidateAudience)\s*=\s*false\b"), "medium"),
    Pattern("RW504", _p(r"\b(?:HttpOnly|Secure)\s*=\s*false\b"), "medium"),
    Pattern("RW504", _p(r"\bCookieSecurePolicy\s*\.\s*None\b")),
    Pattern("RW504", _p(r"\bResponse\s*\.\s*Cookies\s*\.\s*Append\s*\("), "low", check=_cookie_append),
    Pattern("RW505", _p(r"\bRequireHttpsMetadata\s*=\s*false\b")),
    Pattern("RW506", _p(r"\bRequiredLength\s*=\s*[0-7]\b")),
    Pattern(
        "RW507",
        _p(r"\.\s*ValidateCredentials\s*\(\s*\"\"\s*,\s*\"\""),
        "high",
        "ValidateCredentials with empty username/password performs an anonymous bind, which many directories accept.",
    ),
    Pattern("RW507", _p(r"\bAuthenticationTypes\s*\.\s*(?:None|Anonymous)\b|\bAuthType\s*\.\s*(?:Basic|Anonymous)\b"), "medium"),
    Pattern("RW511", _p(r"\[\s*IgnoreAntiforgeryToken\b")),
    Pattern("RW514", _p(r"\.\s*AllowAnyOrigin\s*\(\s*\)"), check=_cors_credentials),
    Pattern("RW514", _p(r"\.\s*SetIsOriginAllowed\s*\(\s*\w+\s*=>\s*true\s*\)"), check=_cors_credentials),
    Pattern("RW515", _p(r"\.\s*AllowAnyOrigin\s*\(\s*\)"), "medium", check=_cors_no_credentials),
    Pattern("RW515", _p(r"\[\s*EnableCors\s*\(\s*(?:origins\s*:\s*)?\""), "medium", check=_cors_star_literal),
    Pattern("RW204", _p(r"\[\s*ValidateInput\s*\(\s*false\s*\)"), "high", "Request validation disabled with [ValidateInput(false)]."),
    Pattern(
        "RW204",
        _p(r"\[\s*AllowHtml\s*\]"),
        "low",
        "[AllowHtml] disables request validation for this property; make sure it is sanitised on output.",
    ),
    Pattern("RW204", _p(r"\bRequest\s*\.\s*Unvalidated\b"), "medium", "Request.Unvalidated bypasses request validation."),
    Pattern("RW610", _p(r"\bUseDeveloperExceptionPage\s*\(\s*\)"), "medium", check=_dev_page),
    Pattern("RW611", _p(r"\bIncludeExceptionDetailInFaults\s*=\s*true\b")),
    Pattern("RW615", _p(r"\bHttpGetEnabled\s*=\s*true\b"), "medium", "WCF metadata is published over HTTP (HttpGetEnabled = true)."),
    Pattern("RW613", _p(r"\bDetailedErrors\s*=\s*true\b"), "medium"),
    Pattern("RW702", _p(r"\bnew\s+SymmetricSecurityKey\s*\(\s*Encoding\s*\.\s*\w+\s*\.\s*GetBytes\s*\(\s*\""), check=_hardcoded_key),
]

SENSITIVE_ACTION = re.compile(
    r"(?i)^(delete|remove|admin|update|edit|manage|grant|approve|transfer|import|export|impersonate|"
    r"setrole|addrole|addtorole|changerole|purge|destroy|disable|enable|promote|ban|wipe|refund|payout|withdraw)"
)
PUBLIC_ACTION = re.compile(
    r"(?i)(login|logon|signin|register|signup|forgot|reset|confirm|verify|logout|error|index|about|contact|privacy|health)"
)
LOG_CALL = re.compile(
    r"(?i)(?<![\w.])_?log(?:ger)?\w*\s*\.\s*(?:info|debug|warn|warning|error|fatal|trace|log\w*|information|write\w*)\s*\("
)
SENSITIVE_IDENT = re.compile(
    r"(?i)(?<![\w])(\w*(?:password|passwd|pwd|secret|apikey|api_key|accesstoken|refreshtoken|creditcard|cardnumber|cvv|ssn)\w*)"
)
CATCH_RE = re.compile(r"\bcatch\b\s*(?:\((?P<decl>[^)]*)\))?\s*(?:when\s*\([^)]*\)\s*)?\{")
OUTPUT_RE = re.compile(
    r"\bResponse\s*\.\s*Write\s*\(|(?<![\w.])(?:Content|Ok|BadRequest|Json|StatusCode|Problem|NotFound|Conflict|UnprocessableEntity)\s*\(|\.\s*Text\s*=(?!=)|\bnew\s+ObjectResult\s*\(|\bResults\s*\.\s*\w+\s*\("
)
SECRET_NAME = re.compile(
    r"(?i)(?<![\w])((?:\w*_)?(?:password|passwd|pwd|secret|apikey|api_key|clientsecret|client_secret|accesskey|access_key|privatekey|private_key|signingkey|authtoken|auth_token|bearertoken)\w*)\s*(?:=|:)\s*$"
)
CONN_PASSWORD = re.compile(r"(?i)(?:^|;)\s*(?:password|pwd)\s*=\s*([^;]*)")
CONN_MARKER = re.compile(r"(?i)\b(server|data source|host|database|initial catalog|user id|uid|username)\s*=")


class CSharpAnalyzer:
    def __init__(self, ctx: ProjectContext):
        self.ctx = ctx

    def analyze(self, rel: str, text: str, frameworks: list[str] | None = None) -> list[Finding]:
        self._safe_names: set[str] = set()
        src = lex(text)
        out: list[Finding] = []
        emit = self._emitter(src, rel, out)
        classes = parse(src)
        for cls in classes:
            for method in cls.methods:
                self._taint_method(src, cls, method, emit)
                self._upload_checks(src, method, emit)
            self._controller_checks(src, cls, emit)
        self._patterns(src, emit)
        self._catch_blocks(src, emit)
        self._log_secrets(src, emit)
        self._cookie_flags(src, emit)
        self._secrets(src, emit)
        self._https_pipeline(src, emit)
        self._named_cert_callbacks(src, classes, emit)
        if frameworks:
            self._legacy_xxe(src, frameworks, emit)
        return out

    # -- plumbing --------------------------------------------------------------------------------
    def _emitter(self, src: Source, rel: str, out: list[Finding]):
        seen: set[tuple[str, int]] = set()

        def emit(rule: str, offset: int, message: str = "", confidence: str = "high", trace=None, severity=None):
            line = src.line_of(offset)
            if (rule, line) in seen:
                return
            seen.add((rule, line))
            out.append(
                Finding(
                    rule_id=rule,
                    path=rel,
                    line=line,
                    col=src.col_of(offset),
                    message=message or RULES[rule].summary,
                    snippet=src.line_text(line).strip()[:240],
                    confidence=confidence,
                    severity=severity,
                    trace=trace or [],
                )
            )

        return emit

    # -- taint -----------------------------------------------------------------------------------
    def _statements(self, masked: str, start: int, end: int):
        seg = start
        for j in range(start, end):
            if masked[j] in ";{}":
                yield seg, j
                seg = j + 1
        if seg < end:
            yield seg, end

    def _taint_method(self, src: Source, cls: Class, method: Method, emit) -> None:
        masked = src.masked
        state = TaintState(webforms=cls.kind == "webforms")
        if method.is_entrypoint:
            for p in method.params:
                if p.user_controlled:
                    state.tainted[p.name] = f"request parameter '{p.name}' of {cls.name}.{method.name}"
        if method.name == "Main":
            for p in method.params:
                if re.fullmatch(r"(?:System\.)?[Ss]tring(?:\s*\[\s*\])?", p.type.strip()):
                    state.tainted[p.name] = f"command-line argument '{p.name}'"
        for prop in cls.bound_properties:
            state.tainted[prop] = f"[BindProperty] {prop}"
        dynsql: dict[str, int] = {}
        self._safe_names = {p.name for p in method.params if not p.user_controlled and p.type.strip().rstrip("?").lower() != "object"}
        body = masked[method.body_start : method.body_end]
        for s, e in self._statements(masked, method.body_start + 1, method.body_end):
            self._check_sinks(src, cls, method, s, e, state, dynsql, body, emit)
            stmt = masked[s:e]
            nm = re.match(
                r"^\s*(?:(?:int|long|short|byte|decimal|double|float|bool|Guid|DateTime|var)\s+)?([A-Za-z_]\w*)\s*=\s*"
                r"(?:(?:int|long|short|byte|decimal|double|float|bool|Guid|DateTime|Int\d+)\s*\.\s*Parse\w*|Convert\s*\.\s*To(?:Int\d+|Decimal|Double|Boolean|Byte))\s*\(",
                stmt,
            )
            tm = re.match(r"^\s*(?:int|long|short|byte|decimal|double|float|bool|Guid|DateTime)\s+([A-Za-z_]\w*)\s*=", stmt)
            if nm or tm:
                self._safe_names.add((nm or tm).group(1))
            self._track_dynsql(src, s, e, stmt, dynsql, state)
            update(state, stmt)

    def _track_dynsql(self, src: Source, s: int, e: int, stmt: str, dynsql: dict, state: TaintState) -> None:
        m = re.match(r"^\s*(?:(?:var|string|[\w.]+)\s+)?([A-Za-z_]\w*)\s*(\+?=)(?![=>])", stmt)
        if not m:
            return
        name = m.group(1)
        rhs_start = s + m.end()
        if self._is_dynamic_sql(src, rhs_start, e) or (m.group(2) == "+=" and name in dynsql):
            dynsql[name] = s
        elif m.group(2) == "=" and name in dynsql and not re.search(r"\b" + re.escape(name) + r"\b", src.masked[rhs_start:e]):
            dynsql.pop(name, None)
        sb = re.match(r"^\s*([A-Za-z_]\w*)\s*\.\s*Append(?:Line|Format)?\s*\(", stmt)
        if sb and (self._is_dynamic_sql(src, s, e) or sb.group(1) in dynsql):
            dynsql[sb.group(1)] = s

    def _is_dynamic_sql(self, src: Source, start: int, end: int) -> bool:
        lits = src.strings_in(start, end)
        if not any(SQL_KEYWORDS.search(lit.value) for lit in lits):
            return False
        code = src.masked[start:end]
        if any(lit.interpolated and "{}" in lit.value for lit in lits):
            return True
        if re.search(r"\b(?:string|String)\s*\.\s*(?:Format|Concat|Join)\s*\(|\.\s*Append(?:Format)?\s*\(", code):
            nonlit = re.sub(r'"[^"]*"', "", code)
            return bool(re.search(r"[A-Za-z_]\w*", re.sub(r"\b(?:string|String|Format|Concat|Join|Append|AppendFormat)\b", "", nonlit)))
        if "+" in code:
            nonlit = re.sub(r'@?\$?"\s*"', "", code)
            safe = getattr(self, "_safe_names", set())
            idents = [m.group(1) for m in re.finditer(r"(?<![\w.])(?!new\b|null\b|true\b|false\b)([A-Za-z_]\w*)", nonlit)]
            return any(i not in safe for i in idents)
        return False

    def _sink_args(self, src: Source, sink: Sink, m: re.Match, stmt_end: int) -> list[tuple[int, int]]:
        masked = src.masked
        if sink.args == "assign":
            return [(m.end(), stmt_end)]
        open_paren = m.end() - 1
        close = matching(masked, open_paren)
        spans = split_args(masked, open_paren + 1, close)
        if sink.args == "all":
            return spans
        if sink.args == "sqltext":  # first argument that is not a TransactionalBehavior flag
            for a, b in spans:
                if not re.match(r"\s*TransactionalBehavior\b", masked[a:b]):
                    return [(a, b)]
            return []
        idx = sink.args if isinstance(sink.args, tuple) else (sink.args,)
        return [spans[i] for i in idx if i < len(spans)]

    @staticmethod
    def _receiver_ok(masked: str, body: str, sink: Sink, pos: int) -> bool:
        before = masked[max(0, pos - 120) : pos]
        rm = re.search(r"([A-Za-z_]\w*)\s*$", before)
        if rm:
            name = rm.group(1)
            if sink.receiver.search(name):
                return True
            # a local declared with a matching type: `var c = new HttpClient()` / `HttpClient c = ...` / `TcpClient c`
            decl = re.search(r"(?:\bnew\s+(?P<t1>[\w.]+)\s*\(|\b(?P<t2>[A-Z][\w.]*)\s+" + re.escape(name) + r"\s*[=;)])", body)
            if decl and re.search(r"\b" + re.escape(name) + r"\s*=\s*new\s+[\w.]+", body):
                t = re.search(r"\b" + re.escape(name) + r"\s*=\s*new\s+([\w.]+)", body).group(1)
                return bool(sink.receiver.search(t))
            if decl and decl.group("t2"):
                return bool(sink.receiver.search(decl.group("t2")))
            return False
        # `new HttpClient().GetAsync(...)` — the receiver is a constructor call
        nm = re.search(r"\bnew\s+([\w.]+)\s*\([^()]*\)\s*$", before)
        return bool(nm and sink.receiver.search(nm.group(1)))

    def _check_sinks(self, src, cls, method, s, e, state, dynsql, body, emit) -> None:
        masked = src.masked
        for sink in SINKS:
            for m in sink.pattern.finditer(masked, s, e):
                if sink.receiver is not None and not self._receiver_ok(masked, body, sink, m.start()):
                    continue
                if sink.guard is not None and sink.guard.search(body):
                    continue
                stmt_end = masked.find(";", m.end())
                stmt_end = stmt_end if stmt_end >= 0 else e
                spans = self._sink_args(src, sink, m, stmt_end)
                if not spans:
                    continue
                if sink.category == "sql" and self._ef_interpolated_safe(src, m, spans):
                    continue
                if sink.category == "redirect" and self._local_redirect_base(src, spans[0]):
                    continue
                if sink.rule == "RW203" and "Content" in sink.name:
                    continue
                origin = None
                for a, b in spans:
                    origin = state.check(masked[a:b], sink.category)
                    if origin:
                        break
                if origin:
                    conf = "medium" if origin.startswith("console") else "high"
                    if sink.rule == "RW120" and sink.name == "uploaded file SaveAs" and not origin:
                        continue
                    emit(
                        sink.rule,
                        m.start(),
                        f"{RULES[sink.rule].summary} Source: {origin}. Sink: {sink.name}.",
                        conf,
                        trace=[f"source: {origin}", f"sink: {sink.name} (line {src.line_of(m.start())})"],
                    )
                elif sink.rule == "RW101":
                    dyn = any(self._is_dynamic_sql(src, a, b) for a, b in spans)
                    via = None
                    if not dyn:
                        for a, b in spans:
                            for name in re.findall(r"(?<![\w.])([A-Za-z_]\w*)", masked[a:b]):
                                if name in dynsql:
                                    via = name
                                    break
                    if dyn or via:
                        emit(
                            "RW102",
                            m.start(),
                            f"{RULES['RW102'].summary} Sink: {sink.name}" + (f" (query built in '{via}')." if via else "."),
                            "medium",
                            trace=[f"sink: {sink.name} (line {src.line_of(m.start())})"],
                        )
        # object-initializer forms: new ProcessStartInfo { FileName = ..., Arguments = ... }
        stmt = masked[s:e]
        for rule, category, pat, ctx_pat, name in INITIALIZER_SINKS:
            for m in pat.finditer(stmt):
                before = masked[max(0, s + m.start() - 300) : s + m.start()]
                if not ctx_pat.search(before):
                    continue
                rhs_end = s + len(stmt)
                comma = re.search(r",|$", masked[s + m.end() : rhs_end])
                rhs = masked[s + m.end() : s + m.end() + (comma.start() if comma else 0)]
                origin = state.check(rhs, category)
                if origin:
                    emit(
                        rule,
                        s + m.start(),
                        f"{RULES[rule].summary} Source: {origin}. Sink: {name}.",
                        "medium" if origin.startswith("console") else "high",
                        trace=[f"source: {origin}", f"sink: {name}"],
                    )

    def _local_redirect_base(self, src: Source, span) -> bool:
        """Redirects whose target starts with a site-relative path or Url.Action/Content stay on-site."""
        a, b = span
        arg = src.masked[a:b].strip()
        if re.match(r"(?:Url\s*\.\s*(?:Action|Content|RouteUrl|Page)|ResolveUrl|VirtualPathUtility)\s*\(", arg):
            return True
        lits = src.strings_in(a, b)
        if lits and arg.startswith(('"', '@"', '$"')) and lits[0].start == a + (len(src.masked[a:b]) - len(src.masked[a:b].lstrip())):
            v = lits[0].value
            return (v.startswith("/") and not v.startswith("//") and not v.startswith("/\\")) or v.startswith("~/")
        return False

    def _ef_interpolated_safe(self, src: Source, m: re.Match, spans) -> bool:
        """EF Core FromSql/ExecuteSql with a direct interpolated string is parameterised."""
        if not EF_SAFE_INTERPOLATED.search(src.masked[m.start() : m.end()]):
            return False
        a, b = spans[0]
        arg = src.masked[a:b].strip()
        if not arg.startswith("$"):
            return False
        lits = src.strings_in(a, b)
        return len(lits) == 1 and lits[0].interpolated and "+" not in re.sub(r'"[^"]*"', "", arg)

    def _upload_checks(self, src: Source, method: Method, emit) -> None:
        body = src.masked[method.body_start : method.body_end]
        m = re.search(r"\.\s*(?:SaveAs|CopyTo|CopyToAsync)\s*\(", body)
        if not m or not re.search(
            r"\.\s*(?:FileName|PostedFile|Files)\b|IFormFile|HttpPostedFile", body + " ".join(p.type for p in method.params)
        ):
            return
        full = body + src.text[method.body_start : method.body_end]
        if re.search(
            r"GetExtension|AllowedExtensions|PermittedExtensions|\.EndsWith\s*\(|FileSignature|magic|IsValidImage|Image\s*\.\s*(?:Load|FromStream)",
            full,
            re.I,
        ):
            return
        if re.search(r"ContentType", full):
            emit(
                "RW121",
                method.body_start + m.start(),
                "Upload is validated only by the client-supplied Content-Type, which an attacker controls.",
                "medium",
            )
            return
        emit("RW121", method.body_start + m.start(), confidence="medium")

    # -- controllers -------------------------------------------------------------------------------
    def _controller_checks(self, src: Source, cls: Class, emit) -> None:
        if cls.kind != "controller":
            return
        cls_auth = bool(re.search(r"\[\s*Authorize\b", cls.attributes))
        cls_csrf = bool(re.search(r"(?:Validate|AutoValidate)Anti[Ff]orgeryToken", cls.attributes))
        for mt in cls.methods:
            if not mt.is_entrypoint:
                continue
            verbs = mt.http_verbs
            if (
                verbs & {"post", "put", "delete", "patch"}
                and not cls.is_api
                and not cls_csrf
                and not self.ctx.global_antiforgery
                and not re.search(r"(?:Validate|AutoValidate|Ignore)Anti[Ff]orgeryToken", mt.attributes)
            ):
                emit(
                    "RW510",
                    mt.sig_start,
                    f"{RULES['RW510'].summary} ({cls.name}.{mt.name}, HTTP {', '.join(sorted(v.upper() for v in verbs))}).",
                    "medium",
                )
            sensitive = SENSITIVE_ACTION.search(mt.name) and not PUBLIC_ACTION.search(mt.name)
            if not sensitive:
                continue
            if re.search(r"\[\s*AllowAnonymous\b", mt.attributes):
                emit("RW513", mt.sig_start, f"{RULES['RW513'].summary} ({cls.name}.{mt.name}).", "medium")
            elif not cls_auth and not re.search(r"\[\s*Authorize\b", mt.attributes) and not self.ctx.global_authorization:
                emit("RW512", mt.sig_start, f"{RULES['RW512'].summary} ({cls.name}.{mt.name}).", "low")

    # -- patterns ----------------------------------------------------------------------------------
    def _patterns(self, src: Source, emit) -> None:
        for p in PATTERNS:
            for m in p.pattern.finditer(src.masked):
                msg = p.message
                if p.check is not None:
                    res = p.check(src, m)
                    if not res:
                        continue
                    if isinstance(res, str):
                        msg = f"{RULES[p.rule].summary} {res}"
                emit(p.rule, m.start(), msg, p.confidence)

    def _catch_blocks(self, src: Source, emit) -> None:
        masked = src.masked
        for m in CATCH_RE.finditer(masked):
            open_brace = m.end() - 1
            close = matching(masked, open_brace, "{", "}")
            body = masked[open_brace + 1 : close]
            if not body.strip():
                ctype = ((m.group("decl") or "").split() or ["Exception"])[0]
                if re.fullmatch(r"(?:System\.)?Exception", ctype):
                    emit("RW801", m.start(), confidence="medium")
                continue
            decl = (m.group("decl") or "").split()
            var = decl[1] if len(decl) == 2 else None
            if not var:
                continue
            for stmt in re.split(r"[;{}]", body):
                if OUTPUT_RE.search(stmt) and re.search(
                    r"(?<![\w.])" + re.escape(var) + r"\s*(?:\.\s*(?:Message|StackTrace|ToString|InnerException|Source)\b|[,)+}])", stmt
                ):
                    off = open_brace + 1 + body.find(stmt)
                    emit("RW802", off + len(stmt) - len(stmt.lstrip()), confidence="high")
                    break

    def _cookie_flags(self, src: Source, emit) -> None:
        masked = src.masked
        for m in re.finditer(r"(?<![\w.])(\w+)\s*=\s*new\s+(?:HttpCookie|CookieHeaderValue|System\.Web\.HttpCookie)\s*\(", masked):
            var = m.group(1)
            rest = masked[m.end() : m.end() + 1500]
            end = re.search(r"\breturn\b|\n\s*\}\s*\n", rest)
            rest = rest[: end.start()] if end else rest
            missing = [flag for flag in ("Secure", "HttpOnly") if not re.search(re.escape(var) + r"\s*\.\s*" + flag + r"\s*=\s*true", rest)]
            if missing and not re.search(
                re.escape(var) + r"\s*=\s*new[^;]*\{[^}]*(?:Secure|HttpOnly)\s*=\s*true", masked[m.start() : m.end() + 400]
            ):
                emit("RW504", m.start(), f"Cookie '{var}' is created without {' and '.join(missing)} = true.", "medium")

    def _log_secrets(self, src: Source, emit) -> None:
        masked = src.masked
        for m in LOG_CALL.finditer(masked):
            close = matching(masked, m.end() - 1)
            args = masked[m.end() : close]
            hit = SENSITIVE_IDENT.search(args)
            if hit:
                emit("RW810", m.start(), f"{RULES['RW810'].summary} ('{hit.group(1)}' is logged).", "medium")

    def _secrets(self, src: Source, emit) -> None:
        for lit in src.strings:
            v = lit.value
            if CONN_MARKER.search(v) and re.search(
                r"(?i)(?:^|;)\s*(?:encrypt\s*=\s*(?:false|no)|sslmode\s*=\s*(?:disable|allow|prefer)|trustservercertificate\s*=\s*true)", v
            ):
                emit("RW422", lit.start, confidence="high")
            if CONN_MARKER.search(v):
                pm = CONN_PASSWORD.search(v)
                if pm and pm.group(1).strip() and not is_placeholder(pm.group(1)):
                    emit("RW701", lit.start, f"Connection string with a hard-coded password ({redact(pm.group(1))}).", "high")
                    continue
            before = src.masked[max(0, lit.start - 80) : lit.start]
            nm = SECRET_NAME.search(before)
            if nm and len(v) >= 4 and not is_placeholder(v) and not re.fullmatch(r"[A-Z][A-Za-z]+(?::[A-Za-z]+)*", v):
                if re.search(r"(?i)(signing|jwt|private)", nm.group(1)):
                    emit("RW702", lit.start, f"Hard-coded value assigned to '{nm.group(1)}' ({redact(v)}).", "medium")
                else:
                    emit("RW701", lit.start, f"Hard-coded value assigned to '{nm.group(1)}' ({redact(v)}).", "medium")

    def _named_cert_callbacks(self, src: Source, classes, emit) -> None:
        """ServerCertificateValidationCallback = SomeMethod, where SomeMethod just returns true."""
        masked = src.masked
        always_true = set()
        for c in classes:
            for mt in c.methods:
                body = re.sub(r"\s+", " ", masked[mt.body_start : mt.body_end + 1]).strip()
                if re.fullmatch(r"\{ ?return true; ?\}|true", body) and len(mt.params) == 4:
                    always_true.add(mt.name)
        if not always_true:
            return
        names = "|".join(map(re.escape, always_true))
        for m in re.finditer(
            r"\b(?:ServerCertificate(?:Custom)?ValidationCallback|RemoteCertificateValidationCallback)\s*(?:\+?=\s*(?:new\s+RemoteCertificateValidationCallback\s*\(\s*)?|\(\s*)("
            + names
            + r")\b",
            masked,
        ):
            emit("RW420", m.start(), f"Certificate validation callback '{m.group(1)}' always returns true.", "high")

    def _https_pipeline(self, src: Source, emit) -> None:
        masked = src.masked
        m = re.search(r"\bWebApplication\s*\.\s*CreateBuilder\s*\(|\bvoid\s+Configure\s*\(\s*IApplicationBuilder\b", masked)
        if not m or not re.search(
            r"\bMap(?:Controllers|ControllerRoute|RazorPages|Get|Post|DefaultControllerRoute)\s*\(|\bUseMvc\w*\s*\(|\bUseEndpoints\s*\(",
            masked,
        ):
            return
        if re.search(r"\bUseHsts\s*\(|\bUseHttpsRedirection\s*\(", masked):
            return
        emit("RW612", m.start(), confidence="medium")

    def _legacy_xxe(self, src: Source, frameworks: list[str], emit) -> None:
        legacy = any(re.fullmatch(r"v?(?:net)?(?:2\.0|3\.5|4\.0|4\.5|4\.5\.1|20|35|40|45|451)", fw) for fw in frameworks)
        if not legacy:
            return
        for m in re.finditer(r"\bnew\s+(?:XmlDocument|XmlTextReader)\s*\(", src.masked):
            window = src.masked[m.start() : m.start() + 600]
            if re.search(r"XmlResolver\s*=\s*null|DtdProcessing\s*=\s*DtdProcessing\s*\.\s*(?:Prohibit|Ignore)", window):
                continue
            emit("RW311", m.start(), f"{RULES['RW311'].summary} (project targets {', '.join(frameworks)}).", "medium")
