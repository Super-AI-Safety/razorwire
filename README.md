<p align="center"><img src="docs/assets/razorwire-banner.png" alt="razorwire: security scanner for ASP.NET" width="100%"></p>

# razorwire

**A static security scanner for ASP.NET applications that runs without building them.** It reads C#, Razor, Web Forms, `web.config`, `appsettings.json` and project files, then reports vulnerabilities in the OWASP Top 10:2025 categories. Output formats are console, JSON, SARIF (GitHub code scanning), Markdown and HTML.

```console
$ pip install git+https://github.com/Super-AI-Safety/razorwire
$ razorwire scan ./src

 CRITICAL RW101 sql-injection  CWE-89 · A05 · confidence high
  Controllers/AccountController.cs:22:29  User-controlled data reaches a SQL command. Source: request
  parameter 'name' of AccountController.Find. Sink: ADO.NET command (query built in 'sql').
  │ using var cmd = new SqlCommand(sql, _conn);
  fix: Use parameterised queries (SqlParameter, EF Core LINQ or FromSql with an interpolated string).
```

## Why another scanner?

CodeQL and the Roslyn security analyzers are excellent, but they need a project that **compiles**, with the right SDK, NuGet restore and often private feeds. That is a real barrier for:

- **legacy .NET Framework / Web Forms / WCF code** that no longer builds on modern runners;
- **audits and due diligence**, where you receive a source drop and not a working build;
- **fast pre-commit and PR checks**, where a full build plus analysis takes minutes.

razorwire is a pure-Python scanner. It recovers enough C# structure (classes, methods, attributes, parameters, string literals with interpolation holes) to track tainted data **within a method**, from request inputs to dangerous sinks, and it understands the configuration files where many ASP.NET weaknesses live. Use it **alongside** CodeQL, not instead of it: CodeQL's interprocedural analysis finds things razorwire cannot.

## What it covers

| Area | Examples |
|---|---|
| **Injection (A05)** | SQL (ADO.NET, EF Core / EF6 raw SQL, Dapper, NHibernate, Dynamic LINQ), OS command, LDAP, XPath, code/reflection, regex (including static ReDoS patterns), log forging, header/cookie injection, connection-string injection |
| **Access control (A01)** | Path traversal, SSRF, open redirect, missing anti-forgery validation, sensitive actions without `[Authorize]`, `[AllowAnonymous]` on sensitive actions, permissive CORS |
| **XSS (A05)** | `Html.Raw` / `HtmlString` / `MarkupString`, Web Forms `<%= %>`, disabled request validation |
| **Deserialisation (A08)** | `BinaryFormatter` family, `TypeNameHandling` ≠ `None`, `JavaScriptSerializer` with type resolvers, `LosFormatter`/`ObjectStateFormatter`, ViewState MAC disabled |
| **Crypto (A04)** | MD5/SHA-1, DES/3DES/RC2, ECB, RSA PKCS#1 v1.5, short RSA keys, weak PBKDF2, `System.Random` for secrets, disabled certificate validation, legacy TLS, unencrypted DB connections, XXE |
| **Authentication (A07)** | Hard-coded credentials and API tokens (AWS, GitHub, Slack, Stripe, Azure, Google, OpenAI/Anthropic, private keys), JWT validation disabled, insecure cookies, weak Identity password/lockout policy, forms-auth misconfiguration, WCF security disabled |
| **Misconfiguration (A02)** | Debug compilation, `customErrors Off`, tracing, developer exception page, missing HSTS/HTTPS redirection, insecure `aspnet:` switches, directory browsing, version headers, WCF metadata/fault details |
| **Supply chain (A03)** | End-of-life target frameworks (.NET 5/6/7/8/9, Core 3.1, Framework ≤ 4.6.1), floating package versions, and **optional** known-vulnerability lookup against [OSV.dev](https://osv.dev) (`--online`) |
| **Error handling (A10) / logging (A09)** | Swallowed exceptions, exception details returned to clients, secrets written to logs |

Supported styles: ASP.NET Core MVC and Razor Pages, **minimal APIs** (`MapGet`/`MapPost` handlers and inline lambdas), Blazor markup, SignalR hubs, ASP.NET MVC 5 / Web API 2, Web Forms (`.aspx`/`.ascx`/`.master` and code-behind), ASMX and WCF services, and console entry points (`Main(string[] args)`, `Console.ReadLine`).

## How it works

1. **Lexing.** A C# lexer masks comments and string contents, so a `Process.Start` in a comment never matches. It keeps every literal, including interpolated (`$"..."`), verbatim, raw (`"""`) and char literals, with interpolation holes left visible.
2. **Structure.** Classes are classified as controller, Razor PageModel, Web Forms page, ASMX/WCF service, SignalR hub or other. Methods are classified as entry points (public actions, `On*` handlers, `[WebMethod]`, `[OperationContract]`, minimal-API handlers) or helpers.
3. **Taint tracking.** Within each entry point, parameters (except typed primitives, `CancellationToken`, injected services), `Request.*`, `[BindProperty]` properties, Web Forms control values and console input are treated as sources. Taint propagates through assignments, `+=`, `StringBuilder.Append`, `foreach` and string interpolation. **Sanitisers are category-specific**: `Path.GetFileName` makes a value safe for a file path but not for SQL; `int.Parse` makes it safe for both.
4. **Guards.** Sinks know their mitigations. `Redirect` inside a method that checks `Url.IsLocalUrl` is not reported. `FromSqlInterpolated` and `FromSql($"...")` are parameterised by EF Core and are not reported. A redirect anchored at `Url.Content("~/")` is local.
5. **Confidence.** Proven source-to-sink flows are `high`. SQL text built dynamically with no proven source is reported separately as `RW102` at `medium`. Secrets in `appsettings.Development.json` and similar files are `medium`.

## Usage

```bash
razorwire scan PATH                         # console report
razorwire scan PATH -f sarif -o results.sarif
razorwire scan PATH -f html -o report.html  # self-contained, no JavaScript
razorwire scan PATH --min-severity high --fail-on high
razorwire scan PATH --online                # also query OSV.dev for vulnerable NuGet packages
razorwire rules                             # list all rules
razorwire explain RW101                     # rule details, CWE, OWASP category and fix
```

`--online` is the only option that touches the network. It sends package **names and versions** (no source code) to the OSV.dev API.

### Suppressions, baselines and configuration

```csharp
var html = Html.Raw(trustedMarkup); // razorwire-ignore RW201 -- markup comes from our CMS, sanitised on save
```

A suppression comment applies to its own line or the line below. Use it with rule ids; a bare `razorwire-ignore` suppresses every rule on that line.

To adopt razorwire on an existing codebase without fixing everything first:

```bash
razorwire scan . --write-baseline .razorwire-baseline.json   # record today's findings
razorwire scan . --baseline .razorwire-baseline.json --fail-on medium   # fail only on new ones
```

Fingerprints hash the rule, file, normalised code and occurrence, not the line number, so findings survive unrelated edits.

`.razorwire.yml` in the scanned root:

```yaml
exclude: ["legacy/**", "**/Migrations/**"]
disable: [RW515, RW612]
min_severity: low
min_confidence: medium
include_tests: false   # test projects are skipped by default
```

### GitHub Actions

```yaml
name: razorwire
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Super-AI-Safety/razorwire@main
        with:
          path: .
          fail-on: high
```

The action writes `razorwire.sarif`, uploads it to GitHub code scanning (findings appear as alerts with OWASP/CWE tags and a `security-severity` score), and adds a Markdown summary to the job page.

## Benchmark

The [`benchmark/`](benchmark) folder scores razorwire against [CodeThreat IssueBlot.NET](https://github.com/CodeThreat/IssueBlot.NET) (commit `06f33f7`), a deliberately vulnerable .NET codebase built for testing SAST tools. It marks ground truth in comments: `CTSECISSUE` before vulnerable statements and `CTSECNONISSUE` before safe look-alikes. That allows a **line-level** score with negatives, which is stricter than "did the tool flag this file".

| Measure | Result |
|---|---|
| Marked vulnerabilities detected (line-level, excluding bulk files) | **204 / 261 (78%)** |
| Bulk stress files (one statement repeated thousands of times) | OS command 2,583/2,583 · path traversal 2,591/2,591 · SQL 1,506/1,506 |
| Safe look-alikes (`CTSECNONISSUE`) flagged | **0 / 5** |

Per-class results are in [`benchmark/results/issueblot.md`](benchmark/results/issueblot.md), and CI re-runs the benchmark on every push. Some misses are deliberate, and they are listed in the next section. Others come from how the corpus marks things:
- markers on `new SHA256Managed()` labelled as weak hashes;
- markers on `new XmlDocument()` in projects where the .NET default is already safe;
- markers placed on the constructor line when the insecure setting is several statements later.

Other spot checks, with total findings:
- [OWASP WebGoat.NET](https://github.com/OWASP/WebGoat.NET): 154 findings. Its data layer builds SQL in helper classes that are called from code-behind, so most of its SQL issues are reported as `RW102`. Proving those flows needs interprocedural analysis.
- [AspGoat](https://github.com/Soham7-dev/AspGoat): 37 findings.
- [BadApi](https://github.com/alanta/BadApi), a minimal API: the SQL injection is found, and the `Better` and `Good` variants are correctly left alone.
- Well-maintained reference apps produce few findings, mostly development connection strings and deliberate demo shortcuts:
  - [eShopOnWeb](https://github.com/dotnet-architecture/eShopOnWeb): 13 findings.
  - [eShop](https://github.com/dotnet/eShop): 15 findings.
  - [Clean Architecture template](https://github.com/jasontaylordev/CleanArchitecture): 2 findings.

## Limitations and non-goals

Be clear about what a build-free, intraprocedural scanner cannot do:

- **No interprocedural taint.** If a controller passes input to `UserRepository.Find(name)`, and that method concatenates SQL, razorwire reports the concatenation as `RW102` (dynamic SQL, medium confidence) rather than proving the end-to-end flow. CodeQL does this properly.
- **No type resolution.** Types are inferred from declarations and naming. A custom wrapper around `SqlCommand` will not be recognised as a sink.
- **No dataflow through fields, collections or async continuations** beyond the simple cases above.
- **Deliberately not checked:**
  - Password composition rules (NIST SP 800-63B recommends against them).
  - Empty configuration values.
  - API-inventory ("this method is dangerous") rules.
  - Resource disposal and other code-quality issues.
  - Writes to a child process's stdin.

Findings are leads for a human reviewer, not proof. The `confidence` field and the `trace` in JSON and SARIF output show why each finding was raised.

## Rules

78 rules, each mapped to a CWE and an OWASP Top 10:2025 category. Run `razorwire explain RWxxx` for the fix guidance.

| Rule | OWASP | CWE | Severity | Name |
|---|---|---|---|---|
| `RW101` | A05 | CWE-89 | critical | sql-injection |
| `RW102` | A05 | CWE-89 | medium | dynamic-sql |
| `RW103` | A05 | CWE-78 | critical | command-injection |
| `RW104` | A05 | CWE-90 | high | ldap-injection |
| `RW105` | A05 | CWE-643 | high | xpath-injection |
| `RW106` | A05 | CWE-94 | critical | code-injection |
| `RW107` | A05 | CWE-470 | high | unsafe-reflection |
| `RW108` | A05 | CWE-1333 | medium | regex-injection |
| `RW109` | A09 | CWE-117 | low | log-injection |
| `RW110` | A05 | CWE-113 | medium | header-injection |
| `RW111` | A05 | CWE-99 | high | connection-string-injection |
| `RW120` | A01 | CWE-22 | high | path-traversal |
| `RW121` | A06 | CWE-434 | medium | unrestricted-upload |
| `RW130` | A01 | CWE-918 | high | ssrf |
| `RW131` | A01 | CWE-601 | medium | open-redirect |
| `RW201` | A05 | CWE-79 | medium | razor-raw-html |
| `RW202` | A05 | CWE-79 | medium | webforms-unencoded-output |
| `RW203` | A05 | CWE-79 | high | reflected-xss |
| `RW204` | A02 | CWE-79 | medium | request-validation-disabled |
| `RW301` | A08 | CWE-502 | critical | insecure-deserializer |
| `RW302` | A08 | CWE-502 | high | jsonnet-typenamehandling |
| `RW303` | A08 | CWE-502 | high | javascriptserializer-type-resolver |
| `RW304` | A08 | CWE-502 | high | type-embedding-deserializer |
| `RW305` | A08 | CWE-502 | high | deserialization-type-from-input |
| `RW310` | A02 | CWE-611 | high | xxe |
| `RW311` | A02 | CWE-611 | medium | xxe-legacy-default |
| `RW401` | A04 | CWE-328 | medium | weak-hash |
| `RW402` | A04 | CWE-327 | high | weak-cipher |
| `RW403` | A04 | CWE-327 | high | ecb-mode |
| `RW404` | A04 | CWE-780 | medium | rsa-pkcs1-padding |
| `RW405` | A04 | CWE-326 | high | small-rsa-key |
| `RW406` | A04 | CWE-916 | medium | weak-pbkdf2 |
| `RW407` | A04 | CWE-338 | medium | insecure-random |
| `RW408` | A04 | CWE-321 | high | hardcoded-crypto-key |
| `RW409` | A04 | CWE-327 | medium | user-chosen-algorithm |
| `RW410` | A04 | CWE-916 | high | legacy-password-hash |
| `RW420` | A04 | CWE-295 | high | certificate-validation-disabled |
| `RW421` | A04 | CWE-327 | medium | weak-tls-protocol |
| `RW422` | A04 | CWE-319 | medium | unencrypted-database-connection |
| `RW501` | A07 | CWE-347 | critical | jwt-signature-not-validated |
| `RW502` | A07 | CWE-613 | high | jwt-lifetime-not-validated |
| `RW503` | A07 | CWE-287 | medium | jwt-issuer-audience-not-validated |
| `RW504` | A07 | CWE-614 | medium | insecure-cookie |
| `RW505` | A07 | CWE-319 | medium | https-metadata-not-required |
| `RW506` | A07 | CWE-521 | low | weak-password-policy |
| `RW507` | A07 | CWE-287 | medium | ldap-insecure-bind |
| `RW508` | A07 | CWE-307 | low | account-lockout-disabled |
| `RW510` | A01 | CWE-352 | medium | csrf-missing |
| `RW511` | A01 | CWE-352 | medium | csrf-disabled |
| `RW512` | A01 | CWE-862 | medium | missing-authorization |
| `RW513` | A01 | CWE-862 | medium | anonymous-sensitive-action |
| `RW514` | A01 | CWE-942 | high | cors-any-origin-with-credentials |
| `RW515` | A02 | CWE-942 | low | cors-any-origin |
| `RW601` | A02 | CWE-489 | medium | debug-compilation |
| `RW602` | A02 | CWE-209 | medium | custom-errors-off |
| `RW603` | A02 | CWE-489 | medium | tracing-enabled |
| `RW604` | A08 | CWE-642 | critical | viewstate-mac-disabled |
| `RW605` | A04 | CWE-311 | low | viewstate-not-encrypted |
| `RW606` | A07 | CWE-614 | medium | config-cookies-insecure |
| `RW607` | A07 | CWE-614 | medium | forms-auth-insecure |
| `RW608` | A04 | CWE-321 | high | hardcoded-machine-key |
| `RW609` | A07 | CWE-598 | medium | session-id-in-url |
| `RW610` | A02 | CWE-209 | medium | developer-exception-page |
| `RW611` | A02 | CWE-209 | medium | wcf-exception-details |
| `RW612` | A02 | CWE-319 | low | no-https-enforcement |
| `RW613` | A02 | CWE-209 | low | detailed-errors-enabled |
| `RW615` | A02 | CWE-693 | medium | insecure-aspnet-setting |
| `RW616` | A07 | CWE-306 | high | wcf-security-disabled |
| `RW701` | A07 | CWE-798 | high | hardcoded-password |
| `RW702` | A07 | CWE-798 | critical | hardcoded-signing-key |
| `RW703` | A07 | CWE-798 | high | cloud-token |
| `RW704` | A04 | CWE-321 | critical | private-key |
| `RW801` | A10 | CWE-390 | low | swallowed-exception |
| `RW802` | A10 | CWE-209 | medium | exception-details-exposed |
| `RW810` | A09 | CWE-532 | medium | sensitive-data-logged |
| `RW901` | A03 | CWE-1104 | high | unsupported-runtime |
| `RW902` | A03 | CWE-1395 | high | vulnerable-package |
| `RW903` | A03 | CWE-1357 | low | floating-package-version |

OWASP Top 10:2025 categories:
- **A01** Broken Access Control
- **A02** Security Misconfiguration
- **A03** Software Supply Chain Failures
- **A04** Cryptographic Failures
- **A05** Injection
- **A06** Insecure Design
- **A07** Authentication Failures
- **A08** Software or Data Integrity Failures
- **A09** Security Logging and Alerting Failures
- **A10** Mishandling of Exceptional Conditions

## Development

```bash
pip install -e ".[dev]"
ruff check . && ruff format --check .
pytest -q
git clone https://github.com/CodeThreat/IssueBlot.NET /tmp/IssueBlot.NET && python benchmark/issueblot.py /tmp/IssueBlot.NET
```

`tests/fixtures/vulnerable` holds annotated examples. Every `expect: RWxxx` comment must be reported, and nothing else may be. `tests/fixtures/safe` holds the fixed twin of each example, which must produce no findings.

End-of-life dates for target frameworks are a table in `src/razorwire/analyzers/config.py`. Check them against [Microsoft's .NET support policy](https://dotnet.microsoft.com/en-us/platform/support/policy) when new releases ship.

## Licence

Apache-2.0. Use razorwire only on code you are authorised to test.
