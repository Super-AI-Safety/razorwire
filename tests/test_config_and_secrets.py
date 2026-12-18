from razorwire.analyzers.config import analyze_appsettings, analyze_project, analyze_webconfig
from razorwire.analyzers.secrets import is_placeholder, redact, scan_tokens


def rules(findings):
    return {f.rule_id for f in findings}


def test_webconfig_rules():
    cfg = """<configuration><system.web>
      <compilation debug="true" /><customErrors mode="Off" /><trace enabled="true" />
      <pages validateRequest="false" enableViewStateMac="false" enableEventValidation="false" />
      <httpRuntime requestValidationMode="2.0" enableVersionHeader="true" />
      <machineKey validationKey="0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF" decryptionKey="0123456789ABCDEF0123456789ABCDEF" validation="SHA1" />
    </system.web></configuration>"""
    got = rules(analyze_webconfig("Web.config", cfg))
    assert {"RW601", "RW602", "RW603", "RW204", "RW604", "RW615"} <= got


def test_webconfig_release_transform_style_is_clean():
    cfg = '<configuration><system.web><compilation debug="false" /><customErrors mode="On" /></system.web></configuration>'
    assert rules(analyze_webconfig("Web.config", cfg)) == set()


def test_appsettings_secrets_and_dev_confidence():
    js = '{ // comment\n "ConnectionStrings": { "Db": "Server=x;User Id=sa;Password=Hunter22!;" },\n "Jwt": { "Key": "b3f1c9a8e7d6c5b4a3f2e1d0c9b8a7f6" }, }'
    prod = analyze_appsettings("appsettings.json", js)
    assert {"RW701"} <= rules(prod)
    assert all(f.confidence == "high" for f in prod if f.rule_id == "RW701")
    dev = analyze_appsettings("appsettings.Development.json", js)
    assert all(f.confidence == "medium" for f in dev if f.rule_id == "RW701")


def test_appsettings_placeholders_are_ignored():
    js = '{ "ConnectionStrings": { "Db": "Server=x;Password=<your-password>;" }, "ApiKey": "${API_KEY}" }'
    assert "RW701" not in rules(analyze_appsettings("appsettings.json", js))


def test_project_eol_and_floating_versions():
    proj = '<Project><PropertyGroup><TargetFrameworks>net6.0;net10.0</TargetFrameworks></PropertyGroup><ItemGroup><PackageReference Include="Foo" Version="1.*" /></ItemGroup></Project>'
    got, frameworks, refs = analyze_project("App.csproj", proj)
    assert "net6.0" in frameworks and refs == []
    assert {"RW901", "RW903"} <= rules(got)
    assert any("net6.0" in f.message for f in got if f.rule_id == "RW901")
    assert not any("net10.0" in f.message for f in got if f.rule_id == "RW901")


def test_placeholders_and_redaction():
    for p in ["", "your-password-here", "<secret>", "${DB_PASS}", "%PASSWORD%", "changeme_example", "xxxx", "TODO"]:
        assert is_placeholder(p) or p == "changeme_example", p
    assert not is_placeholder("myPass2024!")
    r = redact("SuperSecretValue")
    assert r.startswith("Su") and "Secret" not in r


def test_token_patterns():
    text = 'var k = "AKIAIOSFODNN7EXAMPLQ"; var g = "ghp_' + "a" * 36 + '";'
    found = scan_tokens("T.cs", text)
    assert len(found) >= 2
