import json

from conftest import FIXTURES

from razorwire import cli
from razorwire.analyzers.deps import PackageRef, query_osv
from razorwire.reporters import FORMATS, markdown, sarif, to_html, to_json
from razorwire.rules import RULES
from razorwire.scanner import apply_baseline, scan, write_baseline

VULN_CS = 'public class HomeController : Controller { public IActionResult A(string h) { Process.Start("ping", h); return Ok(); } }\n'


def test_inline_suppression(scan_dir):
    code = VULN_CS.replace("return Ok();", "return Ok();").replace(
        'Process.Start("ping", h);', 'Process.Start("ping", h); // razorwire-ignore RW103'
    )
    result = scan_dir({"Controllers/HomeController.cs": code})
    assert not any(f.rule_id == "RW103" for f in result.findings)
    assert result.suppressed == 1


def test_suppression_for_other_rule_does_not_hide(scan_dir):
    code = VULN_CS.replace('Process.Start("ping", h);', 'Process.Start("ping", h); // razorwire-ignore RW101')
    assert any(f.rule_id == "RW103" for f in scan_dir({"Controllers/HomeController.cs": code}).findings)


def test_baseline_roundtrip(scan_dir, tmp_path):
    result = scan_dir({"Controllers/HomeController.cs": VULN_CS})
    assert result.findings
    base = tmp_path / "baseline.json"
    write_baseline(result, base)
    again = apply_baseline(scan(tmp_path), base)
    assert again.findings == [] and again.baselined == len(result.findings)


def test_fingerprints_survive_line_shifts(scan_dir, tmp_path):
    a = scan_dir({"Controllers/HomeController.cs": VULN_CS}).findings
    (tmp_path / "Controllers/HomeController.cs").write_text("// header\n\n" + VULN_CS)
    b = scan(tmp_path).findings
    assert {f.fingerprint for f in a} == {f.fingerprint for f in b}
    assert a[0].line != b[0].line


def test_tests_and_build_output_are_skipped(scan_dir):
    files = {"tests/App.Tests/HomeControllerTests.cs": VULN_CS, "bin/Debug/x.cs": VULN_CS, "obj/y.cs": VULN_CS}
    assert scan_dir(files).findings == []
    assert scan_dir(files, include_tests=True).findings


def test_config_file_disables_rules(scan_dir, tmp_path):
    scan_dir({"Controllers/HomeController.cs": VULN_CS, ".razorwire.yml": "disable: [RW103]\n"})
    assert not any(f.rule_id == "RW103" for f in scan(tmp_path).findings)


def test_global_antiforgery_filter_silences_csrf(scan_dir):
    ctrl = "[Authorize] public class HomeController : Controller { [HttpPost] public IActionResult Save(string n) => Ok(); }"
    assert any(f.rule_id == "RW510" for f in scan_dir({"Controllers/HomeController.cs": ctrl}).findings)
    prog = "var b = WebApplication.CreateBuilder(args); b.Services.AddControllersWithViews(o => o.Filters.Add(new AutoValidateAntiforgeryTokenAttribute()));"
    assert not any(f.rule_id == "RW510" for f in scan_dir({"Controllers/HomeController.cs": ctrl, "Program.cs": prog}).findings)


def test_sarif_is_valid_shape():
    result = scan(FIXTURES / "vulnerable")
    doc = json.loads(sarif(result))
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert run["results"]
    for r in run["results"]:
        assert r["ruleId"] in rule_ids
        assert r["level"] in {"error", "warning", "note"}
        loc = r["locations"][0]["physicalLocation"]
        assert loc["region"]["startLine"] >= 1 and not loc["artifactLocation"]["uri"].startswith("/")
        assert "primaryLocationLineHash" in r["partialFingerprints"]
    for rule in run["tool"]["driver"]["rules"]:
        assert float(rule["properties"]["security-severity"]) > 0
        assert any(t.startswith("external/cwe/cwe-") for t in rule["properties"]["tags"])


def test_other_formats_render():
    result = scan(FIXTURES / "vulnerable")
    assert json.loads(to_json(result))["findings"]
    assert "`RW101`" in markdown(result)
    html = to_html(result)
    assert html.startswith("<!DOCTYPE html>") and "<script" not in html.lower()
    assert set(FORMATS) == {"console", "json", "sarif", "markdown", "html"}


def test_secrets_are_redacted_in_reports():
    out = to_json(scan(FIXTURES / "vulnerable"))
    assert "Winter2024!" not in json.loads(out)["findings"][0]["message"]
    assert all("Winter2024!" not in f["message"] for f in json.loads(out)["findings"])


def test_cli_exit_codes(capsys):
    vuln, safe = str(FIXTURES / "vulnerable"), str(FIXTURES / "safe")
    assert cli.main(["scan", vuln, "--fail-on", "high"]) == 1
    assert cli.main(["scan", safe, "--fail-on", "low"]) == 0
    assert cli.main(["scan", vuln, "--fail-on", "none"]) == 0
    assert cli.main(["rules"]) == 0
    assert cli.main(["explain", "RW101"]) == 0
    assert "CWE-89" in capsys.readouterr().out


def test_cli_writes_sarif(tmp_path):
    out = tmp_path / "r.sarif"
    cli.main(["scan", str(FIXTURES / "vulnerable"), "-f", "sarif", "-o", str(out), "--fail-on", "none"])
    assert json.loads(out.read_text())["runs"][0]["results"]


def test_every_rule_is_well_formed():
    for rid, r in RULES.items():
        assert rid.startswith("RW") and isinstance(r.cwe, int) and r.owasp[:3] in {f"A{i:02d}" for i in range(1, 11)}
        assert r.severity in {"info", "low", "medium", "high", "critical"} and r.summary and r.fix


def test_osv_lookup_with_mocked_http():
    calls = []

    def post(url, payload, timeout):
        calls.append(payload)
        return {"results": [{"vulns": [{"id": "GHSA-xxxx"}]} if q["package"]["name"] == "Bad" else {} for q in payload["queries"]]}

    def get(url, timeout):
        return {"summary": "Remote code execution", "aliases": ["CVE-2099-0001", "GHSA-xxxx"]}

    refs = [PackageRef("Bad", "1.0.0", "a.csproj", 3, ""), PackageRef("Good", "2.0.0", "a.csproj", 4, "")]
    out = query_osv(refs, post=post, get=get)
    assert list(out) == [("Bad", "1.0.0")]
    assert out[("Bad", "1.0.0")][0]["aliases"] == ["CVE-2099-0001"]
    assert calls[0]["queries"][0]["package"]["ecosystem"] == "NuGet"
