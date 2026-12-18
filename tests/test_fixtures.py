"""Every `expect:` annotation in the vulnerable fixtures must be found, and nothing else; the safe twins stay silent."""

from conftest import FIXTURES, expected_findings

from razorwire.scanner import ScanOptions, scan


def test_vulnerable_fixture_matches_annotations():
    root = FIXTURES / "vulnerable"
    got = {(f.path, f.line, f.rule_id) for f in scan(root, ScanOptions(min_confidence="low")).findings}
    exp = expected_findings(root)
    assert exp - got == set(), "missed"
    assert got - exp == set(), "unexpected"


def test_safe_fixture_is_clean():
    result = scan(FIXTURES / "safe", ScanOptions(min_confidence="low"))
    assert result.findings == [], [f.to_dict() for f in result.findings]
