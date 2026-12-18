import re
from pathlib import Path

import pytest

from razorwire.analyzers.csharp_rules import CSharpAnalyzer
from razorwire.model import ProjectContext
from razorwire.scanner import ScanOptions, scan

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def analyze():
    """Analyse a C# snippet and return the set of rule ids found."""

    def run(code: str, path: str = "Controllers/T.cs", frameworks=None):
        return {f.rule_id for f in CSharpAnalyzer(ProjectContext(".")).analyze(path, code, frameworks or [])}

    return run


@pytest.fixture
def scan_dir(tmp_path):
    """Write {relative path: text} into a temp project and scan it."""

    def run(files: dict[str, str], **opts):
        for rel, text in files.items():
            p = tmp_path / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text)
        return scan(tmp_path, ScanOptions(**opts))

    return run


def expected_findings(root: Path) -> set[tuple[str, int, str]]:
    exp = set()
    for p in root.rglob("*"):
        if p.is_file():
            for i, line in enumerate(p.read_text().splitlines(), 1):
                m = re.search(r"expect: (RW\d{3}(?:\s*,\s*RW\d{3})*)", line)
                if m:
                    exp |= {(p.relative_to(root).as_posix(), i, r.strip()) for r in m.group(1).split(",")}
    return exp
