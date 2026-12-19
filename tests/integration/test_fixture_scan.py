"""End to end: scan the vulnerable fixture and check every tool reported its expected finding.

Runs inside the image's `test` stage (pysaster installed, /out writable, network available for pip-audit).
"""

import json
import subprocess
from pathlib import Path

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "vulnerable_app"
OUT = Path("/out")

# tool -> predicate on a finding dict that must match at least once
EXPECTED = {
    "bandit": lambda f: f["rule_id"] == "B602" and f["file"] == "app.py",
    "secrets": lambda f: f["rule_id"] == "AWS Access Key" and f["file"] == "app.py",
    "opengrep": lambda f: f["rule_id"].endswith("insecure-hash-algorithm-md5") and f["file"] == "app.py",
    "pip-audit": lambda f: f["message"].startswith("requests==2.19.0") and f["file"] == "requirements.txt",
    "pysa": lambda f: f["rule_id"] == "5001" and f["file"] == "app.py",
}


def test_every_tool_reports_its_expected_finding():
    proc = subprocess.run(["pysaster", "scan", str(FIXTURE)], capture_output=True, text=True, check=False)
    assert proc.returncode == 1, proc.stdout + proc.stderr

    report = json.loads((OUT / "pysaster.json").read_text())
    status = {t["name"]: (t["status"], t["message"]) for t in report["tools"]}
    assert {n: s for n, (s, _) in status.items()} == {n: "ok" for n in EXPECTED}, status

    for tool, matches in EXPECTED.items():
        findings = [f for f in report["findings"] if f["tool"] == tool]
        assert any(matches(f) for f in findings), f"{tool}: expected finding missing in {findings}"

    for name in ("pysaster.sarif", "pysaster.md"):
        assert (OUT / name).stat().st_size > 0
