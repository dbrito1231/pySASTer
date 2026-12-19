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


# inventory tools: "ok" with a note instead of findings
INVENTORY = {"cyclonedx"}


def test_every_tool_reports_its_expected_finding():
    proc = subprocess.run(["pysaster", "scan", str(FIXTURE)], capture_output=True, text=True, check=False)
    assert proc.returncode == 1, proc.stdout + proc.stderr

    report = json.loads((OUT / "pysaster.json").read_text())
    status = {t["name"]: (t["status"], t["message"]) for t in report["tools"]}
    assert {n: s for n, (s, _) in status.items()} == {n: "ok" for n in {*EXPECTED, *INVENTORY}}, status

    for tool, matches in EXPECTED.items():
        findings = [f for f in report["findings"] if f["tool"] == tool]
        assert any(matches(f) for f in findings), f"{tool}: expected finding missing in {findings}"

    sbom = json.loads((OUT / "raw" / "cyclonedx.json").read_text())
    names = {c["name"] for c in sbom["components"]}
    assert sbom["bomFormat"] == "CycloneDX" and {"requests", "urllib3"} <= names and "pip" not in names
    assert status["cyclonedx"][1] == f"{len(names)} components in requirements.txt"

    for name in ("pysaster.sarif", "pysaster.md"):
        assert (OUT / name).stat().st_size > 0


def test_windows_virtual_environment_is_read_without_installing_or_running_it(tmp_path):
    (tmp_path / "requirements.txt").write_text("pywin32\n")  # cannot be installed on Linux
    site = tmp_path / ".venv" / "Lib" / "site-packages"
    site.mkdir(parents=True)
    (tmp_path / ".venv" / "pyvenv.cfg").write_text("")
    for name, version in (("pywin32", "306"), ("requests", "2.19.0")):
        info = site / f"{name}-{version}.dist-info"
        info.mkdir()
        (info / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n")
    ran = tmp_path / "ran"
    evil = f"import pathlib; pathlib.Path({str(ran)!r}).touch()\n"
    (site / "sitecustomize.py").write_text(evil)
    (site / "evil.pth").write_text(evil)

    cmd = ["pysaster", "scan", str(tmp_path), "--tools", "pip-audit,cyclonedx"]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert not ran.exists()

    report = json.loads((OUT / "pysaster.json").read_text())
    messages = {t["name"]: t["message"] for t in report["tools"]}
    assert messages == {"pip-audit": "2 packages checked in .venv", "cyclonedx": "2 components in .venv"}
    assert all(f["file"] == ".venv" and f["message"].startswith("requests==2.19.0") for f in report["findings"])
    sbom = json.loads((OUT / "raw" / "cyclonedx.json").read_text())
    assert {(c["name"], c["version"]) for c in sbom["components"]} == {("pywin32", "306"), ("requests", "2.19.0")}
