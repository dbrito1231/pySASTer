import json

import pytest

from pysaster import report
from pysaster.findings import Finding
from pysaster.runner import ToolResult


def sample():
    return [
        ToolResult("bandit", "ok", [
            Finding("bandit", "B602", "high", "app.py", 10, "shell=True | bad\nsecond line"),
            Finding("bandit", "B404", "low", "my dir/app.py", 2, "import"),
        ], "1 file(s) could not be parsed"),
        ToolResult("pip-audit", "ok", [Finding("pip-audit", "PYSEC-1", "high", "requirements.txt", None, "requests==1: x", fix="upgrade to 2")]),
        ToolResult("opengrep", "ok", [Finding("opengrep", "r.md5", "medium", "app.py", 14, "md5")]),
        ToolResult("secrets", "failed", message="exit code 2: boom"),
        ToolResult("pysa", "skipped", message="no .py files found"),
    ]


def test_sarif_essentials():
    sarif = report.to_sarif(sample())
    assert sarif["version"] == "2.1.0" and sarif["$schema"].endswith("sarif-2.1.0.json")
    assert [r["tool"]["driver"]["name"] for r in sarif["runs"]] == ["bandit", "pip-audit", "opengrep", "secrets", "pysa"]
    assert all("invocations" not in r for r in sarif["runs"][:3])
    first = sarif["runs"][0]["results"][0]
    assert first["ruleId"] == "B602" and first["level"] == "error" and first["message"]["text"].startswith("shell=True")
    loc = first["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "app.py" and loc["region"]["startLine"] == 10
    assert sarif["runs"][0]["results"][1]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "my%20dir/app.py"
    assert sarif["runs"][0]["results"][1]["level"] == "note"
    assert sarif["runs"][2]["results"][0]["level"] == "warning"
    no_line = sarif["runs"][1]["results"][0]["locations"][0]["physicalLocation"]
    assert "region" not in no_line and sarif["runs"][1]["results"][0]["properties"]["fix"] == "upgrade to 2"
    json.dumps(sarif)  # serializable


def test_sarif_failed_and_skipped_tools_are_not_clean():
    failed, skipped = report.to_sarif(sample())["runs"][3:]
    assert failed["results"] == [] and skipped["results"] == []
    assert failed["invocations"] == [{"executionSuccessful": False, "toolExecutionNotifications": [{"message": {"text": "exit code 2: boom"}}]}]
    assert skipped["invocations"] == [{"executionSuccessful": True, "toolExecutionNotifications": [{"message": {"text": "no .py files found"}}]}]


def test_sarif_finding_without_file_has_no_locations():
    res = [ToolResult("t", "ok", [Finding("t", "r", "low", "", None, "m")])]
    assert "locations" not in report.to_sarif(res)["runs"][0]["results"][0]


def test_json_round_trip():
    data = json.loads(json.dumps(report.to_json("/src", "medium", sample())))
    assert data["target"] == "/src" and data["fail_on"] == "medium"
    assert data["tools"][0] == {"name": "bandit", "status": "ok", "message": "1 file(s) could not be parsed", "count": 2}
    assert data["tools"][3]["status"] == "failed" and data["tools"][4]["status"] == "skipped"
    assert [f["severity"] for f in data["findings"]] == ["high", "high", "medium", "low"]  # sorted by severity
    assert data["findings"][0].keys() == {"tool", "rule_id", "severity", "file", "line", "message", "fix"}


def test_markdown_structure_and_escaping():
    md = report.to_markdown("/src", "medium", sample())
    assert md.startswith("# pysaster report")
    assert "| secrets | failed | 0 | exit code 2: boom |" in md
    assert "| pysa | skipped | 0 | no .py files found |" in md
    assert md.index("## HIGH (2)") < md.index("## MEDIUM (1)") < md.index("## LOW (1)")
    assert "| bandit | B602 | app.py:10 | shell=True \\| bad second line |" in md  # pipe escaped, newline flattened
    assert "| HIGH | 2 |" in md and "| MEDIUM | 1 |" in md and "| LOW | 1 |" in md
    assert "| pip-audit | PYSEC-1 | requirements.txt | requests==1: x |" in md


def test_markdown_escapes_angle_brackets():
    res = [ToolResult("t", "ok", [Finding("t", "r", "low", "a.py", 1, "use <script> & x > y")])]
    md = report.to_markdown("/src", "low", res)
    assert "use &lt;script&gt; & x &gt; y" in md and "<script>" not in md


def test_markdown_no_findings():
    md = report.to_markdown("/src", "medium", [ToolResult("bandit", "ok")])
    assert "No findings." in md and "## HIGH" not in md


def test_terminal_table():
    text = report.terminal_table("/src", "medium", sample())
    lines = text.splitlines()
    assert lines[0] == "pysaster: /src (fail on: medium)"
    assert any(l.startswith("secrets") and "failed" in l and "boom" in l for l in lines)
    assert any(l.startswith("HIGH") and "B602" in l and "app.py:10" in l for l in lines)
    assert "Total: 4 finding(s) (2 high, 1 medium, 1 low)" in text
    assert "\x1b" not in text and "\n\n\n" not in text
    assert "No findings." in report.terminal_table("/src", "low", [ToolResult("bandit", "ok")])


def test_terminal_table_clips_long_cells():
    long = [ToolResult("t", "ok", [Finding("t", "r" * 80, "low", "a.py", 1, "m" * 200)])]
    for line in report.terminal_table("/src", "low", long).splitlines():
        assert len(line) <= 120


def test_write_reports(tmp_path):
    report.write_reports(tmp_path / "out", "/src", "medium", sample())
    for name in ("pysaster.sarif", "pysaster.json", "pysaster.md"):
        assert (tmp_path / "out" / name).read_text(encoding="utf-8")
    assert json.loads((tmp_path / "out" / "pysaster.sarif").read_text())["version"] == "2.1.0"


def F(sev):
    return ToolResult("t", "ok", [Finding("t", "r", sev, "a.py", 1, "m")])


@pytest.mark.parametrize("results,fail_on,expected", [
    ([ToolResult("t", "ok")], "medium", 0),
    ([F("low")], "medium", 0),
    ([F("medium")], "medium", 1),
    ([F("high")], "medium", 1),
    ([F("medium")], "high", 0),
    ([F("low")], "low", 1),
    ([ToolResult("t", "skipped")], "low", 0),
    ([ToolResult("t", "failed", message="x")], "high", 2),
    ([ToolResult("t", "failed", message="x"), F("low")], "high", 2),
])
def test_exit_code(results, fail_on, expected):
    assert report.exit_code(results, fail_on) == expected


def test_tool_failure_and_findings_over_threshold_gives_2():
    results = [ToolResult("a", "failed", message="x"), F("high")]
    assert report.exit_code(results, "medium") == 2  # user decision: 2 wins


def test_precedence_constant_flips_the_result(monkeypatch):
    monkeypatch.setattr(report, "TOOL_FAILURE_WINS", False)
    assert report.exit_code([ToolResult("a", "failed", message="x"), F("high")], "medium") == 1
