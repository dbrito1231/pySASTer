"""parse() of each adapter against real tool output captured in pysaster:dev (tests/unit/data)."""

import json
from pathlib import Path

import pytest

from pysaster.findings import Finding
from pysaster.tools import bandit, cyclonedx, opengrep, pipaudit, pysa, secrets

DATA = Path(__file__).parent / "data"


def raw(name):
    return (DATA / name).read_text()


def test_bandit():
    findings = bandit.parse(raw("bandit.json"))
    assert {f.rule_id for f in findings} >= {"B404", "B602", "B324"}
    shell = next(f for f in findings if f.rule_id == "B602")
    assert shell.tool == "bandit" and shell.severity == "high"  # bandit keeps its own severity
    assert shell.file == "/tmp/work/app.py" and shell.line == 10
    assert next(f for f in findings if f.rule_id == "B404").severity == "low"


def test_secrets():
    (f,) = secrets.parse(raw("secrets.json"))
    assert (f.tool, f.rule_id, f.severity) == ("secrets", "AWS Access Key", "high")
    assert (f.file, f.line) == ("app.py", 5)


def test_opengrep_severity_mapping_and_fix():
    findings = opengrep.parse(raw("opengrep.json"))
    by_rule = {f.rule_id.rsplit(".", 1)[-1]: f for f in findings}
    assert by_rule["subprocess-shell-true"].severity == "high"  # ERROR
    assert by_rule["insecure-hash-algorithm-md5"].severity == "medium"  # WARNING
    assert by_rule["subprocess-shell-true"].fix
    assert by_rule["insecure-hash-algorithm-md5"].fix is None
    assert by_rule["subprocess-shell-true"].line == 10


def test_pip_audit():
    findings = pipaudit.parse(raw("pip_audit.json"), "requirements.txt")
    # the sample holds 2 entries each for requests and idna that repeat an id; certifi has none
    assert [(f.rule_id, f.message.split("==")[0]) for f in findings] == [("PYSEC-2018-28", "requests"), ("PYSEC-2024-60", "idna")]
    f = findings[0]
    assert f.tool == "pip-audit" and f.severity == "high" and f.file == "requirements.txt"
    assert f.line is None and f.message.startswith("requests==2.19.0: ")
    assert f.fix and f.fix.startswith("upgrade to ")


def test_pysa():
    (f,) = pysa.parse(raw("pysa.json"))
    assert (f.tool, f.rule_id, f.severity) == ("pysa", "6065", "high")
    assert (f.file, f.line) == ("app.py", 10)
    assert "Data from [UserControlled]" in f.message


def test_empty_outputs():
    assert bandit.parse('{"results": [], "errors": []}') == []
    assert secrets.parse('{"results": {}}') == []
    assert opengrep.parse('{"results": [], "errors": []}') == []
    assert pipaudit.parse('{"dependencies": []}') == []
    assert pysa.parse("[]") == []


def test_bandit_counts_unparseable_files():
    sample = raw("bandit_syntax_error.json")
    assert bandit.errors(sample) == 1
    assert {f.rule_id for f in bandit.parse(sample)} >= {"B602"}  # the good file is still scanned
    assert bandit.errors(raw("bandit.json")) == 0


def test_opengrep_counts_errors():
    # synthetic: the real syntax-error run reported an empty "errors" list
    assert opengrep.errors('{"results": [], "errors": [{"type": "x"}, {"type": "y"}]}') == 2
    assert opengrep.errors(raw("opengrep.json")) == 0


def test_unknown_severities_become_medium():
    assert Finding("t", "r", "UNDEFINED", "a", 1, "m").severity == "medium"
    assert Finding("t", "r", None, "a", 1, "m").severity == "medium"
    assert Finding("t", "r", "HIGH", "a", 1, "m").severity == "high"
    sample = '{"results": [{"test_id": "B1", "issue_severity": "UNDEFINED", "filename": "a", "line_number": 1, "issue_text": "t"}]}'
    assert bandit.parse(sample)[0].severity == "medium"
    og = '{"results": [{"check_id": "r", "path": "a", "start": {"line": 1}, "extra": {"severity": "WEIRD", "message": "m"}}]}'
    assert opengrep.parse(og)[0].severity == "medium"


def test_pip_audit_dedupes_and_one_lines_messages():
    vuln = {"id": "V-1", "fix_versions": [], "aliases": [], "description": "line one\n\n   line two " + "x" * 400}
    other = {"id": "V-1", "fix_versions": [], "aliases": [], "description": "second description of the same id"}
    sample = json.dumps({"dependencies": [
        {"name": "a", "version": "1", "vulns": [vuln, other, {**vuln, "id": "V-2"}]},
        {"name": "b", "version": "2", "vulns": [vuln]},
    ]})
    findings = pipaudit.parse(sample, "r.txt")
    assert [(f.rule_id, f.message.split(":")[0]) for f in findings] == [("V-1", "a==1"), ("V-2", "a==1"), ("V-1", "b==2")]
    msg = findings[0].message
    assert "\n" not in msg and "  " not in msg and msg.endswith("…")
    assert len(msg) <= len("a==1: ") + 200


def test_pip_audit_commands(tmp_path):
    assert pipaudit.commands(str(tmp_path), []) == []
    (tmp_path / "requirements.txt").write_text("x==1\n")
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "requirements-dev.txt").write_text("y==1\n")
    (tmp_path / "pyproject.toml").write_text("[project]\n")
    cmds = pipaudit.commands(str(tmp_path), ["--x"])
    assert [label for label, _ in cmds] == ["requirements.txt", "sub/requirements-dev.txt", "pyproject.toml"]
    assert cmds[0][1][:4] == ["pip-audit", "-f", "json", "-r"] and "--x" in cmds[0][1]
    assert cmds[2][1][-1] == str(tmp_path)


def test_cyclonedx_commands(tmp_path):
    assert cyclonedx.commands(str(tmp_path), []) == []
    (tmp_path / "requirements.txt").write_text("x==1\n")
    (tmp_path / "pyproject.toml").write_text("[project]\n")
    cmds = cyclonedx.commands(str(tmp_path), ["--sv", "1.5"])
    assert [label for label, _ in cmds] == ["requirements.txt", "pyproject.toml"]
    assert cmds[0][1][4:] == ["-r", str(tmp_path / "requirements.txt"), "--sv", "1.5"]
    pyproject = str(tmp_path / "pyproject.toml")
    assert cmds[1][1][4:] == ["--", str(tmp_path), "--pyproject", pyproject, "--sv", "1.5"]


@pytest.mark.parametrize("text, expected", [
    ("[tool.ruff]\nline-length = 100\n", 0),  # only configures tools: nothing to install
    ("[build-system]\nrequires = []\n", 1),
    ("not toml", 1),  # pip reports the problem as a tool failure
])
def test_cyclonedx_pyproject_without_project_table(tmp_path, text, expected):
    (tmp_path / "pyproject.toml").write_text(text)
    cmds = cyclonedx.commands(str(tmp_path), [])
    assert len(cmds) == expected and all("--pyproject" not in argv for _, argv in cmds)


def test_venv_commands_read_site_packages_without_installing(tmp_path):
    work, site = str(tmp_path), "/src/.venv/Lib/site-packages"
    ((label, argv),) = pipaudit.venv_commands(work, ".venv", site, ["--x"])
    assert (label, argv) == (".venv", ["pip-audit", "-f", "json", "--path", site, "--x"])
    ((label, argv),) = cyclonedx.venv_commands(work, ".venv", site, ["--sv", "1.5"])
    assert label == ".venv" and argv[4:] == [json.dumps([site]), "--sv", "1.5"]
    assert "pip " not in argv[2]
    (tmp_path / "pyproject.toml").write_text("[project]\n")
    ((_, argv),) = cyclonedx.venv_commands(work, ".venv", site, [])
    assert argv[5:] == ["--pyproject", str(tmp_path / "pyproject.toml")]


def test_pip_audit_note_counts_checked_packages():
    sample = json.dumps({"dependencies": [{"name": "a", "version": "1", "vulns": []}, {"name": "b", "skip_reason": "x"}]})
    assert pipaudit.parse(sample, ".venv") == []
    assert pipaudit.note(sample, ".venv") == "1 package checked in .venv"


def test_cyclonedx_notes_component_count_and_has_no_findings():
    sbom = json.dumps({"bomFormat": "CycloneDX", "components": [{"name": "a"}, {"name": "b"}]})
    assert cyclonedx.parse(sbom, "requirements.txt") == []
    assert cyclonedx.note(sbom, "requirements.txt") == "2 components in requirements.txt"
    assert cyclonedx.note('{"components": [{}]}', "r.txt") == "1 component in r.txt"
    assert cyclonedx.note("{}", "pyproject.toml") == "0 components in pyproject.toml"


def test_pysa_commands_write_config_into_work_copy(tmp_path):
    (tmp_path / "a.py").write_text("")
    (tmp_path / "pyrefly.toml").write_text("something-else = true\n")  # project copy is overwritten
    ((_, argv),) = pysa.commands(str(tmp_path), ["--rule", "1"])
    assert argv[:3] == ["pyre", "analyze", "--no-verify"]
    assert argv[argv.index("--pyrefly-binary") + 1].endswith("/bin/pyrefly") and argv[-2:] == ["--rule", "1"]
    assert (tmp_path / "pyrefly.toml").read_text() == "check-unannotated-defs = true\n"
    assert '"source_directories"' in (tmp_path / ".pyre_configuration").read_text()


def test_pysa_skipped_without_py_files(tmp_path):
    (tmp_path / "notes.txt").write_text("x")
    assert pysa.commands(str(tmp_path), []) == []
    assert not (tmp_path / ".pyre_configuration").exists()
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "a.py").write_text("")
    assert len(pysa.commands(str(tmp_path), [])) == 1
