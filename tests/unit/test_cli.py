import pytest

from pysaster import cli
from pysaster.findings import Finding
from pysaster.runner import ToolResult


def test_scan_parsing():
    target, config, tools, fail_on, args = cli.parse_args([
        "scan", "/src", "--tools", "bandit,pysa", "--fail-on", "high", "--config", "c.toml",
        "--bandit-args", "-ll -i", "--pip-audit-args", "--timeout 5",
    ])
    assert (target, config, tools, fail_on) == ("/src", "c.toml", ["bandit", "pysa"], "high")
    assert args == {"bandit": ["-ll", "-i"], "pip-audit": ["--timeout", "5"]}


def test_scan_defaults():
    assert cli.parse_args(["scan", "/src"]) == ("/src", None, None, None, {})


def test_single_tool_with_raw_args():
    assert cli.parse_args(["bandit", "/src", "--", "-ll", "--foo"]) == ("/src", None, ["bandit"], None, {"bandit": ["-ll", "--foo"]})
    assert cli.parse_args(["pip-audit", "/src"]) == ("/src", None, ["pip-audit"], None, {"pip-audit": []})


@pytest.mark.parametrize("argv", [[], ["scan"], ["scan", "/src", "--fail-on", "x"], ["nope", "/src"]])
def test_usage_errors_exit_2(argv):
    with pytest.raises(SystemExit) as e:
        cli.parse_args(argv)
    assert e.value.code == 2


def test_main_missing_target(capsys):
    assert cli.main(["scan", "/does/not/exist"]) == 2
    assert "target not found" in capsys.readouterr().err


def test_main_bad_config(tmp_path, capsys):
    (tmp_path / "pysaster.toml").write_text('[suite]\nfail_on = "x"\n')
    assert cli.main(["scan", str(tmp_path)]) == 2
    assert "fail_on" in capsys.readouterr().err


def _fake_run(monkeypatch, tmp_path, results):
    monkeypatch.setattr(cli, "run_all", lambda *a, **k: results)
    monkeypatch.setattr(cli, "OUT_DIR", str(tmp_path / "out"))


def test_main_exit_codes_and_reports_written(tmp_path, monkeypatch, capsys):
    f = Finding("bandit", "B1", "medium", "a.py", 3, "msg")
    _fake_run(monkeypatch, tmp_path, [ToolResult("bandit", "ok", [f])])
    assert cli.main(["scan", str(tmp_path)]) == 1  # default fail_on = medium
    assert cli.main(["scan", str(tmp_path), "--fail-on", "high"]) == 0
    assert "B1" in capsys.readouterr().out
    assert sorted(p.name for p in (tmp_path / "out").iterdir()) == ["pysaster.json", "pysaster.md", "pysaster.sarif"]
    _fake_run(monkeypatch, tmp_path, [ToolResult("bandit", "ok"), ToolResult("pysa", "failed", message="boom")])
    assert cli.main(["scan", str(tmp_path)]) == 2


def test_fail_on_from_config_file(tmp_path, monkeypatch):
    (tmp_path / "pysaster.toml").write_text('[suite]\nfail_on = "high"\n')
    f = Finding("bandit", "B1", "medium", "a.py", 3, "msg")
    _fake_run(monkeypatch, tmp_path, [ToolResult("bandit", "ok", [f])])
    assert cli.main(["scan", str(tmp_path)]) == 0
    assert cli.main(["scan", str(tmp_path), "--fail-on", "low"]) == 1  # flag beats file


def test_tool_args_literal_forms():
    # plan's literal form: value starts with "-"
    assert cli.parse_args(["scan", "/src", "--bandit-args", "-ll"])[4] == {"bandit": ["-ll"]}
    assert cli.parse_args(["scan", "/src", "--bandit-args=-ll"])[4] == {"bandit": ["-ll"]}
    assert cli.parse_args(["scan", "/src", "--pysa-args", "--rule 5001 --sink X"])[4] == {"pysa": ["--rule", "5001", "--sink", "X"]}
    assert cli.parse_args(["scan", "/src", "--opengrep-args", "--exclude 'a b'"])[4] == {"opengrep": ["--exclude", "a b"]}
    assert cli.parse_args(["scan", "/src", "--bandit-args", "-ll", "--tools", "bandit"])[2] == ["bandit"]


def test_raw_args_after_double_dash_are_untouched():
    assert cli.parse_args(["bandit", "/src", "--", "--bandit-args", "-ll"])[4] == {"bandit": ["--bandit-args", "-ll"]}


def test_tools_names_stripped_and_deduped():
    assert cli.parse_args(["scan", "/src", "--tools", " bandit , pysa,bandit "])[2] == ["bandit", "pysa"]


@pytest.mark.parametrize("value", ["", " ", ",", " , "])
def test_empty_tools_is_usage_error(value):
    with pytest.raises(SystemExit) as e:
        cli.parse_args(["scan", "/src", "--tools", value])
    assert e.value.code == 2


def test_unbalanced_quotes_is_usage_error():
    with pytest.raises(SystemExit) as e:
        cli.parse_args(["scan", "/src", "--bandit-args", "'oops"])
    assert e.value.code == 2


def test_table_printed_even_if_reports_cannot_be_written(tmp_path, monkeypatch, capsys):
    blocker = tmp_path / "file"
    blocker.write_text("x")
    monkeypatch.setattr(cli, "run_all", lambda *a, **k: [ToolResult("bandit", "ok")])
    monkeypatch.setattr(cli, "OUT_DIR", str(blocker / "out"))
    assert cli.main(["scan", str(tmp_path)]) == 2
    captured = capsys.readouterr()
    assert "No findings." in captured.out and "could not write reports" in captured.err
