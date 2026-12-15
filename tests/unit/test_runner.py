import sys
import types

from pysaster import runner
from pysaster.config import Config
from pysaster.findings import Finding


def test_work_copy_skips_git_venv_and_excluded(tmp_path):
    src = tmp_path / "src"
    for d in (".git", "venv", "tests", "pkg"):
        (src / d).mkdir(parents=True)
        (src / d / "f.py").write_text("x = 1\n")
    (src / "venv" / "pyvenv.cfg").write_text("")
    (src / "pkg" / "keep.py").write_text("")
    work = runner.make_work_copy(src, tmp_path / "work", exclude=["tests"])
    names = sorted(p.relative_to(work).as_posix() for p in __import__("pathlib").Path(work).rglob("*") if p.is_file())
    assert names == ["pkg/f.py", "pkg/keep.py"]
    assert not (src / "work").exists()


def test_single_file_copied_into_empty_folder(tmp_path):
    f = tmp_path / "a.py"
    f.write_text("x = 1\n")
    work = runner.make_work_copy(f, tmp_path / "work")
    assert [p.name for p in __import__("pathlib").Path(work).iterdir()] == ["a.py"]


def _fake_tool(monkeypatch, name, argv, parse, ok=(0,), skip=False):
    mod = types.SimpleNamespace(
        commands=lambda work, args: [] if skip else [("lbl", argv + args)],
        parse=parse, OK_CODES=ok, SKIP_NOTICE="nothing here")
    monkeypatch.setitem(runner.TOOLS, name, mod)


def test_run_tool_ok_relative_paths_and_severity_override(tmp_path, monkeypatch):
    work = str(tmp_path)
    out = [Finding("t", "R1", "low", f"{work}/a.py", 3, "m")]
    _fake_tool(monkeypatch, "t", [sys.executable, "-c", "print('{}')"], lambda raw, label: out)
    res = runner.run_tool("t", work, [], tmp_path, {"R1": "high"})
    assert res.status == "ok" and res.findings[0].file == "a.py" and res.findings[0].severity == "high"
    assert (tmp_path / "t.json").read_text().strip() == "{}"


def test_rule_override_beats_tool_override():
    f = Finding("t", "R1", "low", "a.py", 1, "m")
    runner.apply_severity(f, {"t": "medium", "R1": "high"})
    assert f.severity == "high"
    g = Finding("t", "R2", "low", "a.py", 1, "m")
    runner.apply_severity(g, {"t": "medium"})
    assert g.severity == "medium"


def test_run_tool_failures_are_reported(tmp_path, monkeypatch):
    _fake_tool(monkeypatch, "bad_exit", [sys.executable, "-c", "import sys; sys.exit(3)"], lambda r, l: [])
    assert runner.run_tool("bad_exit", str(tmp_path), [], tmp_path).status == "failed"
    _fake_tool(monkeypatch, "bad_json", [sys.executable, "-c", "print('nope')"], lambda r, l: __import__("json").loads(r))
    assert runner.run_tool("bad_json", str(tmp_path), [], tmp_path).status == "failed"
    _fake_tool(monkeypatch, "missing", ["definitely-not-a-program"], lambda r, l: [])
    assert runner.run_tool("missing", str(tmp_path), [], tmp_path).status == "failed"


def test_run_tool_skipped(tmp_path, monkeypatch):
    _fake_tool(monkeypatch, "sk", ["x"], lambda r, l: [], skip=True)
    res = runner.run_tool("sk", str(tmp_path), [], tmp_path)
    assert (res.status, res.message) == ("skipped", "nothing here")


def test_run_all_continues_after_a_crash(tmp_path, monkeypatch):
    _fake_tool(monkeypatch, "a", [sys.executable, "-c", "import sys; sys.exit(9)"], lambda r, l: [])
    _fake_tool(monkeypatch, "b", [sys.executable, "-c", "print('{}')"], lambda r, l: [])
    (tmp_path / "t").mkdir()
    cfg = Config(tools=["a", "b"], timeout_minutes={"a": 1, "b": 1})
    res = runner.run_all(tmp_path / "t", cfg, work=str(tmp_path / "w"), out=str(tmp_path / "o"))
    assert [(r.tool, r.status) for r in res] == [("a", "failed"), ("b", "ok")]
    assert (tmp_path / "o" / "raw" / "b.json").exists()


def test_timeout_marks_tool_failed(tmp_path, monkeypatch):
    _fake_tool(monkeypatch, "slow", [sys.executable, "-c", "import time; time.sleep(30)"], lambda r, l: [])
    res = runner.run_tool("slow", str(tmp_path), [], tmp_path, timeout_minutes=0.01)
    assert res.status == "failed" and res.message == "timed out after 0.01 min"


def test_stdin_is_closed(tmp_path, monkeypatch):
    _fake_tool(monkeypatch, "stdin", [sys.executable, "-c", "import sys; print(repr(sys.stdin.read()))"], lambda r, l: [])
    assert runner.run_tool("stdin", str(tmp_path), [], tmp_path).status == "ok"  # would hang if stdin were inherited
    assert (tmp_path / "stdin.json").read_text().strip() == "''"


def test_parse_errors_reported_as_message_with_status_ok(tmp_path, monkeypatch):
    mod = types.SimpleNamespace(commands=lambda w, a: [("", [sys.executable, "-c", "print('{}')"])],
                                parse=lambda r, l: [], errors=lambda r: 2, OK_CODES=(0,))
    monkeypatch.setitem(runner.TOOLS, "e", mod)
    res = runner.run_tool("e", str(tmp_path), [], tmp_path)
    assert (res.status, res.message) == ("ok", "2 file(s) could not be parsed")


def test_work_copy_is_writable_even_if_source_is_read_only(tmp_path):
    import os
    import stat
    src = tmp_path / "src"
    (src / "d").mkdir(parents=True)
    f = src / "d" / "a.py"
    f.write_text("x")
    os.chmod(f, 0o444)
    os.chmod(src / "d", 0o555)
    os.chmod(src, 0o555)
    try:
        work = runner.make_work_copy(src, tmp_path / "work")
        (tmp_path / "work" / "d" / "new.txt").write_text("ok")
        (tmp_path / "work" / "d" / "a.py").write_text("changed")  # file is writable too
        assert (tmp_path / "work" / "new.txt").parent.exists()
    finally:
        for p in (src, src / "d"):
            os.chmod(p, 0o755)
    assert f.read_text() == "x"
