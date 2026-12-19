"""Copy the target to a writable working copy, run the tools one by one, collect findings."""

import fnmatch
import os
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from .findings import Finding
from .tools import TOOLS

WORK_DIR = "/tmp/work"
OUT_DIR = "/out"


@dataclass
class ToolResult:
    tool: str
    status: str  # "ok" | "skipped" | "failed"
    findings: list[Finding] = field(default_factory=list)
    message: str = ""


def make_work_copy(target, work, exclude=()):
    """Copy `target` (folder or single file) to `work`; returns `work`.

    Skips .git, virtual environments (folders holding pyvenv.cfg) and `exclude` patterns.
    """
    target, work = Path(target), Path(work)
    if work.exists():
        shutil.rmtree(work)
    if target.is_file():
        work.mkdir(parents=True)
        shutil.copyfile(target, work / target.name)
        return str(work)

    def ignore(directory, names):
        rel = os.path.relpath(directory, target)
        skipped = []
        for n in names:
            path = n if rel == "." else f"{rel}/{n}".replace(os.sep, "/")
            if n == ".git" or (Path(directory, n) / "pyvenv.cfg").is_file() or any(fnmatch.fnmatch(n, p) or fnmatch.fnmatch(path, p) for p in exclude):
                skipped.append(n)
        return skipped

    # copyfile gives files default modes; copytree still copies directory modes, so fix those below.
    shutil.copytree(target, work, ignore=ignore, symlinks=True, copy_function=shutil.copyfile)
    for root, dirs, _ in os.walk(work):
        for d in [root, *(os.path.join(root, x) for x in dirs)]:
            if not os.path.islink(d):
                os.chmod(d, os.stat(d).st_mode | 0o700)
    return str(work)


def find_site_packages(target, exclude=()):
    """Return (folder name, site-packages path) of the project's own .venv or venv, or None.

    Works for Windows and Linux/macOS layouts. An environment holding nothing but pip and
    setuptools counts as missing, so an empty one cannot make a project look clean.
    """
    for name in (".venv", "venv"):
        venv = Path(target).absolute() / name  # tools run with another working directory
        if not (venv / "pyvenv.cfg").is_file() or any(fnmatch.fnmatch(name, p) for p in exclude):
            continue
        for site in (venv / "Lib" / "site-packages", *sorted(venv.glob("lib/python*/site-packages"))):
            packages = {p.name.split("-")[0].lower() for p in site.glob("*.dist-info")}
            if packages - {"pip", "setuptools", "wheel"}:
                return name, str(site)
    return None


def _relative(file, work):
    prefix = work.rstrip("/") + "/"
    return file.removeprefix(prefix)


def apply_severity(finding, overrides):
    """A rule-id override wins over a tool-name override."""
    level = overrides.get(finding.rule_id) or overrides.get(finding.tool)
    if level:
        finding.severity = level


def run_tool(name, work, args, raw_dir, severity_overrides=None, timeout_minutes=10, venv=None):
    tool = TOOLS[name]
    if venv and hasattr(tool, "venv_commands"):
        cmds = tool.venv_commands(work, *venv, args)
    else:
        cmds = tool.commands(work, args)
    if not cmds:
        return ToolResult(name, "skipped", message=getattr(tool, "SKIP_NOTICE", "nothing to scan"))
    findings = []
    errors = 0
    notes = []
    for i, (label, argv) in enumerate(cmds, 1):
        stem = name if len(cmds) == 1 else f"{name}-{i}"
        try:
            proc = subprocess.run(argv, cwd=work, capture_output=True, text=True,
                                  stdin=subprocess.DEVNULL, timeout=timeout_minutes * 60, check=False)
        except subprocess.TimeoutExpired:
            return ToolResult(name, "failed", message=f"timed out after {timeout_minutes:g} min")
        except OSError as e:
            return ToolResult(name, "failed", message=f"could not start {argv[0]}: {e}")
        (raw_dir / f"{stem}.json").write_text(proc.stdout)
        if proc.returncode not in tool.OK_CODES:
            (raw_dir / f"{stem}.stderr.txt").write_text(proc.stderr)
            tail = proc.stderr.strip().splitlines()[-1:] or [""]
            return ToolResult(name, "failed", message=f"exit code {proc.returncode}: {tail[0]}")
        try:
            findings += tool.parse(proc.stdout, label)
            if hasattr(tool, "errors"):
                errors += tool.errors(proc.stdout)
            if hasattr(tool, "note"):
                notes.append(tool.note(proc.stdout, label))
        except (ValueError, KeyError, TypeError) as e:
            (raw_dir / f"{stem}.stderr.txt").write_text(proc.stderr)
            return ToolResult(name, "failed", message=f"could not parse output: {e!r}")
    for f in findings:
        f.file = _relative(f.file, work)
        apply_severity(f, severity_overrides or {})
    if errors:
        notes.append(f"{errors} file(s) could not be parsed")
    return ToolResult(name, "ok", findings, "; ".join(notes))


def run_all(target, cfg, work=WORK_DIR, out=OUT_DIR):
    """Run the selected tools one after another. A crashed tool does not stop the scan."""
    raw_dir = Path(out) / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    work = make_work_copy(target, work, cfg.exclude)
    venv = find_site_packages(target, cfg.exclude)
    return [
        run_tool(name, work, cfg.tool_args.get(name, []), raw_dir, cfg.severity, cfg.timeout_minutes[name], venv)
        for name in cfg.tools
    ]
