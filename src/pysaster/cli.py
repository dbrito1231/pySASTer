"""Command line: `pysaster scan <target> [options]` and `pysaster <tool> <target> -- <raw args>`."""

import argparse
import shlex
import sys
from pathlib import Path

from . import __version__
from .config import ConfigError, load_file, resolve
from .findings import SEVERITIES
from .runner import run_all
from .tools import TOOLS


def _tool_flag(name):
    return f"--{name}-args"


def build_parser():
    p = argparse.ArgumentParser(prog="pysaster", description="Run Python security scanners and merge the results.")
    p.add_argument("--version", action="version", version=f"pysaster {__version__}")
    sub = p.add_subparsers(dest="command", required=True, metavar="{scan,<tool>}")

    scan = sub.add_parser("scan", help="run several tools on a folder or .py file")
    scan.add_argument("target")
    scan.add_argument("--tools", help=f"comma-separated subset of: {', '.join(TOOLS)}")
    scan.add_argument("--fail-on", choices=SEVERITIES)
    scan.add_argument("--config", help="path to a pysaster.toml (default: <target root>/pysaster.toml)")
    for name in TOOLS:
        scan.add_argument(_tool_flag(name), dest=f"args_{name}", metavar='"ARGS"', help=f"extra arguments for {name}")

    for name in TOOLS:
        one = sub.add_parser(name, help=f"run only {name}; arguments after -- go to the tool")
        one.add_argument("target")
        one.add_argument("raw_args", nargs=argparse.REMAINDER)
    return p


def _join_tool_args(argv):
    """Rewrite `--<tool>-args VALUE` to `--<tool>-args=VALUE` so values like "-ll" are accepted."""
    flags = {_tool_flag(n) for n in TOOLS}
    out, i = [], 0
    while i < len(argv):
        if argv[i] == "--":
            return out + argv[i:]
        if argv[i] in flags and i + 1 < len(argv):
            out.append(f"{argv[i]}={argv[i + 1]}")
            i += 2
        else:
            out.append(argv[i])
            i += 1
    return out


def parse_args(argv):
    """Return (target, config_path, tools, fail_on, tool_args)."""
    parser = build_parser()
    ns = parser.parse_args(_join_tool_args(argv))
    if ns.command == "scan":
        tools = None
        if ns.tools is not None:
            names = [n.strip() for n in ns.tools.split(",") if n.strip()]
            tools = list(dict.fromkeys(names))  # drop repeats, keep order
            if not tools:
                parser.error("--tools needs at least one tool name")
        try:
            tool_args = {n: shlex.split(getattr(ns, f"args_{n}")) for n in TOOLS if getattr(ns, f"args_{n}") is not None}
        except ValueError as e:
            parser.error(f"bad tool arguments: {e}")
        return ns.target, ns.config, tools, ns.fail_on, tool_args
    raw = ns.raw_args[1:] if ns.raw_args[:1] == ["--"] else ns.raw_args
    return ns.target, None, [ns.command], None, {ns.command: raw}


def main(argv=None):
    try:
        target, config_path, tools, fail_on, tool_args = parse_args(sys.argv[1:] if argv is None else argv)
        path = Path(target)
        if not path.exists():
            raise ConfigError(f"target not found: {target}")
        root = path.parent if path.is_file() else path
        cfg = resolve(load_file(root, config_path), tools, fail_on, tool_args)
        results = run_all(path, cfg)
    except ConfigError as e:
        print(f"pysaster: error: {e}", file=sys.stderr)
        return 2
    except OSError as e:
        print(f"pysaster: error: {e}", file=sys.stderr)
        return 2

    # Minimal output for now; the merged reports and --fail-on exit code come in Phase 3.
    for r in results:
        detail = f" - {r.message}" if r.message else ""
        print(f"[{r.status:7}] {r.tool}: {len(r.findings)} finding(s){detail}")
        for f in r.findings:
            print(f"    {f.severity.upper():6} {f.rule_id} {f.file}:{f.line or '-'} {f.message[:90]}")
    return 2 if any(r.status == "failed" for r in results) else 0
