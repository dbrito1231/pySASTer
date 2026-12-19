"""Read pysaster.toml and merge it with command-line flags and defaults.

Priority: command-line flags > pysaster.toml > built-in defaults.
pysaster.toml is looked up in the scanned target root (the folder, or the
parent folder of a single file) unless --config PATH is given.

Schema (every key optional):

    [suite]
    tools = ["bandit", "secrets", "opengrep", "pip-audit", "pysa", "cyclonedx"]  # default: all
    fail_on = "medium"            # low | medium | high
    exclude = ["tests", "*.min.py"]  # names/paths left out of the scan
    timeout_minutes = 10          # per tool; a timed-out tool counts as failed

    [bandit]                       # same table for: secrets, opengrep, pip-audit, pysa, cyclonedx
    enabled = true
    args = ["-ll"]                 # extra arguments for that tool
    timeout_minutes = 20           # overrides [suite] timeout_minutes for this tool

    [severity]                     # override severities (low | medium | high)
    secrets = "medium"             # a tool name: all findings of that tool
    B404 = "low"                   # a rule id: wins over a tool name
"""

import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from .findings import SEVERITIES
from .tools import TOOLS

CONFIG_NAME = "pysaster.toml"
DEFAULT_FAIL_ON = "medium"
DEFAULT_TIMEOUT_MINUTES = 10


class ConfigError(Exception):
    pass


@dataclass
class Config:
    tools: list[str] = field(default_factory=lambda: list(TOOLS))
    fail_on: str = DEFAULT_FAIL_ON
    exclude: list[str] = field(default_factory=list)
    tool_args: dict[str, list[str]] = field(default_factory=dict)
    severity: dict[str, str] = field(default_factory=dict)
    timeout_minutes: dict[str, float] = field(default_factory=dict)  # per tool


def load_file(target_root, config_path=None):
    """Return the parsed TOML as a dict ({} if there is no config file)."""
    path = Path(config_path) if config_path else Path(target_root) / CONFIG_NAME
    if not path.is_file():
        if config_path:
            raise ConfigError(f"config file not found: {path}")
        return {}
    try:
        with open(path, "rb") as f:
            return tomllib.load(f)
    except tomllib.TOMLDecodeError as e:
        raise ConfigError(f"{path}: {e}") from e


def _check(cond, msg):
    if not cond:
        raise ConfigError(msg)


def _str_list(value, where):
    _check(isinstance(value, list) and all(isinstance(x, str) for x in value), f"{where} must be a list of strings")
    return value


def _table(data, key):
    value = data.get(key, {})
    _check(isinstance(value, dict), f"[{key}] must be a table")
    return value


def _minutes(value, where):
    _check(isinstance(value, (int, float)) and not isinstance(value, bool) and value > 0,
           f"{where} must be a positive number")
    return value


def _check_tools(names, where):
    for n in names:
        _check(n in TOOLS, f"{where}: unknown tool '{n}' (known: {', '.join(TOOLS)})")


def _check_level(value, where):
    _check(value in SEVERITIES, f"{where} must be one of {', '.join(SEVERITIES)}")


def resolve(data, tools=None, fail_on=None, tool_args=None):
    """Merge parsed TOML `data` with flag values (None = flag not given)."""
    allowed = {"suite", "severity", *TOOLS}
    for key in data:
        _check(key in allowed, f"unknown table [{key}] in {CONFIG_NAME}")

    suite = _table(data, "suite")
    for key in suite:
        _check(key in ("tools", "fail_on", "exclude", "timeout_minutes"), f"unknown key '{key}' in [suite]")
    cfg = Config()
    cfg.exclude = _str_list(suite.get("exclude", []), "[suite] exclude")

    file_fail_on = suite.get("fail_on")
    if file_fail_on is not None:
        _check_level(file_fail_on, "[suite] fail_on")
    if fail_on is not None:
        _check_level(fail_on, "--fail-on")
    cfg.fail_on = fail_on or file_fail_on or DEFAULT_FAIL_ON

    suite_timeout = _minutes(suite.get("timeout_minutes", DEFAULT_TIMEOUT_MINUTES), "[suite] timeout_minutes")

    file_args = {}
    disabled = set()
    for name in TOOLS:
        table = _table(data, name)
        for key in table:
            _check(key in ("enabled", "args", "timeout_minutes"), f"unknown key '{key}' in [{name}]")
        _check(isinstance(table.get("enabled", True), bool), f"[{name}] enabled must be true or false")
        if table.get("enabled", True) is False:
            disabled.add(name)
        cfg.timeout_minutes[name] = _minutes(table.get("timeout_minutes", suite_timeout), f"[{name}] timeout_minutes")
        if "args" in table:
            file_args[name] = _str_list(table["args"], f"[{name}] args")

    if tools is not None:
        _check_tools(tools, "--tools")
        cfg.tools = list(tools)  # an explicit flag wins over enabled = false
    else:
        selected = suite.get("tools")
        if selected is not None:
            _check_tools(_str_list(selected, "[suite] tools"), "[suite] tools")
        cfg.tools = [t for t in (selected if selected is not None else TOOLS) if t not in disabled]

    cfg.tool_args = {**file_args, **(tool_args or {})}  # flag replaces file value per tool

    severity = _table(data, "severity")
    for key, level in severity.items():
        _check_level(level, f"[severity] {key}")
    cfg.severity = dict(severity)
    return cfg
