import pytest

from pysaster.config import ConfigError, load_file, resolve

ALL = ["bandit", "secrets", "opengrep", "pip-audit", "pysa", "cyclonedx"]


def test_defaults():
    cfg = resolve({})
    assert cfg.tools == ALL and cfg.fail_on == "medium" and cfg.tool_args == {} and cfg.severity == {}


def test_file_values_used():
    cfg = resolve({
        "suite": {"tools": ["bandit", "pysa"], "fail_on": "high", "exclude": ["tests"]},
        "bandit": {"args": ["-ll"]},
        "severity": {"secrets": "medium", "B404": "low"},
    })
    assert cfg.tools == ["bandit", "pysa"] and cfg.fail_on == "high" and cfg.exclude == ["tests"]
    assert cfg.tool_args == {"bandit": ["-ll"]} and cfg.severity == {"secrets": "medium", "B404": "low"}


def test_flags_beat_file():
    data = {"suite": {"tools": ["bandit"], "fail_on": "high"}, "bandit": {"args": ["-ll"]}, "pysa": {"args": ["--rule", "1"]}}
    cfg = resolve(data, tools=["secrets"], fail_on="low", tool_args={"bandit": ["-lll"]})
    assert cfg.tools == ["secrets"] and cfg.fail_on == "low"
    assert cfg.tool_args == {"bandit": ["-lll"], "pysa": ["--rule", "1"]}  # per-tool replace, others kept


def test_enabled_false_drops_tool_unless_flag_names_it():
    data = {"opengrep": {"enabled": False}}
    assert "opengrep" not in resolve(data).tools
    assert resolve(data, tools=["opengrep"]).tools == ["opengrep"]


@pytest.mark.parametrize("data", [
    {"nope": {}},
    {"suite": {"nope": 1}},
    {"suite": {"fail_on": "critical"}},
    {"suite": {"tools": ["nope"]}},
    {"bandit": {"nope": 1}},
    {"bandit": {"args": "-ll"}},
    {"severity": {"secrets": "urgent"}},
])
def test_invalid_config(data):
    with pytest.raises(ConfigError):
        resolve(data)


def test_invalid_flags():
    with pytest.raises(ConfigError):
        resolve({}, tools=["nope"])
    with pytest.raises(ConfigError):
        resolve({}, fail_on="x")


def test_load_file(tmp_path):
    assert load_file(tmp_path) == {}
    (tmp_path / "pysaster.toml").write_text('[suite]\nfail_on = "low"\n')
    assert load_file(tmp_path) == {"suite": {"fail_on": "low"}}
    other = tmp_path / "other.toml"
    other.write_text('[suite]\nfail_on = "high"\n')
    assert load_file(tmp_path, other) == {"suite": {"fail_on": "high"}}
    with pytest.raises(ConfigError):
        load_file(tmp_path, tmp_path / "missing.toml")
    other.write_text("[suite\n")
    with pytest.raises(ConfigError):
        load_file(tmp_path, other)


@pytest.mark.parametrize("data", [
    {"suite": "x"},
    {"suite": 5},
    {"severity": ["a"]},
    {"bandit": "x"},
    {"bandit": {"enabled": "no"}},
    {"bandit": {"enabled": 0}},
    {"suite": {"timeout_minutes": 0}},
    {"suite": {"timeout_minutes": -1}},
    {"suite": {"timeout_minutes": "10"}},
    {"suite": {"timeout_minutes": True}},
    {"pysa": {"timeout_minutes": 0}},
    {"suite": {"exclude": "tests"}},
])
def test_invalid_types_give_config_error(data):
    with pytest.raises(ConfigError):
        resolve(data)


def test_timeouts_default_suite_and_per_tool():
    assert resolve({}).timeout_minutes == {t: 10 for t in ALL}
    cfg = resolve({"suite": {"timeout_minutes": 5}, "pysa": {"timeout_minutes": 30.5}})
    assert cfg.timeout_minutes["bandit"] == 5 and cfg.timeout_minutes["pysa"] == 30.5
