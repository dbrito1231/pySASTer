import json
from pathlib import Path

from ..findings import FIXED_SEVERITY, Finding

NAME = "pysa"
OK_CODES = (0,)
SKIP_NOTICE = "no .py files found"

_MODELS = "/opt/pipx/venvs/pyre-check/lib/pyre_check"
_PYREFLY = "/opt/pipx/venvs/pyre-check/bin/pyrefly"
_PYRE_CONFIGURATION = {
    "source_directories": ["."],
    "taint_models_path": [f"{_MODELS}/taint", f"{_MODELS}/third_party_taint"],
}


def commands(work, args):
    if next(Path(work).rglob("*.py"), None) is None:
        return []
    # Always overwrite any project copies; these only exist in the working copy.
    (Path(work) / ".pyre_configuration").write_text(json.dumps(_PYRE_CONFIGURATION, indent=2))
    (Path(work) / "pyrefly.toml").write_text("check-unannotated-defs = true\n")
    return [("", ["pyre", "analyze", "--no-verify", "--pyrefly-binary", _PYREFLY, *args])]


def parse(raw, label=""):
    return [
        Finding(
            tool=NAME,
            rule_id=str(i["code"]),
            severity=FIXED_SEVERITY[NAME],
            file=i["path"],
            line=i["line"],
            message=i["description"],
        )
        for i in json.loads(raw)
    ]
