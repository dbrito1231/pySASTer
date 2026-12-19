"""CycloneDX SBOM of the project's own virtual environment. Without one, each dependency file is
installed into its own temporary environment and that is listed.

An inventory, not a scanner: it never returns findings, only a component count (see `note`).
"""

import json
import tomllib
from pathlib import Path

NAME = "cyclonedx"
OK_CODES = (0,)
SKIP_NOTICE = "no .venv, requirements*.txt or pyproject to install"

# $1 = "-r" or "--", $2 = requirements file or project folder, the rest goes to cyclonedx-py.
# The environment has no pip of its own, so pip does not show up in the SBOM.
SCRIPT = """set -e
kind=$1; source=$2; shift 2
env=$(mktemp -d)
trap 'rm -rf "$env"' EXIT
python -m venv --without-pip "$env"
pip --python "$env/bin/python" install --quiet "$kind" "$source" >&2
cyclonedx-py environment "$@" "$env"
"""

# $1 = JSON list of folders, the rest goes to cyclonedx-py.
# cyclonedx-py asks an interpreter for its sys.path and reads the package metadata found there.
# The scanned environment may be a Windows one and is not trusted, so its Python is never run:
# a stand-in answers with the folder instead.
VENV_SCRIPT = """set -e
paths=$1; shift
env=$(mktemp -d)
trap 'rm -rf "$env"' EXIT
printf '%s' "$paths" > "$env/paths.json"
printf '#!/bin/sh\\ncat "%s/paths.json"\\n' "$env" > "$env/python"
chmod +x "$env/python"
cyclonedx-py environment "$@" "$env/python"
"""


def _pyproject(path):
    """Return (installable, has_project_table); a file that only configures tools is not installable."""
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return False, False
    except ValueError:
        return True, False  # malformed: let pip report it as a tool failure
    return "project" in data or "build-system" in data, "project" in data


def _main_component(work):
    """--pyproject makes the project the SBOM's main component instead of one of its dependencies."""
    pyproject = Path(work) / "pyproject.toml"
    return ["--pyproject", str(pyproject)] if _pyproject(pyproject)[1] else []


def venv_commands(work, label, site_packages, args):
    argv = ["sh", "-c", VENV_SCRIPT, NAME, json.dumps([site_packages])]
    return [(label, [*argv, *_main_component(work), *args])]


def commands(work, args):
    root = Path(work)
    base = ["sh", "-c", SCRIPT, NAME]
    cmds = [
        (str(p.relative_to(root)), [*base, "-r", str(p), *args])
        for p in sorted(root.rglob("requirements*.txt"))
    ]
    if _pyproject(root / "pyproject.toml")[0]:
        cmds.append(("pyproject.toml", [*base, "--", work, *_main_component(work), *args]))
    return cmds


def parse(_raw, _label=""):
    return []


def note(raw, label):
    count = len(json.loads(raw).get("components", []))
    return f"{count} component{'' if count == 1 else 's'} in {label}"
