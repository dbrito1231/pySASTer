import json
from pathlib import Path

from ..findings import FIXED_SEVERITY, Finding

NAME = "pip-audit"
OK_CODES = (0, 1)  # 1 = vulnerabilities found
SKIP_NOTICE = "no .venv, requirements*.txt or pyproject.toml"
MAX_DESCRIPTION = 200


def commands(work, args):
    root = Path(work)
    cmds = [
        (str(p.relative_to(root)), ["pip-audit", "-f", "json", "-r", str(p), *args])
        for p in sorted(root.rglob("requirements*.txt"))
    ]
    if (root / "pyproject.toml").is_file():
        cmds.append(("pyproject.toml", ["pip-audit", "-f", "json", *args, work]))
    return cmds


def venv_commands(_work, label, site_packages, args):
    return [(label, ["pip-audit", "-f", "json", "--path", site_packages, *args])]


def _one_line(text):
    text = " ".join(text.split())
    return text if len(text) <= MAX_DESCRIPTION else text[: MAX_DESCRIPTION - 1].rstrip() + "…"


def parse(raw, label=""):
    findings = {}  # one finding per (vulnerability id, package) for this invocation
    for dep in json.loads(raw)["dependencies"]:
        for v in dep.get("vulns", []):
            if (v["id"], dep["name"]) in findings:
                continue
            findings[(v["id"], dep["name"])] = Finding(
                tool=NAME,
                rule_id=v["id"],
                severity=FIXED_SEVERITY[NAME],
                file=label,
                line=None,
                message=f"{dep['name']}=={dep['version']}: {_one_line(v.get('description') or v['id'])}",
                fix=("upgrade to " + " or ".join(v["fix_versions"])) if v.get("fix_versions") else None,
            )
    return list(findings.values())


def note(raw, label):
    count = sum("skip_reason" not in dep for dep in json.loads(raw)["dependencies"])
    return f"{count} package{'' if count == 1 else 's'} checked in {label}"
