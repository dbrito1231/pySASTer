import json

from ..findings import FIXED_SEVERITY, Finding

NAME = "secrets"
OK_CODES = (0,)


def commands(work, args):
    # --all-files: the working copy is not a git repository
    return [("", ["detect-secrets", "scan", "--all-files", work, *args])]


def parse(raw, label=""):
    return [
        Finding(
            tool=NAME,
            rule_id=r["type"],
            severity=FIXED_SEVERITY[NAME],
            file=path,
            line=r.get("line_number"),
            message=f"Potential secret: {r['type']}",
        )
        for path, items in json.loads(raw)["results"].items()
        for r in items
    ]
