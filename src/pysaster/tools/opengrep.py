import json

from ..findings import OPENGREP_SEVERITY, Finding

NAME = "opengrep"
OK_CODES = (0,)


def commands(work, args):
    return [("", ["opengrep", "scan", "--config", "/rules", "--json", work, *args])]


def parse(raw, label=""):
    return [
        Finding(
            tool=NAME,
            rule_id=r["check_id"],
            severity=OPENGREP_SEVERITY.get(r["extra"]["severity"]),  # unknown -> medium
            file=r["path"],
            line=r["start"]["line"],
            message=r["extra"]["message"],
            fix=r["extra"].get("fix"),
        )
        for r in json.loads(raw)["results"]
    ]


def errors(raw):
    return len(json.loads(raw).get("errors", []))
