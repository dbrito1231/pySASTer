import json

from ..findings import Finding

NAME = "bandit"
OK_CODES = (0, 1)  # 1 = findings


def commands(work, args):
    return [("", ["bandit", "-r", work, "-f", "json", *args])]


def parse(raw, label=""):
    return [
        Finding(
            tool=NAME,
            rule_id=r["test_id"],
            severity=r["issue_severity"],
            file=r["filename"],
            line=r["line_number"],
            message=r["issue_text"],
        )
        for r in json.loads(raw)["results"]
    ]


def errors(raw):
    return len(json.loads(raw).get("errors", []))
