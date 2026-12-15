"""Report writers (SARIF 2.1.0, JSON, Markdown, terminal table) and the exit code."""

import json
from dataclasses import asdict
from pathlib import Path
from urllib.parse import quote

from . import __version__
from .findings import SEVERITIES

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note"}

# When a tool failed AND findings meet the threshold: True -> exit 2, False -> exit 1.
TOOL_FAILURE_WINS = True


def _rank(severity):
    return SEVERITIES.index(severity)


def sorted_findings(results):
    """All findings: highest severity first, then tool, file, line."""
    found = [f for r in results for f in r.findings]
    return sorted(found, key=lambda f: (-_rank(f.severity), f.tool, f.file, f.line or 0, f.rule_id))


def exit_code(results, fail_on):
    """0 = nothing at/above fail_on, 1 = findings at/above it, 2 = a tool failed."""
    failed = any(r.status == "failed" for r in results)
    hit = any(_rank(f.severity) >= _rank(fail_on) for r in results for f in r.findings)
    if failed and hit:
        return 2 if TOOL_FAILURE_WINS else 1
    return 2 if failed else 1 if hit else 0


def _location(f):
    if not f.file:
        return ""
    return f"{f.file}:{f.line}" if f.line else f.file


# ---------- SARIF ----------

def to_sarif(results):
    runs = []
    for r in results:
        out = []
        for f in r.findings:
            item = {
                "ruleId": f.rule_id,
                "level": SARIF_LEVEL[f.severity],
                "message": {"text": f.message},
                "properties": {"severity": f.severity},
            }
            if f.fix:
                item["properties"]["fix"] = f.fix
            if f.file:
                loc = {"artifactLocation": {"uri": quote(f.file.replace("\\", "/"))}}
                if f.line and f.line > 0:
                    loc["region"] = {"startLine": f.line}
                item["locations"] = [{"physicalLocation": loc}]
            out.append(item)
        run = {"tool": {"driver": {"name": r.tool}}, "results": out}
        if r.status != "ok":  # keep a failed/skipped tool from looking clean in SARIF viewers
            run["invocations"] = [{
                "executionSuccessful": r.status == "skipped",
                "toolExecutionNotifications": [{"message": {"text": r.message or r.status}}],
            }]
        runs.append(run)
    return {"$schema": SARIF_SCHEMA, "version": "2.1.0", "runs": runs}


# ---------- JSON ----------

def to_json(target, fail_on, results):
    return {
        "target": str(target),
        "fail_on": fail_on,
        "tools": [{"name": r.tool, "status": r.status, "message": r.message, "count": len(r.findings)} for r in results],
        "findings": [asdict(f) for f in sorted_findings(results)],
    }


# ---------- Markdown ----------

def _cell(text):
    text = " ".join(str(text).split()).replace("<", "&lt;").replace(">", "&gt;")
    return text.replace("|", "\\|")


def _md_table(header, rows):
    lines = ["| " + " | ".join(header) + " |", "|" + "|".join("---" for _ in header) + "|"]
    lines += ["| " + " | ".join(_cell(c) for c in row) + " |" for row in rows]
    return lines


def to_markdown(target, fail_on, results):
    findings = sorted_findings(results)
    lines = ["# pysaster report", "", f"- Target: `{target}`", f"- Fail on: {fail_on}", "", "## Summary", ""]
    lines += _md_table(["Severity", "Findings"], [(s.upper(), sum(f.severity == s for f in findings)) for s in reversed(SEVERITIES)])
    lines += [""]
    lines += _md_table(["Tool", "Status", "Findings", "Message"], [(r.tool, r.status, len(r.findings), r.message) for r in results])
    for sev in reversed(SEVERITIES):
        group = [f for f in findings if f.severity == sev]
        if not group:
            continue
        lines += ["", f"## {sev.upper()} ({len(group)})", ""]
        lines += _md_table(["Tool", "Rule", "Location", "Message"], [(f.tool, f.rule_id, _location(f), f.message) for f in group])
    if not findings:
        lines += ["", "No findings."]
    return "\n".join(lines) + "\n"


# ---------- terminal ----------

def _clip(text, width):
    text = " ".join(str(text).split())
    return text if len(text) <= width else text[: width - 3] + "..."


def _plain_table(header, rows):
    widths = [max(len(str(x)) for x in col) for col in zip(header, *rows)]
    fmt = lambda row: "  ".join(str(c).ljust(w) for c, w in zip(row, widths)).rstrip()
    return [fmt(header), fmt(["-" * w for w in widths]), *(fmt(r) for r in rows)]


def terminal_table(target, fail_on, results):
    findings = sorted_findings(results)
    lines = [f"pysaster: {target} (fail on: {fail_on})", ""]
    lines += _plain_table(["TOOL", "STATUS", "FINDINGS", "NOTE"], [(r.tool, r.status, len(r.findings), _clip(r.message, 50)) for r in results])
    lines += [""]
    if findings:
        rows = [(f.severity.upper(), f.tool, _clip(f.rule_id, 30), _clip(_location(f), 30), _clip(f.message, 50)) for f in findings]
        lines += _plain_table(["SEVERITY", "TOOL", "RULE", "LOCATION", "MESSAGE"], rows)
    else:
        lines += ["No findings."]
    counts = ", ".join(f"{sum(f.severity == s for f in findings)} {s}" for s in reversed(SEVERITIES))
    lines += ["", f"Total: {len(findings)} finding(s) ({counts})"]
    return "\n".join(lines) + "\n"


# ---------- files ----------

def write_reports(out, target, fail_on, results):
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "pysaster.sarif").write_text(json.dumps(to_sarif(results), indent=2), encoding="utf-8")
    (out / "pysaster.json").write_text(json.dumps(to_json(target, fail_on, results), indent=2), encoding="utf-8")
    (out / "pysaster.md").write_text(to_markdown(target, fail_on, results), encoding="utf-8")
