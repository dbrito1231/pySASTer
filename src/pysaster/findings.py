"""Finding record and the default severity mapping."""

from dataclasses import dataclass

SEVERITIES = ("low", "medium", "high")  # ascending order

# Opengrep ERROR/WARNING/INFO -> HIGH/MEDIUM/LOW. Bandit keeps its own severity.
# detect-secrets, pip-audit and Pysa are always HIGH.
OPENGREP_SEVERITY = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
FIXED_SEVERITY = {"secrets": "high", "pip-audit": "high", "pysa": "high"}


def normalize_severity(value):
    """Anything that is not low/medium/high becomes "medium"."""
    value = value.lower() if isinstance(value, str) else value
    return value if value in SEVERITIES else "medium"


@dataclass
class Finding:
    tool: str
    rule_id: str
    severity: str  # one of SEVERITIES
    file: str  # path relative to the scanned target, "" if not applicable
    line: int | None
    message: str
    fix: str | None = None

    def __post_init__(self):
        self.severity = normalize_severity(self.severity)
