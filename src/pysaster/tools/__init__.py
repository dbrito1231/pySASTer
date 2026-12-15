"""One module per scanner. Each defines:

NAME      tool name used on the command line and in the config
commands(work, args) -> list of (label, argv); empty list means "skip"
parse(raw, label)    -> list[Finding] (file paths may still be absolute)
OK_CODES  exit codes that mean "ran fine" (some tools exit 1 on findings)
SKIP_NOTICE (optional) message shown when commands() is empty
"""

from . import bandit, opengrep, pipaudit, pysa, secrets

TOOLS = {m.NAME: m for m in (bandit, secrets, opengrep, pipaudit, pysa)}
