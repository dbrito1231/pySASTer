"""One module per scanner. Each defines:

NAME      tool name used on the command line and in the config
commands(work, args) -> list of (label, argv); empty list means "skip"
venv_commands(work, label, site_packages, args) (optional) -> same as commands(), used instead of it
          when the project has a virtual environment; must only read its package metadata
parse(raw, label)    -> list[Finding] (file paths may still be absolute)
OK_CODES  exit codes that mean "ran fine" (some tools exit 1 on findings)
SKIP_NOTICE (optional) message shown when commands() is empty
errors(raw) (optional) -> number of files the tool could not parse
note(raw, label) (optional) -> text for the tool's message, e.g. a component count
"""

from . import bandit, cyclonedx, opengrep, pipaudit, pysa, secrets

TOOLS = {m.NAME: m for m in (bandit, secrets, opengrep, pipaudit, pysa, cyclonedx)}
