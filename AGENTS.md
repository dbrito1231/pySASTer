# AGENTS.md

This file provides guidance to AI coding agents when working with code in this repository.

pysaster is a container image that runs Python security tools (Bandit, detect-secrets, Opengrep, pip-audit, Pysa, CycloneDX) on a folder or a single `.py` file and merges the results into one report and one exit code. `README.md` is the user documentation: options, `pysaster.toml`, exit codes, and each tool's limits.

## Commands

The scanners exist only inside the image, so the Docker test stage is the check that counts. All commands run from the repository root; `podman` works in place of `docker`.

```
# Build (Windows: .\scripts\pysaster.ps1 build)
scripts/pysaster.sh build

# Full check: unit tests, then integration scans with the real tools (needs network)
docker build --platform linux/amd64 --target test -t pysaster:test .

# Unit tests against the working tree, reusing that image; no rebuild needed after source edits
docker run --rm --platform linux/amd64 -v "$PWD:/repo:ro" -w /repo --entrypoint python \
    pysaster:test -m pytest -q -p no:cacheprovider

# A single test: append its id to the command above
#   tests/unit/test_tools.py::test_cyclonedx_commands

# Try a real scan (the fixture has findings, so exit code 1 is expected)
scripts/pysaster.sh scan tests/fixtures/vulnerable_app

# Lint (ruff and pylint are in the dev dependency group)
uv run ruff check .
uv run pylint src/pysaster
```

- In PowerShell use `${PWD}` and put each command on one line. In Git Bash prefix `docker run` with `MSYS_NO_PATHCONV=1`.
- `uv run --with pytest pytest` is a quick check without Docker. On Windows `test_pip_audit_commands` fails there because of path separators; it passes in the container.
- `ruff check` reports PLW1510 in `tests/fixtures/vulnerable_app/app.py`. That is expected: the file is vulnerable on purpose and the integration test depends on its findings. Do not fix it or upgrade its `requests` pin.

## Architecture

A scan flows through these layers:

1. `scripts/pysaster.{ps1,sh}` run on the host. They pick Podman or Docker, mount the target read-only at `/src` and the report folder at `/out`, and pass everything else through. The two scripts must behave the same; the `.sh` must stay compatible with bash 3.2 (macOS).
2. `cli.py` parses the arguments and `config.py` merges them with `pysaster.toml` (flags, then file, then defaults).
3. `runner.py` copies the target to `/tmp/work`, leaving out `.git`, virtual environments and `exclude` patterns, then runs the tools one after another. A tool that crashes, times out or prints unreadable output becomes a `failed` `ToolResult`; the others still run.
4. `tools/<name>.py` adapters build each tool's command line and turn its raw output into `Finding` objects.
5. `report.py` writes the SARIF, JSON, Markdown and terminal output and computes the exit code. A failed tool (2) wins over findings (1).

### Tool adapters

`tools/__init__.py` documents the adapter interface and holds the `TOOLS` registry. The command line, config validation and runner all work from `TOOLS`, so a registered adapter gets `--tools`, `--<name>-args`, its own subcommand and its `pysaster.toml` table without further code. Adding a tool also means:

- a pinned install in the `Dockerfile`
- a fixed severity in `findings.py`, if the tool has none of its own
- an entry in `EXPECTED` or `INVENTORY` in the integration test
- the tool lists in `README.md`, the `config.py` docstring and `tests/unit/test_config.py`

`OK_CODES` matters: many scanners exit non-zero when they find something, and only codes outside `OK_CODES` count as a failure.

### Project virtual environments

pip-audit and CycloneDX implement `venv_commands`. When the target has a `.venv` or `venv` with real packages in it, they read that instead of installing the project's dependencies. The environment may come from Windows and belongs to untrusted code, so only its package metadata may be read. Never run its interpreter or put its `site-packages` on a real interpreter's `sys.path`: `.pth` and `sitecustomize` files would execute. An integration test guards this.

## Constraints

- The `pysaster` package has no runtime dependencies, only the standard library. Development tools go in the `dev` dependency group; the Dockerfile installs the package, so a runtime dependency would end up in the image.
- Everything in the `Dockerfile` is pinned: base image digest, tool versions, Opengrep checksum, rules commit. Keep it that way when updating.
- The image must work for any user ID, because the wrappers pass the host user's ID on Linux. Only `/tmp` and `/out` are writable at run time.
- The host's files are never modified. Tools that write into the project do so in the working copy.
- Pysa needs `--no-verify`, `--pyrefly-binary` (after `analyze`) and the `USER` environment variable set in the `Dockerfile`; it breaks without them.
