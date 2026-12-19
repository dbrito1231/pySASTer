# pysaster

pysaster runs five Python security scanners and an SBOM generator on a folder or a single `.py` file from one container image, then merges the results into one report and one exit code.

| Tool | What it looks for |
|---|---|
| Bandit | common insecure code patterns |
| detect-secrets | hard-coded secrets (scans all files) |
| Opengrep | pattern rules (the Opengrep community Python rules) |
| pip-audit | known vulnerabilities in dependencies |
| Pysa | taint flows, e.g. request data reaching a shell command |
| CycloneDX | nothing: it lists the project's installed dependencies (a software bill of materials) |

## Requirements

- Docker (with BuildKit, the default since Docker 23) or Podman.
- Network access: to build the image, and at scan time for pip-audit, and for CycloneDX when the project has no virtual environment.
- The image is `linux/amd64`. The wrapper scripts are PowerShell (`scripts/pysaster.ps1`) and bash (`scripts/pysaster.sh`).

## Build

```
scripts/pysaster.ps1 build        # Windows PowerShell / PowerShell 7
scripts/pysaster.sh build         # Linux, macOS, Git Bash
```

Without the scripts: `docker build --platform linux/amd64 -t pysaster:latest .` (or `podman build ...`).

## Scan

```
scripts/pysaster.sh scan path/to/project
scripts/pysaster.sh scan path/to/file.py
scripts/pysaster.sh scan path/to/project --out reports --tools bandit,secrets --fail-on high
scripts/pysaster.sh scan path/to/project --bandit-args "-ll" --config /src/ci/pysaster.toml
```

On Windows PowerShell: `.\scripts\pysaster.ps1 scan C:\code\app --fail-on high`. Docker Desktop (or the Podman machine) must be running.

The `.ps1` takes the same arguments. A folder is mounted read-only; for a single file its parent folder is mounted. The scanned code is copied inside the container, so your files are never written to.

| Option | Meaning |
|---|---|
| `--out DIR` | Wrapper option: where reports go (default `./pysaster-reports`, created if missing). |
| `--tools a,b` | Run only these tools: `bandit`, `secrets`, `opengrep`, `pip-audit`, `pysa`, `cyclonedx`. |
| `--fail-on low\|medium\|high` | Severity threshold for exit code 1 (default `medium`). |
| `--config PATH` | A `pysaster.toml`. The path is inside the container, so the file must be inside the scanned folder (e.g. `/src/ci/pysaster.toml`). |
| `--bandit-args "..."` | Extra arguments for one tool. Also `--secrets-args`, `--opengrep-args`, `--pip-audit-args`, `--pysa-args`, `--cyclonedx-args`. |

The wrappers only provide `build` and `scan`. Running one tool with raw arguments needs the container directly. The commands below use bash syntax (Linux, macOS, Git Bash); in PowerShell use `${PWD}` and one line per command. Podman works the same with `podman` in place of `docker`. In Git Bash, prefix them with `MSYS_NO_PATHCONV=1`.

```
docker run --rm --platform linux/amd64 -v "$PWD:/src:ro" -v "$PWD/pysaster-reports:/out" \
    pysaster:latest scan /src --tools bandit --bandit-args "-ll"
docker run --rm --platform linux/amd64 -v "$PWD:/src:ro" -v "$PWD/pysaster-reports:/out" \
    pysaster:latest bandit /src -- -ll
```

On Linux also add `--user "$(id -u):$(id -g)" --security-opt label=disable` for Docker, or `--userns=keep-id --security-opt label=disable` for Podman, as the wrappers do.

## Reports

Every scan prints a table and writes, to the report folder (`/out` in the container):

- `pysaster.sarif`: SARIF 2.1.0, one run per tool. Failed or skipped tools appear with no results and an invocation note.
- `pysaster.json`: pysaster's own format (`target`, `fail_on`, `tools`, `findings`).
- `pysaster.md`: summary plus findings tables grouped by severity.
- `raw/`: each tool's own output (and its stderr if the tool failed). The CycloneDX SBOMs are here, as `cyclonedx.json`.

`raw/` holds the tools' complete output, which can include source snippets (and detected secrets). Treat the report folder as sensitive and do not commit it.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | No finding at or above `--fail-on`, and no tool failed. |
| 1 | At least one finding at or above `--fail-on`. |
| 2 | Usage or config error, or a tool failed (crash, timeout, bad arguments). Tool failure wins: if a tool failed and findings also meet the threshold, the exit code is 2. |

A failed tool is reported and the remaining tools still run. A skipped tool (for example pip-audit or CycloneDX with no virtual environment or requirements file, or Pysa with no `.py` files) is not a failure.

## pysaster.toml

Looked up in the scanned folder (or the folder of a scanned file), or given with `--config`. Priority: command-line flags, then the file, then defaults. Every key is optional; unknown keys are errors.

```toml
[suite]
tools = ["bandit", "secrets", "opengrep", "pip-audit", "pysa", "cyclonedx"]  # default: all
fail_on = "medium"             # low | medium | high
exclude = ["tests", "*.min.py", "docs/generated"]  # fnmatch on a name or a relative path; no trailing slash
timeout_minutes = 10           # per tool; a timeout counts as a tool failure

[bandit]                       # same table for: secrets, opengrep, pip-audit, pysa, cyclonedx
enabled = true
args = ["-ll"]                 # a --<tool>-args flag replaces this
timeout_minutes = 20           # overrides [suite] for this tool

[severity]                     # low | medium | high
secrets = "medium"             # a tool name: all findings of that tool
B404 = "low"                   # an exact, case-sensitive rule id; wins over a tool name
```

Default severities: detect-secrets, pip-audit and Pysa are HIGH; Opengrep ERROR/WARNING/INFO map to HIGH/MEDIUM/LOW; Bandit keeps its own. Any other value a tool reports becomes MEDIUM. `--tools` overrides `enabled = false`. In the single-tool form the raw arguments replace that tool's `args`; `exclude` and `[severity]` still apply.

## Tool notes

- **pip-audit and CycloneDX** need to know which packages the project uses. They get that in one of two ways:
  - **From the project's own virtual environment**, if the scanned folder has a `.venv` or `venv` (Windows, Linux or macOS) with packages in it. pysaster only reads the package metadata: it installs nothing and never runs anything from that environment. You get the versions you really have, including Windows-only and private packages, and also any development tools installed there. Requirements files are not read in this case, so keep the environment up to date.
  - **By installing**, if there is no such environment. Every `requirements*.txt` and the `pyproject.toml` in the project root are resolved separately inside the container, on Linux with Python 3.12. This needs network access and can run build code from the project and its dependencies. A package that cannot be installed there (for example a Windows-only one) makes the tool fail, and the exit code is 2.
  - The tool's note says which source was used, e.g. `55 components in .venv`. To ignore the environment and install instead, add it to `exclude`: `exclude = [".venv"]`.
- **pip-audit** always needs network access for the vulnerability data. Packages that are not on PyPI cannot be checked. Repeated advisories are removed per (id, package) within one input.
- **CycloneDX** writes SBOMs in CycloneDX 1.6 JSON, including indirect dependencies.
  - It reports no findings, so it never causes exit code 1. The component count is in the tool's note.
  - With several requirements files the SBOMs are `cyclonedx-1.json`, `cyclonedx-2.json` and so on, in the order shown in the note.
  - A `pyproject.toml` that only configures tools (no `[project]` or `[build-system]` table) is not installed.
  - `--cyclonedx-args` go to `cyclonedx-py environment`, e.g. `--cyclonedx-args "--sv 1.5"`. Keep the output as JSON on stdout (no `--of XML` or `-o`).
- **detect-secrets** scans all files, not just git-tracked ones (the working copy has no git history).
- **Pysa** uses the models bundled with pyre-check; pysaster always writes its own `.pyre_configuration` and `pyrefly.toml` into the working copy (replacing any in your project) and analyzes unannotated functions too. Limits:
  - The bundled models cover web-framework sources (Django, Flask, FastAPI and others) and standard sinks such as `subprocess`, `eval` and `exec`. The image does not install the scanned project's dependencies, so flows through framework code can be missed when the framework is not importable.
  - `input()`, `sys.argv` and environment variables other than the web-framework ones are not sources in the bundled models, so code such as `os.system(input())` or `os.system(sys.argv[1])` is not reported. `os.system`, `subprocess` and `eval` are sinks; a flow is reported only when the data comes from a known source such as a web framework request or `wsgiref.handlers.read_environ()`.
  - Custom models are not supported.
- **Opengrep** uses the community Python rules from `opengrep/opengrep-rules` (pinned commit). Their license is LGPL 2.1 plus the Commons Clause, so pysaster with these rules must not be sold or offered as a paid service.

## Platform notes

- **ARM hosts** (Apple silicon, ARM Linux) run the `linux/amd64` image under emulation, which is slower. Docker Desktop and Podman machine provide it on macOS. On ARM Linux install QEMU user-mode emulation (for example the `qemu-user-static` package) so `--platform linux/amd64` works.
- **Linux:** the wrappers add `--security-opt label=disable` (so SELinux does not relabel your files), plus `--userns=keep-id` for rootless Podman or `--user UID:GID` for Docker, so reports are owned by you. macOS and Windows get no extra flags.
- **Windows execution policy:** if scripts are blocked, run `powershell -ExecutionPolicy Bypass -File scripts\pysaster.ps1 scan .` or `Unblock-File scripts\pysaster.ps1`.
- **Windows PowerShell 5.1** strips literal double quotes inside option values. Use single quotes inside: `--bandit-args "-x 'a b'"`. PowerShell 7.3 and later pass them correctly.
- Paths containing `:` (Linux/macOS) do not work, because they conflict with the `-v` mount syntax.
- A single file that is a symlink pointing outside its folder will not resolve inside the container.
- Running `pysaster.sh` through a symlink located outside the repository breaks `build` (it finds the repository from the script's own location).

## Development

```
docker build --platform linux/amd64 --target test .
```

This builds the image and runs the unit tests plus an integration scan of `tests/fixtures/vulnerable_app` (needs network). A normal build does not run it when BuildKit or Buildah is used; the legacy builder (`DOCKER_BUILDKIT=0`) would. Scanning this repository itself reports the intentionally vulnerable fixture and the test code.
