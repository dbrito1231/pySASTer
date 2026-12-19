---
name: onboard-tool
description: Onboard any command-line tool (scanner, linter, SBOM or license tool, secret finder, or other CLI app) into pysaster so it runs in the container alongside Bandit, pip-audit, CycloneDX and the rest. Covers evaluating the tool, pinning it in the Dockerfile, writing the adapter, tests, README and end-to-end checks. Use this whenever the user wants to add, include, integrate, support, bundle or onboard a tool in pysaster, names a tool they want pysaster to run ("can pysaster also do gitleaks?", "add trivy"), or asks for a new kind of check that would need a new tool. Also use it to replace one tool with another.
---

# Onboard a tool into pysaster

Adds one CLI tool so that it behaves like the existing ones: `--tools <name>`, `--<name>-args`, its own subcommand, a `[<name>]` table in `pysaster.toml`, merged reports, and the shared exit codes.

Read `AGENTS.md` first for the commands and architecture, then `src/pysaster/tools/__init__.py` for the adapter interface. Read the existing adapter closest to the new tool before writing one.

Two habits of this project shape the whole process:

- **The user decides, you don't assume.** Anything that changes what users see or what code runs is asked before it is built.
- **Keep it small.** Most tools need one Dockerfile change and one adapter of 20 to 40 lines. Change the runner or reports only when the tool cannot work otherwise.

## 1. Evaluate the tool

Find the official source and the current release. Use the tool's own site, repository or package index, not memory: versions, flags and licenses change. Do not download binaries from mirrors.

Then run it by hand in a throwaway container, never on the host, because the container is where it has to work:

```
docker run --rm -it --platform linux/amd64 --entrypoint bash -v "$PWD/tests/fixtures/vulnerable_app:/src:ro" pysaster:latest
```

Observe rather than trust the documentation. Establish:

| Question | Why it matters |
|---|---|
| Does it take a folder of code and exit by itself? | pysaster runs tools unattended on a folder. Tools that need a live server, an account, credentials or prompts do not fit; say so instead of forcing them in. |
| What does it check, and does an existing tool already cover it? | Overlap means duplicate findings. The user should know before adding it. |
| Is there a linux/amd64 build, and what does it depend on? | The image is amd64 only. A new runtime such as Node or Java can add hundreds of MB. |
| What license does it have, and its rules or data? | Opengrep's rules already restrict selling pysaster. |
| Output on stdout: clean, with findings, and with nothing to scan? | These are often three different shapes. |
| What happens when one file of many cannot be parsed, and where is that reported? | Some tools mention it only on stderr, or drop every other finding. |
| Exit codes for: clean, findings, bad arguments, internal error? | `OK_CODES` must separate "found something" from "broke". Many tools use 1 for both. |
| Does it use the network, run code from the scanned project, or send anything out? | Users scan untrusted and private code. |
| Does it write into the scanned folder or its home folder? | Only `/tmp` and `/out` are writable, and the user ID is arbitrary. |

Save the real outputs: they become the test data.

## 2. Settle the open choices with the user

Report what you found in a few lines, then ask about what is genuinely open, with a recommendation for each. Usually some of:

- **Severity**, when the tool does not rate its findings (fixed low, medium or high), or how its scale maps to those three.
- **Reporting**, when the output is not findings. An inventory such as an SBOM belongs in a file plus a note ("5 components"), because listing items as findings would make `--fail-on low` fail every project.
- **Scope**, when the tool has modes that differ in speed, network use or whether they run project code.
- **Concerns** from step 1: a restrictive license, a large runtime, overlap, data leaving the machine.

Skip anything with one sensible answer; state it instead. Wait for the answers before building.

## 3. Install it in the Dockerfile

Pin an exact version with an `ARG` next to the others, and check that version for known vulnerabilities. Pick the recipe for the kind of tool from `references/recipes.md` (Python package, release binary, npm, apt).

Python tools always get their own pipx environment, so their dependencies cannot clash. Downloaded files are always checked against a SHA-256, because a version number alone does not prove what was downloaded.

## 4. Write the adapter

Create `src/pysaster/tools/<module>.py` and register it in `tools/__init__.py`. Registration supplies the command-line options and config table, so nothing else is needed for those.

```python
import json

from ..findings import FIXED_SEVERITY, Finding

NAME = "toolname"          # used in --tools, --toolname-args and [toolname]
OK_CODES = (0, 1)          # 1 = findings; anything else is a failure
SKIP_NOTICE = "no X files found"  # only if commands() can return []


def commands(work, args):
    return [("", ["toolname", "--format", "json", work, *args])]


def parse(raw, label=""):
    return [
        Finding(
            tool=NAME,
            rule_id=r["rule"],
            severity=FIXED_SEVERITY[NAME],
            file=r["path"],
            line=r.get("line"),
            message=r["message"],
        )
        for r in json.loads(raw)["results"]
    ]
```

What the runner expects:

- **Results on stdout.** If the tool only writes a file or prints plain text, see `references/recipes.md`.
- **`parse` raises `ValueError`, `KeyError` or `TypeError` on output it does not understand.** Those become a `failed` tool. Returning `[]` instead would show a broken tool as clean, the worst mistake a scanner can make. Other exception types would crash the whole scan.
- **Absolute paths under `work` are fine**; the runner makes them relative. Relative paths must be relative to `work`, without a leading `./`.
- **Messages are one line.** Never put a detected secret in a message; reports get shared. If the tool can redact secrets, turn that on, because its raw output is saved too.
- **A failed tool shows the last line of stderr** as its message. Turn colours off (`NO_COLOR=1` or a flag) and check that the line is readable.
- **`args` come last**, or just before a trailing path if the tool requires it, so the user's options can override defaults.
- **`commands` returns `[]`** when there is nothing to scan, which shows as `skipped`, not as clean.
- **No shell**, unless several steps are needed. Then pass values as positional parameters (`["sh", "-c", SCRIPT, NAME, value]`), never by building them into the script: file names come from untrusted projects.

Optional hooks, only when they apply: `errors(raw)` for files the tool could not parse (it only sees stdout; `references/recipes.md` covers tools that report them on stderr), `note(raw, label)` for text such as a count, `venv_commands(...)` for tools that need the project's installed packages.

If the tool has no severities of its own, add the agreed one to `FIXED_SEVERITY` in `findings.py`. If it has its own scale, map it there as `OPENGREP_SEVERITY` does.

## 5. Try it for real

Build the image under a trial tag (`docker build --platform linux/amd64 -t pysaster:trial .`), so the user's working `pysaster:latest` stays as it is, and run the tool through pysaster before writing tests, so that the tests record behaviour you have seen. Cover at least:

- a project with findings, and a clean one
- a project with one unparsable file among good ones: the findings must survive and the bad file must be mentioned, otherwise the report hides a gap
- a single `.py` file
- nothing to scan (skipped)
- broken input or bad arguments (must be `failed`, exit code 2, not clean)
- an arbitrary user and root: `docker run --user 12345:12345 ...` and `--user 0`; some tools behave differently
- no network: `--network none`
- a file name with a space in it
- extra arguments through `--<name>-args`

## 6. Add tests

- **Unit** (`tests/unit/test_tools.py`): `parse` against the real output saved in `tests/unit/data/`, `commands` including the skip case, and output that must raise. Trim large captures and remove anything machine-specific.
- **Lists**: the tool order in `tests/unit/test_config.py`.
- **Integration** (`tests/integration/test_fixture_scan.py`): an `EXPECTED` entry for a finding in the vulnerable sample app, or `INVENTORY` for tools without findings. If the sample app has nothing for this tool to find, add a small, commented, harmless example. Never add anything in a real credential format (such as `ghp_...`), even a made-up one: GitHub can block the push. Other tools scan the sample too, so check that their expected findings still hold.

## 7. Update the documentation

- `README.md`: the tool table, the `--tools` list, the `-args` list, both `pysaster.toml` lists, default severities, and a "Tool notes" entry covering network use, code execution, limits and license.
- `src/pysaster/config.py`: the two lists in the docstring.
- `AGENTS.md`: the tool list in the introduction, and anything a future maintainer could break unknowingly.

## 8. Verify

```
uv run ruff check .
docker build --platform linux/amd64 --target test -t pysaster:test .
scripts/pysaster.sh build
scripts/pysaster.sh scan tests/fixtures/vulnerable_app
```

Also:

- Confirm the other tools' finding counts did not change unexpectedly.
- Compare the image size before and after (`docker image ls`).
- For Python tools, run pip-audit on the packages added.
- Run `git grep -n -i --untracked <name>` and check the tool appears in: `Dockerfile`, `README.md`, `AGENTS.md`, `config.py`, `tools/__init__.py` and the three test files. A missing one is a missed step.

## 9. Hand over

Tell the user what the tool adds, how to use it, what it found in the sample app, and what it costs: scan time, image size, network use. List its limits and anything you did not test. Remove the trial images and folders you made. Leave the changes uncommitted and ask whether to commit and push.
