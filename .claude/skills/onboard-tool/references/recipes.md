# Recipes

Contents: [Installing](#installing) (Python, release binary, npm, apt) and [Getting results out](#getting-results-out) (file only, stderr, plain text, SARIF, unclear exit codes, setup steps).

## Installing

### Python package

Add an `ARG` and a line to the existing pipx `RUN`:

```dockerfile
ARG TOOL_VERSION=1.2.3
 && pipx install "tool==${TOOL_VERSION}" \
```

Use `pipx install --preinstall "dep==${DEP_VERSION}"` if an unpinned dependency also needs a fixed version, as pyre-check does with pyrefly.

### Release binary

Use the linux x86_64 file from the project's own release page. Get the SHA-256 from the release's published checksum file, and compute it from the download as well; they must match.

```dockerfile
ARG TOOL_VERSION=1.2.3
ARG TOOL_SHA256=...
RUN curl -fsSL -o /tmp/tool.tar.gz "https://github.com/org/tool/releases/download/v${TOOL_VERSION}/tool_linux_x64.tar.gz" \
 && echo "${TOOL_SHA256}  /tmp/tool.tar.gz" | sha256sum -c - \
 && tar -xzf /tmp/tool.tar.gz -C /usr/local/bin tool \
 && chmod 755 /usr/local/bin/tool \
 && rm /tmp/tool.tar.gz
```

Check that it runs: a binary built for a newer glibc than Debian 12 has fails with `GLIBC_x.yz not found`. Prefer a static or musl build in that case.

### npm package

This needs Node in the image, so confirm the size with the user first, and check whether the project also publishes a standalone binary. Otherwise take Node from a digest-pinned official image with `COPY --from=`, and install from a committed lock file with `npm ci --ignore-scripts`, because a pinned version alone leaves its dependencies floating.

### apt package

Simplest, but Debian's version is often old. Add it to the existing `apt-get install` line and state the version you got; the repository does not keep old versions, so an exact pin breaks later builds.

### Rules and data files

Pin them to a commit or checksum, as `OPENGREP_RULES_COMMIT` does, and put them in a folder that any user can read (`chmod -R a+rX`). A tool that downloads its rules during the scan gives different results from day to day and fails offline; prefer bundling.

## Getting results out

### The tool only writes a file

If the tool accepts `-` for stdout, use that. Otherwise write to a temporary file and print it, keeping the tool's exit code. Do not use `/dev/stdout` as the file name: gitleaks, for example, writes nothing there when the container runs as root, although it works for other users.

```python
SCRIPT = """out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
work=$1; shift
tool --report "$out/report.json" "$@" "$work" >&2
code=$?
[ -f "$out/report.json" ] && cat "$out/report.json"
exit $code
"""
# commands(): ["sh", "-c", SCRIPT, NAME, work, *args]
```

Sending the tool's own chatter to stderr keeps stdout parseable.

### Problems are only reported on stderr

`errors()` and `parse()` see stdout only. If the tool mentions unparsable files just on stderr, copy stderr to stdout, and keep it on stderr as well so that failure messages still work:

```python
SCRIPT = """err=$(mktemp)
trap 'rm -f "$err"' EXIT
work=$1; shift
tool "$@" "$work" 2>"$err"
code=$?
cat "$err"
cat "$err" >&2
exit $code
"""
```

Have `parse` skip exactly those lines and `errors` count them. This suits plain-text tools; for JSON, look for an errors field in the output first.

### Plain text only

Match every line with one strict pattern and raise on a line that does not match. Skipping unknown lines would hide findings when a new version changes its format.

```python
LINE = re.compile(r"(?P<file>.+?):(?P<line>\d+): (?P<message>.+)")

def parse(raw, label=""):
    findings = []
    for text in raw.splitlines():
        m = LINE.fullmatch(text)
        if not m:
            raise ValueError(f"unexpected output: {text[:80]}")
        ...
```

If there are no rule IDs, use a stable one derived from the kind of finding, not from the message, because `[severity]` in `pysaster.toml` overrides by rule ID.

### SARIF output

Read `runs[].results[]`: `ruleId`, `message.text`, `locations[0].physicalLocation` (`artifactLocation.uri`, `region.startLine`). A missing `level` means `warning`, unless the rule's `defaultConfiguration` says otherwise. URIs may be percent-encoded or start with `file://`; decode them to plain paths. Prefer the tool's native JSON if it carries more detail.

### Exit codes do not separate findings from errors

Look for an option that sets the exit code for findings. Gitleaks uses 1 for both, and `--exit-code 10` gives findings a code of their own. If there is none, accept the shared code in `OK_CODES` and rely on `parse` raising when the output is empty or malformed. Test that case explicitly: empty output with an error on stderr must end as `failed`.

### Setup before the scan

If the tool needs a config file, write it into the working copy from `commands()`, as `pysa.py` does. Decide whether a config file in the scanned project may change the results: a project could use it to switch checks off, so say in the README which one applies.
