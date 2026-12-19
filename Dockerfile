# Stages: base -> test (Phase 5) -> final. Build with --platform linux/amd64.

# python:3.12-slim-bookworm, linux/amd64 manifest digest (resolved from Docker Hub 2026-12-14)
FROM --platform=linux/amd64 python:3.12-slim-bookworm@sha256:1475c4f5b6bcb7d35e57661d6f5d7429ec4041275633c15f2b49350ac898276d AS base

ARG PIP_VERSION=26.3.1
ARG PIPX_VERSION=1.21.5
ARG BANDIT_VERSION=1.9.4
ARG DETECT_SECRETS_VERSION=1.5.0
ARG PIP_AUDIT_VERSION=2.10.1
ARG CYCLONEDX_BOM_VERSION=9.0.2
ARG PYRE_CHECK_VERSION=0.10.0
ARG PYREFLY_VERSION=1.5.3
ARG OPENGREP_VERSION=v2.1.0
ARG OPENGREP_SHA256=d6a68a84c01a3d8ee933f60847decf1b4d0fd7791a26833b32b95922baf28974
ARG OPENGREP_RULES_COMMIT=f1d2b562b414783763fd02a6ed2736eaed622efa

ENV DEBIAN_FRONTEND=noninteractive \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIPX_HOME=/opt/pipx \
    PIPX_BIN_DIR=/usr/local/bin

RUN apt-get update \
 && apt-get install -y --no-install-recommends git curl ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# Upgrade the base image's pip (25.0.1 has known advisories), then each scanner in its own
# pipx environment under /opt/pipx/venvs, binaries linked into /usr/local/bin.
RUN pip install "pip==${PIP_VERSION}" \
 && pip install "pipx==${PIPX_VERSION}" \
 && pipx install "bandit==${BANDIT_VERSION}" \
 && pipx install "detect-secrets==${DETECT_SECRETS_VERSION}" \
 && pipx install "pip-audit==${PIP_AUDIT_VERSION}" \
 && pipx install "cyclonedx-bom==${CYCLONEDX_BOM_VERSION}" \
 && pipx install --preinstall "pyrefly==${PYREFLY_VERSION}" "pyre-check==${PYRE_CHECK_VERSION}"

# Opengrep release binary (linux x86_64), verified by sha256.
RUN curl -fsSL -o /usr/local/bin/opengrep \
      "https://github.com/opengrep/opengrep/releases/download/${OPENGREP_VERSION}/opengrep_linux_x86" \
 && echo "${OPENGREP_SHA256}  /usr/local/bin/opengrep" | sha256sum -c - \
 && chmod 755 /usr/local/bin/opengrep

# Opengrep community rules at a pinned commit; keep only the Python rules (and the LICENSE).
RUN git clone --quiet https://github.com/opengrep/opengrep-rules /tmp/opengrep-rules \
 && git -C /tmp/opengrep-rules checkout --quiet "${OPENGREP_RULES_COMMIT}" \
 && mkdir /rules \
 && cp -r /tmp/opengrep-rules/python/. /rules/ \
 && cp /tmp/opengrep-rules/LICENSE /rules/LICENSE \
 && rm -rf /tmp/opengrep-rules

# Non-root user; HOME=/tmp; everything installed above is readable/executable by any UID.
RUN useradd --system --uid 1000 --no-create-home scanner \
 && chmod -R a+rX /opt/pipx /rules
ENV HOME=/tmp \
    USER=scanner

# The pysaster package (standard library only).
COPY pyproject.toml README.md /build/
COPY src /build/src
RUN pip install /build && rm -rf /build

USER scanner
ENTRYPOINT ["pysaster"]

FROM base AS test
# Unit tests, then a scan of the vulnerable fixture. `docker build --target test .` fails if either fails.
# The integration test needs network access (pip-audit queries PyPI).
USER root
ARG PYTEST_VERSION=9.2.0
ENV PYTHONDONTWRITEBYTECODE=1
RUN pip install "pytest==${PYTEST_VERSION}" \
 && mkdir /out && chown scanner /out
COPY tests /app/tests
WORKDIR /app
USER scanner
RUN python -m pytest -q -p no:cacheprovider tests/unit \
 && python -m pytest -q -p no:cacheprovider tests/integration

FROM base AS final
