# syntax=docker/dockerfile:1.7
# Hardened Multi-Stage Non-Root Container for TrajectoryGate Commit Relay (v1.0.0 GA)
FROM python:3.12-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build
COPY pyproject.toml README.md LICENSE ./
COPY src ./src

RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --upgrade pip \
    && /opt/venv/bin/pip install .

FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH"

RUN groupadd --gid 10001 trajectorygate \
    && useradd --uid 10001 --gid 10001 --create-home --shell /sbin/nologin trajectorygate \
    && mkdir -p /data /config \
    && chown -R 10001:10001 /data /config

COPY --from=builder /opt/venv /opt/venv
COPY examples/enterprise_policy.json /config/enterprise_policy.json

USER 10001:10001
WORKDIR /data
EXPOSE 8787

HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8787/healthz', timeout=2).read()"

ENTRYPOINT ["trajectory-gap", "relay"]
CMD ["--host", "0.0.0.0", "--port", "8787", "--db", "/data/trajectorygate.db", "--policy", "/config/enterprise_policy.json", "--rbac"]
