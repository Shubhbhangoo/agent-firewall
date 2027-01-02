# syntax=docker/dockerfile:1
FROM python:3.12-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /build
COPY pyproject.toml README.md CHANGELOG.md SECURITY.md MANIFEST.in ./
COPY firewall ./firewall
COPY docs ./docs
COPY examples ./examples

RUN pip install --upgrade pip && \
    pip wheel --no-deps -w /wheels .

FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN groupadd --system --gid 10001 firewall && \
    useradd --system --uid 10001 --gid firewall --home /app --shell /usr/sbin/nologin firewall

WORKDIR /app
COPY --from=builder /wheels /wheels
COPY pyproject.toml README.md ./
RUN set -- /wheels/*.whl && pip install "${1}[postgres]" && rm -rf /wheels && \
    mkdir -p /data && chown -R firewall:firewall /app /data

USER firewall

EXPOSE 8440 8441

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8440/health', timeout=3)"

CMD ["firewall", "gateway", "start", "--host", "0.0.0.0", "--port", "8440"]
