# Pinned Debian trixie-slim base (ships OpenSSL 3.5+ with native ML-KEM / ML-DSA)
# Compatible with --read-only root filesystem and runs as non-root (UID 10001).
FROM python:3.12-slim-trixie AS builder

WORKDIR /src
COPY pyproject.toml README.md ./
COPY qwrap ./qwrap
COPY rules ./rules
COPY schemas ./schemas
COPY templates ./templates

RUN pip install --no-cache-dir --prefix=/install .

FROM python:3.12-slim-trixie

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    NO_COLOR=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends openssl ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -u 10001 -r -s /usr/sbin/nologin qwrap

COPY --from=builder /install /usr/local

USER 10001
WORKDIR /workspace
ENTRYPOINT ["qwrap"]
CMD ["--help"]
