# White-label multi-stage Dockerfile for TQR Core v2.3.0 (Pure-safe Rust stdio worker + Python OS server).
FROM rust:slim AS tqr_rust_builder

WORKDIR /build/rust
COPY rust/tqr_core_rs/Cargo.toml rust/tqr_core_rs/Cargo.lock ./
COPY rust/tqr_core_rs/src ./src
RUN cargo build --release

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    TQR_RUST_BIN_PATH=/usr/local/bin/tqr-core-rs \
    XDG_CONFIG_HOME=/var/lib/tqr/config \
    XDG_DATA_HOME=/var/lib/tqr/data \
    XDG_STATE_HOME=/var/lib/tqr/state \
    XDG_CACHE_HOME=/var/lib/tqr/cache

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    git \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

RUN mkdir -p /var/lib/tqr/config /var/lib/tqr/data /var/lib/tqr/state /var/lib/tqr/cache
COPY --from=tqr_rust_builder /build/rust/target/release/tqr-core-rs /usr/local/bin/tqr-core-rs

COPY pyproject.toml README.md LICENSE NOTICE ./
COPY src ./src
COPY infrastructure ./infrastructure
RUN pip install --no-cache-dir ".[server,schema,toml-write]"

RUN groupadd -r tqr && useradd -r -g tqr -m -d /home/tqr tqr && \
    chown -R tqr:tqr /app /var/lib/tqr /home/tqr

USER tqr

EXPOSE 8010

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD ["curl", "-fsS", "http://127.0.0.1:8010/health"]

CMD ["uvicorn", "tqr.server.app:create_app", "--factory", "--host", "127.0.0.1", "--port", "8010"]
