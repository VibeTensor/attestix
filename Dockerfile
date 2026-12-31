# Pinned by SHA digest to satisfy OpenSSF Scorecard's Pinned-Dependencies check
# (PinnedDependenciesID: containerImage not pinned by hash).
# Digest source: Scorecard's recommended SHA for python:3.12-slim, verified
# pullable via `docker manifest inspect python@sha256:090ba77e...` on
# 2026-05-28. Dependabot's docker ecosystem (configured in .github/
# dependabot.yml) refreshes the digest when a newer python:3.12-slim is
# published. See .github/scorecard-pinned-deps.md for the coverage matrix.
# Stage 1: the attestix-core wheel (Rust) from this checkout, so the image does
# not wait for PyPI and matches the source it ships. Official maturin image
# (manylinux2014, Rust 1.100.1), pinned by digest like the base image below.
FROM ghcr.io/pyo3/maturin:v1.17.3@sha256:dad778e86dbe868abc7664845049f20f1be6f1e4517ed6f104222b5dcd0ac4c5 AS core
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY attestix-core attestix-core
COPY attestix-anchor attestix-anchor
COPY crates crates
COPY rust rust
RUN maturin build --release --locked -m crates/attestix-py/Cargo.toml -o /wheels

FROM python:3.12-slim@sha256:090ba77e2958f6af52a5341f788b50b032dd4ca28377d2893dcf1ecbdfdfe203

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    && rm -rf /var/lib/apt/lists/*

# Copy dependency files first for layer caching
COPY requirements-runtime.txt ./

# Install Python dependencies
# Hash-pinned lockfile (pip-compile --generate-hashes of pyproject.toml
# [api,blockchain,sbom]) so OpenSSF Scorecard Pinned-Dependencies passes.
RUN pip install --no-cache-dir --require-hashes -r requirements-runtime.txt

# The native core built in stage 1 (one abi3 wheel; the lockfile leaves it out).
COPY --from=core /wheels /tmp/wheels
RUN pip install --no-cache-dir --no-deps /tmp/wheels/attestix_core-*.whl && rm -rf /tmp/wheels

# Copy application code
COPY . .

# The source copy is not pip-installed, so add the `attestix` command by hand.
# ponytail: a wrapper instead of `pip install .`, which would need unpinned build
# dependencies; switch once the image installs the hash-pinned wheel.
ENV PYTHONPATH=/app
RUN printf '#!/bin/sh\nexec python -m attestix.cli "$@"\n' > /usr/local/bin/attestix \
    && chmod 0755 /usr/local/bin/attestix

# Cloud Run default port
ENV PORT=8080
EXPOSE 8080

# Drop root: run as a dedicated unprivileged user (UID 10001, primary group root
# so the image stays compatible with arbitrary-UID platforms like OpenShift).
# Fixes trivy DS002 + semgrep dockerfile.security.missing-user.missing-user (#71).
# Keys and records live in /data; mount a volume there to keep them. The user has
# no home directory, so the default ~/.attestix cannot be created.
ENV ATTESTIX_DATA_DIR=/data
RUN useradd -r -u 10001 -g root attestix \
    && mkdir -m 0770 /data \
    && chown -R attestix:root /app /data
USER attestix
VOLUME /data

# Liveness probe via stdlib urllib (no curl in the slim base image, no new deps).
HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0) if urllib.request.urlopen('http://localhost:8080/health').status == 200 else sys.exit(1)" || exit 1

# Run the API server
CMD ["uvicorn", "attestix.api.main:app", "--host", "0.0.0.0", "--port", "8080"]
