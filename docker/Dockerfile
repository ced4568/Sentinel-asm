# Pinned by digest; bump deliberately.
FROM ghcr.io/astral-sh/uv:0.13.6@sha256:af22a52f5eafef3d78e551599d405c02df61919d18028f0cea8eda93bc9986d0 AS uv

FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    PATH="/app/.venv/bin:$PATH"

WORKDIR /app

# Install exactly the locked runtime dependencies, then the project.
COPY --from=uv /uv /usr/local/bin/uv
COPY pyproject.toml uv.lock README.md build-constraints.txt ./
COPY src/ src/
# Locked runtime deps (hash-checked), then the project built as a wheel with a
# hash-pinned build backend, installed without resolving anything else.
RUN uv sync --locked --no-dev --no-install-project \
    && uv build --wheel --no-cache --out-dir /tmp/dist \
         --build-constraints build-constraints.txt --require-hashes \
    && uv pip install --python /app/.venv/bin/python --no-deps /tmp/dist/*.whl \
    && rm -rf /tmp/dist /usr/local/bin/uv build-constraints.txt

COPY config/config.example.yaml config/config.example.yaml
COPY config/logging.yaml config/logging.yaml

# Unprivileged runtime user; reports/ is the only writable path it needs.
RUN useradd --system --uid 10001 --home-dir /app --shell /usr/sbin/nologin sentinel \
    && mkdir -p /app/reports && chown sentinel:sentinel /app/reports
USER 10001:10001

ENTRYPOINT ["sentinel"]
CMD ["scan"]
