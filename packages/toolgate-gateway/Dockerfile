# Build context: repo root (see infra/docker-compose.yml)
FROM python:3.12-slim AS build
# git: uv fetches toolgate-idp from the pinned insurer-stack tag.
RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/*
COPY --from=ghcr.io/astral-sh/uv:0.13 /uv /usr/local/bin/uv
WORKDIR /app
ENV UV_LINK_MODE=copy UV_COMPILE_BYTECODE=1
COPY pyproject.toml uv.lock ./
COPY packages/toolgate-pin ./packages/toolgate-pin
COPY packages/toolgate-gateway ./packages/toolgate-gateway
RUN uv sync --package toolgate-gateway --frozen --no-dev

FROM python:3.12-slim
WORKDIR /app
ENV PATH="/app/.venv/bin:$PATH"
COPY --from=build /app /app
RUN useradd --system --no-create-home --uid 10001 toolgate
USER toolgate
EXPOSE 8200
CMD ["toolgate-gateway", "serve"]
