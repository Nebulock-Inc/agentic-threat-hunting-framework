# Sandboxed worker for the ATHF automation loop.
# Build with `bun run sandbox:setup`, which pins CLAUDE_CODE_VERSION and
# builds from a `git archive` of tracked files only (no .env, no .venv).
FROM public.ecr.aws/docker/library/node:20-bookworm-slim

ARG CLAUDE_CODE_VERSION
RUN test -n "$CLAUDE_CODE_VERSION" || (echo "CLAUDE_CODE_VERSION build arg is required" >&2; exit 1)

RUN apt-get update \
 && apt-get install -y --no-install-recommends git python3 python3-venv ca-certificates \
 && rm -rf /var/lib/apt/lists/*

COPY --from=oven/bun:1 /usr/local/bin/bun /usr/local/bin/bun
ENV BUN_INSTALL=/opt/bun
ENV PATH=/opt/bun/bin:/opt/venv/bin:$PATH
RUN bun add -g "@anthropic-ai/claude-code@${CLAUDE_CODE_VERSION}" && claude --version

# Python deps are baked in: the worker has no package-index egress at run time.
# PYTHONPATH=/work makes the cloned source win over the baked-in copy.
COPY . /build
RUN python3 -m venv /opt/venv \
 && /opt/venv/bin/pip install --no-cache-dir "/build[dev]" \
 && rm -rf /build

COPY automation/worker/entrypoint.sh /usr/local/bin/athf-worker
RUN chmod 0755 /usr/local/bin/athf-worker

ENV PYTHONPATH=/work HOME=/home/agent
WORKDIR /work
ENTRYPOINT ["/usr/local/bin/athf-worker"]
