# Anthropic API proxy for the worker: holds the real key, adds it to allowed
# requests, refuses everything else. The worker has no other egress.
FROM oven/bun:1-alpine
WORKDIR /app
COPY policy.ts proxy.ts ./
USER 65534:65534
EXPOSE 8080
CMD ["bun", "run", "proxy.ts"]
