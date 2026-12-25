# syntax=docker/dockerfile:1

# ---- Production dependencies (build tools for native modules such as argon2) ----
FROM node:22-bookworm-slim AS deps
WORKDIR /app
RUN apt-get update \
  && apt-get install -y --no-install-recommends python3 make g++ \
  && rm -rf /var/lib/apt/lists/*
COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force

# ---- Minimal runtime image ----
FROM node:22-bookworm-slim AS runtime
ENV NODE_ENV=production
WORKDIR /app

COPY --from=deps --chown=node:node /app/node_modules ./node_modules
COPY --chown=node:node package.json package-lock.json ./
COPY --chown=node:node src ./src
COPY --chown=node:node migrations ./migrations
COPY --chown=node:node scripts ./scripts

RUN mkdir -p /app/data/keys /app/data/checkpoints && chown -R node:node /app/data
USER node

EXPOSE 3000 4001
VOLUME ["/app/data"]

# Migrations are idempotent; the Billing service overrides CMD with the billing-server entrypoint.
CMD ["sh", "-c", "node src/db/migrate.js && exec node src/server.js"]
