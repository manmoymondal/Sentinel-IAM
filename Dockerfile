# syntax=docker/dockerfile:1

# ---- Build dependencies (includes toolchain for native modules such as argon2) ----
FROM node:22-bookworm-slim AS deps
WORKDIR /app
RUN apt-get update \
  && apt-get install -y --no-install-recommends python3 make g++ \
  && rm -rf /var/lib/apt/lists/*
COPY package.json package-lock.json ./
RUN npm ci

# ---- Compile TypeScript and drop dev dependencies ----
FROM node:22-bookworm-slim AS build
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY package.json package-lock.json tsconfig.json ./
COPY src ./src
RUN npm run build && npm prune --omit=dev

# ---- Minimal runtime image ----
FROM node:22-bookworm-slim AS runtime
ENV NODE_ENV=production
WORKDIR /app

COPY --from=build --chown=node:node /app/package.json /app/package-lock.json ./
COPY --from=build --chown=node:node /app/node_modules ./node_modules
COPY --from=build --chown=node:node /app/dist ./dist
COPY --chown=node:node migrations ./migrations
COPY --chown=node:node scripts ./scripts

RUN mkdir -p /app/data/keys /app/data/checkpoints && chown -R node:node /app/data
USER node

EXPOSE 3000 4001
VOLUME ["/app/data"]

# Migrations are idempotent; the Billing service overrides CMD with the billing-server entrypoint.
CMD ["sh", "-c", "node dist/db/migrate.js && exec node dist/server.js"]
