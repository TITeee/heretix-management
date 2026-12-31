# syntax=docker/dockerfile:1

# ─── Stage 1: Full install (for build) ───────────────────────────────────────
FROM node:22-alpine AS deps

RUN corepack enable && corepack prepare pnpm@10 --activate

WORKDIR /app

COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile

# ─── Stage 2: Build ──────────────────────────────────────────────────────────
FROM node:22-alpine AS builder

RUN corepack enable && corepack prepare pnpm@10 --activate

WORKDIR /app

COPY --from=deps /app/node_modules ./node_modules
COPY . .

RUN pnpm exec prisma generate
# The build's own cache is no use at run time and is 140 MB.
RUN pnpm exec next build && rm -rf .next/cache

# ─── Stage 3: Production dependencies ────────────────────────────────────────
FROM node:22-alpine AS prod-deps

RUN corepack enable && corepack prepare pnpm@10 --activate

WORKDIR /app

COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY prisma ./prisma
COPY prisma.config.ts ./prisma.config.ts
RUN pnpm install --frozen-lockfile --prod && pnpm exec prisma generate

# ─── Stage 4: Production runner ──────────────────────────────────────────────
FROM node:22-alpine AS runner

# npm, corepack and yarn come with the base image and are not used at run time. Their own
# dependencies were most of the image's known vulnerabilities.
RUN rm -rf /usr/local/lib/node_modules /opt/yarn-* \
    /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack \
    /usr/local/bin/yarn /usr/local/bin/yarnpkg

WORKDIR /app

ENV NODE_ENV=production

# Before the packages: a release changes the version in it, so that the layer below is
# built again and not taken from the cache with the packages of an earlier release.
COPY --chown=1001:1001 package.json ./package.json

# Fixes that Alpine has published since the base image was built.
RUN apk upgrade --no-cache

RUN addgroup --system --gid 1001 nodejs && \
    adduser  --system --uid 1001 nextjs && \
    chown nextjs:nodejs /app

# Owned by nextjs as they are copied: a chown -R of /app in a step of its own
# copies all of node_modules into another layer, which doubled the image.
COPY --from=prod-deps --chown=nextjs:nodejs /app/node_modules ./node_modules
COPY --chown=nextjs:nodejs pnpm-lock.yaml pnpm-workspace.yaml prisma.config.ts ./
COPY --chown=nextjs:nodejs prisma ./prisma

# Copy build output
COPY --from=builder --chown=nextjs:nodejs /app/.next ./.next
COPY --from=builder --chown=nextjs:nodejs /app/public ./public

COPY --chown=nextjs:nodejs --chmod=755 entrypoint.sh ./entrypoint.sh

USER nextjs

ENV PORT=3000
ENV HOSTNAME=0.0.0.0

EXPOSE 3000

ENTRYPOINT ["./entrypoint.sh"]
