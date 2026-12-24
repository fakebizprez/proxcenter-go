#!/bin/sh
# Installs and builds the reference Node app in legacy/frontend with Bun.
# Bun installs packages and runs scripts. The app itself still runs on Node.
set -eu
cd "$(dirname "$0")/../legacy/frontend"

# The app's postinstall script calls npm, so its two steps run here instead.
bun install --frozen-lockfile --ignore-scripts
node scripts/ssh2-pqc/apply.mjs
bun run build:icons

# Prisma needs a URL to read its settings. It does not connect.
DATABASE_URL="${DATABASE_URL:-postgresql://postgres@127.0.0.1:1/none}" bunx --no-install prisma generate

NEXT_TELEMETRY_DISABLED=1 NODE_ENV=production bunx --no-install next build
