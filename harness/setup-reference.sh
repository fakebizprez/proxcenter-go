#!/bin/sh
# Builds the original Node app, with every route, in .reference. The harness
# records from it, and it shows how something used to work. The repository
# holds it only in its history.
# Bun installs packages and runs scripts. The app itself runs on Node.
set -eu
cd "$(dirname "$0")/.."
commit=20c2a3f3 # the last one before a route left legacy/
[ -e .reference ] && { echo ".reference is already there. Delete it to build it again." >&2; exit 1; }
mkdir .reference
git archive "$commit" legacy | tar -x -C .reference
cd .reference/legacy/frontend

# The app's postinstall script calls npm, so its two steps run here instead.
bun install --frozen-lockfile --ignore-scripts
node scripts/ssh2-pqc/apply.mjs
bun run build:icons

# Prisma needs a URL to read its settings. It does not connect.
DATABASE_URL="${DATABASE_URL:-postgresql://postgres@127.0.0.1:1/none}" bunx --no-install prisma generate

NEXT_TELEMETRY_DISABLED=1 NODE_ENV=production bunx --no-install next build
