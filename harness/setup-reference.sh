#!/bin/sh
# Builds the original Node app, with every route, in .reference. The harness
# records from it. legacy/ shrinks as routes move to Go, and this copy does not.
set -eu
cd "$(dirname "$0")/.."
commit=20c2a3f3 # the last one before a route left legacy/
[ -e .reference ] && { echo ".reference is already there. Delete it to build it again." >&2; exit 1; }
mkdir -p .reference/harness
git archive "$commit" legacy | tar -x -C .reference
cp harness/setup-legacy.sh .reference/harness/
.reference/harness/setup-legacy.sh
