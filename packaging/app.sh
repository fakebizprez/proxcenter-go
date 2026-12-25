#!/bin/sh
# Builds the desktop app and its disk image in desktop/build. docs/install.md
# says how to sign it and how to publish updates. Flags go to "mygo build".
set -eu
cd "$(dirname "$0")/.."
mkdir -p desktop/resources
cp LICENSE desktop/resources/LICENSE.txt
go run ./packaging/notices ./desktop > desktop/resources/NOTICES.txt
version=$(go list -m -f '{{.Version}}' github.com/egoist/mygo)
cd desktop
exec go run "github.com/egoist/mygo/cmd/mygo@$version" build "$@"
