#!/usr/bin/env bash
# Build the macOS release tarballs: build-release.sh VERSION OUTDIR
# Writes OUTDIR/akpxc-VERSION-darwin-{arm64,amd64}.tar.gz (binary + LICENSE).
# Needs a Mac: the approval prompt uses cgo (LocalAuthentication).
set -euo pipefail
version=${1:?usage: build-release.sh VERSION OUTDIR}
out=${2:?usage: build-release.sh VERSION OUTDIR}
cd "$(dirname "$0")/.."
mkdir -p "$out"
for arch in arm64 amd64; do
	dir=$(mktemp -d)
	CGO_ENABLED=1 GOOS=darwin GOARCH=$arch go build -trimpath \
		-ldflags "-s -w -X main.version=$version" -o "$dir/akpxc" ./cmd/akpxc
	command cp -f LICENSE "$dir/"
	tar -czf "$out/akpxc-$version-darwin-$arch.tar.gz" -C "$dir" akpxc LICENSE
	rm -rf "$dir"
done
