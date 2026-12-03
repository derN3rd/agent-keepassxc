#!/usr/bin/env bash
# Build the release tarballs: build-release.sh VERSION OUTDIR
# Writes OUTDIR/akpxc-VERSION-{darwin,linux}-{arm64,amd64}.tar.gz (binary + LICENSE).
# Needs a Mac: the macOS approval prompt uses cgo (LocalAuthentication). Linux
# builds are static (no cgo): the prompt runs pkcheck.
set -euo pipefail
version=${1:?usage: build-release.sh VERSION OUTDIR}
out=${2:?usage: build-release.sh VERSION OUTDIR}
cd "$(dirname "$0")/.."
mkdir -p "$out"
for target in darwin/arm64 darwin/amd64 linux/arm64 linux/amd64; do
	os=${target%/*} arch=${target#*/}
	cgo=0
	[ "$os" = darwin ] && cgo=1
	dir=$(mktemp -d)
	CGO_ENABLED=$cgo GOOS=$os GOARCH=$arch go build -trimpath \
		-ldflags "-s -w -X main.version=$version" -o "$dir/akpxc" ./cmd/akpxc
	command cp -f LICENSE "$dir/"
	tar -czf "$out/akpxc-$version-$os-$arch.tar.gz" -C "$dir" akpxc LICENSE
	rm -rf "$dir"
done
