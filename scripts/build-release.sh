#!/usr/bin/env bash
# Build the release files: build-release.sh VERSION OUTDIR
# Writes to OUTDIR:
#   akpxc-VERSION-{darwin,linux}-{arm64,amd64}.tar.gz  binary + LICENSE
#   akpxc_VERSION_{arm64,amd64}.deb, akpxc-VERSION-1.{aarch64,x86_64}.rpm
#   checksums.txt                                       SHA-256 of all of them
# Needs a Mac: the macOS approval prompt uses cgo (LocalAuthentication). Linux
# builds are static (no cgo): the prompt runs pkcheck.
set -euo pipefail
version=${1:?usage: build-release.sh VERSION OUTDIR}
out=${2:?usage: build-release.sh VERSION OUTDIR}
nfpm=github.com/goreleaser/nfpm/v2/cmd/nfpm@v2.49.0
cd "$(dirname "$0")/.."
mkdir -p "$out"

# packages ARCH DIR: the .deb and .rpm for the Linux binary in DIR.
packages() {
	cat >"$2/nfpm.yaml" <<YAML
name: akpxc
arch: $1
version: $version
maintainer: dern3rd <7534045+derN3rd@users.noreply.github.com>
description: Let AI agents use KeePassXC secrets without seeing them
homepage: https://github.com/derN3rd/agent-keepassxc
license: MIT
section: utils
recommends: [polkitd | policykit-1]
overrides:
  rpm:
    recommends: [polkit]
contents:
  - src: $2/akpxc
    dst: /usr/bin/akpxc
    file_info: {mode: 0755}
  - src: $2/LICENSE
    dst: /usr/share/doc/akpxc/LICENSE
    file_info: {mode: 0644}
YAML
	for p in deb rpm; do
		go run "$nfpm" package -f "$2/nfpm.yaml" -p "$p" -t "$out/" >/dev/null
	done
}

for target in darwin/arm64 darwin/amd64 linux/arm64 linux/amd64; do
	os=${target%/*} arch=${target#*/}
	cgo=0
	[ "$os" = darwin ] && cgo=1
	dir=$(mktemp -d)
	CGO_ENABLED=$cgo GOOS=$os GOARCH=$arch go build -trimpath \
		-ldflags "-s -w -X main.version=$version" -o "$dir/akpxc" ./cmd/akpxc
	command cp -f LICENSE "$dir/"
	tar -czf "$out/akpxc-$version-$os-$arch.tar.gz" -C "$dir" akpxc LICENSE
	if [ "$os" = linux ]; then
		packages "$arch" "$dir"
	fi
	rm -rf "$dir"
done
(cd "$out" && shasum -a 256 -- *.tar.gz *.deb *.rpm >checksums.txt)
