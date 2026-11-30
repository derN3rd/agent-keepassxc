#!/usr/bin/env bash
# Install the current checkout through a local Homebrew tap (akpxc/local),
# without GitHub: builds the release tarballs locally and points the formula
# at them with file:// URLs. Re-run to update.
set -euo pipefail
cd "$(dirname "$0")/.."
version="0.0.0-local.$(git rev-parse --short HEAD)"
dist="$HOME/Library/Caches/akpxc-local/$version"
scripts/build-release.sh "$version" "$dist"
tap="akpxc/local"
tapdir="$(brew --repository)/Library/Taps/akpxc/homebrew-local"
[ -d "$tapdir" ] || brew tap-new --no-git "$tap" >/dev/null
mkdir -p "$tapdir/Formula"
scripts/formula.sh "$version" "file://$dist" "$dist" >"$tapdir/Formula/akpxc.rb"
if brew list --formula "$tap/akpxc" >/dev/null 2>&1; then
	brew reinstall "$tap/akpxc"
else
	brew install "$tap/akpxc"
fi
echo "installed $(akpxc version) via $tap; finish with: akpxc setup"
