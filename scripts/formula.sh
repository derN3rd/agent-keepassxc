#!/usr/bin/env bash
# Print the Homebrew formula: formula.sh VERSION BASE_URL DIST_DIR
# BASE_URL is where the tarballs live (a GitHub release URL or file://…);
# DIST_DIR holds the tarballs from build-release.sh (for the checksums).
# `formula.sh head` prints a HEAD-only formula (before the first release).
set -euo pipefail
version=${1:?usage: formula.sh VERSION BASE_URL DIST_DIR | formula.sh head}
stable=""
if [ "$version" != head ]; then
	base=${2:?usage: formula.sh VERSION BASE_URL DIST_DIR}
	dist=${3:?usage: formula.sh VERSION BASE_URL DIST_DIR}
	sha() { shasum -a 256 "$dist/akpxc-$version-darwin-$1.tar.gz" | cut -d' ' -f1; }
	stable="  version \"$version\"
  license \"MIT\"

  if Hardware::CPU.arm?
    url \"$base/akpxc-$version-darwin-arm64.tar.gz\"
    sha256 \"$(sha arm64)\"
  else
    url \"$base/akpxc-$version-darwin-amd64.tar.gz\"
    sha256 \"$(sha amd64)\"
  end
"
else
	stable="  license \"MIT\"
"
fi
cat <<RUBY
class Akpxc < Formula
  desc "Let AI agents use KeePassXC secrets without seeing them"
  homepage "https://github.com/derN3rd/agent-keepassxc"
$stable
  head do
    url "https://github.com/derN3rd/agent-keepassxc.git", branch: "master"
    depends_on "go" => :build
  end

  depends_on :macos

  def install
    if build.head?
      system "go", "build", *std_go_args(ldflags: "-s -w -X main.version=HEAD"), "./cmd/akpxc"
    else
      bin.install "akpxc"
    end
  end

  def caveats
    <<~EOS
      Finish setup (KeePassXC 2.8+ running, browser integration on):
        akpxc setup
      After \`brew upgrade akpxc\`, restart the daemon:
        akpxc setup service install
      Before \`brew uninstall akpxc\`:
        akpxc setup service uninstall
    EOS
  end

  test do
    assert_match "akpxc", shell_output("#{bin}/akpxc version")
  end
end
RUBY
