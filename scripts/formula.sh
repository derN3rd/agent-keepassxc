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
	sha() { shasum -a 256 "$dist/akpxc-$version-$1.tar.gz" | cut -d' ' -f1; }
	stable="  version \"$version\"
  license \"MIT\"
"
	for os in macos linux; do
		goos=$os
		[ $os = macos ] && goos=darwin
		stable="$stable
  on_$os do
    if Hardware::CPU.arm?
      url \"$base/akpxc-$version-$goos-arm64.tar.gz\"
      sha256 \"$(sha $goos-arm64)\"
    else
      url \"$base/akpxc-$version-$goos-amd64.tar.gz\"
      sha256 \"$(sha $goos-amd64)\"
    end
  end
"
	done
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
      On Linux, setup also prints the sudo command that installs the
      polkit policy for the approval prompt.
      After upgrading from 0.2.0 or older, restart the daemon once:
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
