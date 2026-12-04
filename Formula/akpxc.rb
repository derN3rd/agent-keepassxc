class Akpxc < Formula
  desc "Let AI agents use KeePassXC secrets without seeing them"
  homepage "https://github.com/derN3rd/agent-keepassxc"
  version "0.4.0"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/derN3rd/agent-keepassxc/releases/download/v0.4.0/akpxc-0.4.0-darwin-arm64.tar.gz"
      sha256 "0605c31e9d6099aa6acb1b27e5cf7071070fe46cf6e0ef3c73e1819583800ae2"
    else
      url "https://github.com/derN3rd/agent-keepassxc/releases/download/v0.4.0/akpxc-0.4.0-darwin-amd64.tar.gz"
      sha256 "c68fedd08fda9b3a7e62ed4e95a7ca1ac31260cd7b494c6d1052a7f5eeb49340"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/derN3rd/agent-keepassxc/releases/download/v0.4.0/akpxc-0.4.0-linux-arm64.tar.gz"
      sha256 "f9fabbda312f01f767faef468bf83481ba35cf3e7e99335798b603c6a0557e4a"
    else
      url "https://github.com/derN3rd/agent-keepassxc/releases/download/v0.4.0/akpxc-0.4.0-linux-amd64.tar.gz"
      sha256 "fbb640a92b46879742fd71c846dd34b91e3841544128e1d356ff8c1efbc038c5"
    end
  end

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
      Before `brew uninstall akpxc`:
        akpxc setup service uninstall
    EOS
  end

  test do
    assert_match "akpxc", shell_output("#{bin}/akpxc version")
  end
end
