class Akpxc < Formula
  desc "Let AI agents use KeePassXC secrets without seeing them"
  homepage "https://github.com/derN3rd/agent-keepassxc"
  version "0.3.0"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/derN3rd/agent-keepassxc/releases/download/v0.3.0/akpxc-0.3.0-darwin-arm64.tar.gz"
      sha256 "69d6efc2d2a12a3959bdb55b35d3449644121b6245bb9cf082b0fc99d713ee3e"
    else
      url "https://github.com/derN3rd/agent-keepassxc/releases/download/v0.3.0/akpxc-0.3.0-darwin-amd64.tar.gz"
      sha256 "bca26e8b538c4863c2552c63db454cb9f1e025fc14ca6771d9847bd2a3102649"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/derN3rd/agent-keepassxc/releases/download/v0.3.0/akpxc-0.3.0-linux-arm64.tar.gz"
      sha256 "0a16153bddeabd875c932214e3250e6d2f3f178309b883d1d94babba2be516de"
    else
      url "https://github.com/derN3rd/agent-keepassxc/releases/download/v0.3.0/akpxc-0.3.0-linux-amd64.tar.gz"
      sha256 "e09f17061b29e89ab737d83c67f4f73994f600c7a1fd6127633e87498eefb1f2"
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
