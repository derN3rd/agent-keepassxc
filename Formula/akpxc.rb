class Akpxc < Formula
  desc "Let AI agents use KeePassXC secrets without seeing them"
  homepage "https://github.com/derN3rd/agent-keepassxc"
  version "0.1.0"
  license "MIT"

  if Hardware::CPU.arm?
    url "https://github.com/derN3rd/agent-keepassxc/releases/download/v0.1.0/akpxc-0.1.0-darwin-arm64.tar.gz"
    sha256 "347267a0969750e7221f37cdd04aa10bd81b70655a86db7b5877acf3959104ff"
  else
    url "https://github.com/derN3rd/agent-keepassxc/releases/download/v0.1.0/akpxc-0.1.0-darwin-amd64.tar.gz"
    sha256 "ab57281fc337ecb57b04efddc23b85a3660aa001777cf9d767c2cded71d0cd8a"
  end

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
      After `brew upgrade akpxc`, restart the daemon:
        akpxc setup service install
      Before `brew uninstall akpxc`:
        akpxc setup service uninstall
    EOS
  end

  test do
    assert_match "akpxc", shell_output("#{bin}/akpxc version")
  end
end
