class Akpxc < Formula
  desc "Let AI agents use KeePassXC secrets without seeing them"
  homepage "https://github.com/derN3rd/agent-keepassxc"
  version "0.2.0"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/derN3rd/agent-keepassxc/releases/download/v0.2.0/akpxc-0.2.0-darwin-arm64.tar.gz"
      sha256 "8a5f45917cbb432d8e8a7b1e9bf425604caed23c985b1b3fd0b5157e8127acff"
    else
      url "https://github.com/derN3rd/agent-keepassxc/releases/download/v0.2.0/akpxc-0.2.0-darwin-amd64.tar.gz"
      sha256 "c097ceebf3b44310f90e0fe44909905fc9cc50e96b2e7b086306b5c2a6697271"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/derN3rd/agent-keepassxc/releases/download/v0.2.0/akpxc-0.2.0-linux-arm64.tar.gz"
      sha256 "e311c909af562a8eb8bf5834d2214f92a57884163eb100f827680cf4cfe5cc5d"
    else
      url "https://github.com/derN3rd/agent-keepassxc/releases/download/v0.2.0/akpxc-0.2.0-linux-amd64.tar.gz"
      sha256 "ee9f83affd84cfd626cc8edd842303114e85d490c3abae656a7b2c7533c247ed"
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
