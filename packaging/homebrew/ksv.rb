# A formula for a tap: brew install --formula ./ksv.rb
class Ksv < Formula
  desc "Encrypted container that survives losing shards"
  homepage "https://github.com/keelspar/vault"
  version "0.1.1"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/keelspar/vault/releases/download/v#{version}/ksv-#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "884637669d73a6cd36650cfcfd4c8e160aa8e23942ab149b10e419b39ca7032b"
    end
    on_intel do
      url "https://github.com/keelspar/vault/releases/download/v#{version}/ksv-#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "673a74ef5841085850bb1124901776bb8a6569d3047341aed6501c7cc21af288"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/keelspar/vault/releases/download/v#{version}/ksv-#{version}-x86_64-unknown-linux-musl.tar.gz"
      sha256 "55d47d4febdaa98f2835f333827a04e3c7b64af1945b1a97958615284d64374e"
    end
    on_arm do
      url "https://github.com/keelspar/vault/releases/download/v#{version}/ksv-#{version}-aarch64-unknown-linux-musl.tar.gz"
      sha256 "21171fbe06525bac794fb7225ddb3b44e633db03673b1d1428af45393de6529d"
    end
  end

  def install
    # The archives hold a single top-level directory.
    bin.install Dir["ksv-*/ksv"].first
    bin.install Dir["ksv-*/ksv-gui"].first if Dir["ksv-*/ksv-gui"].any?
    man1.install Dir["ksv-*/ksv.1"].first if Dir["ksv-*/ksv.1"].any?
  end

  test do
    assert_match "ksv #{version}", shell_output("#{bin}/ksv --version")
    assert_match "selftest ok", shell_output("#{bin}/ksv --selftest")
  end
end
