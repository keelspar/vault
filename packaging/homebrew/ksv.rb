# A formula for a tap: brew install --formula ./ksv.rb
class Ksv < Formula
  desc "Encrypted container that survives losing shards"
  homepage "https://github.com/keelspar/vault"
  version "0.2.0"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/keelspar/vault/releases/download/v#{version}/ksv-#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "ec63c761d1654f8e95903fcca0a9b841046f242c3e76025cbb1ddf52088d1725"
    end
    on_intel do
      url "https://github.com/keelspar/vault/releases/download/v#{version}/ksv-#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "80ee6e86397b45cb21d004ef63f4f9a22a9fcce9ac76a5ecb2b40c872039700c"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/keelspar/vault/releases/download/v#{version}/ksv-#{version}-x86_64-unknown-linux-musl.tar.gz"
      sha256 "a60368076cd29884e95d23ba7bc3c9851c230fa1eed97da30a6b05baf05230ed"
    end
    on_arm do
      url "https://github.com/keelspar/vault/releases/download/v#{version}/ksv-#{version}-aarch64-unknown-linux-musl.tar.gz"
      sha256 "eeeffa64a942b12cee077e39cf5b224684a60ec22651af3a8fdd209b4b9451a6"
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
