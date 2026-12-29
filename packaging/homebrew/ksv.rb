# A formula for a tap: brew install --formula ./ksv.rb
class Ksv < Formula
  desc "Encrypted container that survives losing shards"
  homepage "https://github.com/keelspar/vault"
  version "0.1.0"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/keelspar/vault/releases/download/v#{version}/ksv-#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "219c5e53cc55dfbfa3a68169d214e40d5d31d7c10d4059104f325ab087439245"
    end
    on_intel do
      url "https://github.com/keelspar/vault/releases/download/v#{version}/ksv-#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "1863ef1e2d8df802c739a23536ccc939cdcbacdd434931474f05756bd5865410"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/keelspar/vault/releases/download/v#{version}/ksv-#{version}-x86_64-unknown-linux-musl.tar.gz"
      sha256 "57f13529938cdd44b8c64d9c09332f14c2680924943a90e3bcf0db14c3c3cf76"
    end
    on_arm do
      url "https://github.com/keelspar/vault/releases/download/v#{version}/ksv-#{version}-aarch64-unknown-linux-musl.tar.gz"
      sha256 "e4d4137f5c7f10a54166fdad216d5b82dea5ddec2ea11b6c8d2213cb34aaeb61"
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
