# A formula for a tap: brew install --formula ./ksv.rb
class Ksv < Formula
  desc "Encrypted container that survives losing shards"
  homepage "https://github.com/keelspar/vault"
  version "0.1.6"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/keelspar/vault/releases/download/v#{version}/ksv-#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "18aac11b2bd5e05e6d38edf3508c98de433af77ef2bb6707455ae54cccfc60ed"
    end
    on_intel do
      url "https://github.com/keelspar/vault/releases/download/v#{version}/ksv-#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "5d82a10eb1af2b0fbf60b3aa46aaf6b4d6f4234979385f9ad54b6460e767b17f"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/keelspar/vault/releases/download/v#{version}/ksv-#{version}-x86_64-unknown-linux-musl.tar.gz"
      sha256 "178dae3a6d1fc724a93310c661573b7cbf908bec200899408a3b60eceb3fb4c6"
    end
    on_arm do
      url "https://github.com/keelspar/vault/releases/download/v#{version}/ksv-#{version}-aarch64-unknown-linux-musl.tar.gz"
      sha256 "e6aab88a6b2f59e2e84825642c5930a72e40830bffa8fbf67630f5edfa67ac89"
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
