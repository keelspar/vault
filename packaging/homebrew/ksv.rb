# A formula for a tap: brew install --formula ./ksv.rb
class Ksv < Formula
  desc "Encrypted container that survives losing shards"
  homepage "https://github.com/keelspar/vault"
  version "0.1.2"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/keelspar/vault/releases/download/v#{version}/ksv-#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "aba493a2d18fb1a26c9e20b842cec3c7ef9cb011d030057adca2c2d575968923"
    end
    on_intel do
      url "https://github.com/keelspar/vault/releases/download/v#{version}/ksv-#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "724fe25b80e52a1458f272470323c749c2edb284c05a4827c206c19068560454"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/keelspar/vault/releases/download/v#{version}/ksv-#{version}-x86_64-unknown-linux-musl.tar.gz"
      sha256 "538e8ecbb043d48abfffcd7435b3ef5972a1652f8206e9879e71d73628213f03"
    end
    on_arm do
      url "https://github.com/keelspar/vault/releases/download/v#{version}/ksv-#{version}-aarch64-unknown-linux-musl.tar.gz"
      sha256 "d6395afce108c431b65b34fe32eb548f77d66b65628d55a89375485a5f09461f"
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
