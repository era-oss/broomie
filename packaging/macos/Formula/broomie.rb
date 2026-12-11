class Broomie < Formula
  desc "Cross-platform system/dev cleaner, resource monitor, agent reaper, and recovery CLI/TUI"
  homepage "https://github.com/era-oss/broomie"
  url "https://github.com/era-oss/broomie/archive/refs/tags/v1.2.1.tar.gz"
  version "1.2.1"
  sha256 "81c10cd3db427cdf3c6fc23fc9384b90a9df039596d9ec25f3e2877b75df49bb"
  license "GPL-3.0-only"
  head "https://github.com/era-oss/broomie.git", branch: "main"

  depends_on "rust" => :build

  def install
    system "cargo", "install", *std_cargo_args(path: "crates/broomie-cli")
    system "cargo", "install", *std_cargo_args(path: "crates/broomie-helper")
    man1.install "packaging/man/broomie.1"
    generate_completions_from_executable(bin/"broomie", "completions")
  end

  test do
    assert_match "broomie #{version}", shell_output("#{bin}/broomie --version")
    assert_match ".TH BROOMIE 1", shell_output("#{bin}/broomie manpage")
    assert_match "broomie-helper", shell_output("#{bin}/broomie-helper --help")
  end
end
