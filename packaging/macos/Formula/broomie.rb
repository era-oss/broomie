class Broomie < Formula
  desc "Cross-platform system/dev cleaner, resource monitor, agent reaper, and recovery CLI/TUI"
  homepage "https://github.com/era-oss/broomie"
  url "https://github.com/era-oss/broomie/archive/refs/tags/v1.0.0.tar.gz"
  version "1.0.0"
  sha256 "496a593e7c5c48880154d2eb33ed41fd7049bb65ce34405991eec85384cd25ba"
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
