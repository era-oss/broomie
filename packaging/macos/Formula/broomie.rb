class Broomie < Formula
  desc "Cross-platform system/dev cleaner, resource monitor, agent reaper, and recovery CLI/TUI"
  homepage "https://github.com/era-oss/broomie"
  url "https://github.com/era-oss/broomie/archive/refs/tags/v1.1.0.tar.gz"
  version "1.1.0"
  sha256 "fa4c4999f090e92d31da829b14bb3597be3445c24d1f0b005032ac0f456272f3"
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
