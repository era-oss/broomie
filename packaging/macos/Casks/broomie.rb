# License: GPL-3.0-only
cask "broomie" do
  arch arm: "aarch64-apple-darwin", intel: "x86_64-apple-darwin"

  version "1.0.0"
  sha256 arm:   "cb334f208134daacc8fe8996eb3da277ce1b9a73a60129053b23e090ef150288",
         intel: "554091c0e95e8564709b655637d4d2c995f6a583c0fca76d83542125b482494e"

  url "https://github.com/era-oss/broomie/releases/download/v#{version}/broomie-gui-v#{version}-#{arch}.dmg",
      verified: "github.com/era-oss/broomie/"
  name "Broomie"
  desc "Native GPU system cleaner, resource monitor, agent reaper, and read-only recovery suite"
  homepage "https://github.com/era-oss/broomie"

  livecheck do
    url :url
    strategy :github_latest
  end

  depends_on macos: ">= :monterey"

  app "Broomie.app"
  binary "#{appdir}/Broomie.app/Contents/MacOS/broomie"

  zap trash: [
    "~/Library/Application Support/dev.broomie.app",
    "~/Library/Caches/dev.broomie.app",
    "~/Library/Preferences/dev.broomie.app.plist",
    "~/Library/Logs/broomie",
  ]
end
