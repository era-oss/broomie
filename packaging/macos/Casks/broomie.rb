# License: GPL-3.0-only
cask "broomie" do
  arch arm: "aarch64-apple-darwin", intel: "x86_64-apple-darwin"

  version "1.2.0"
  sha256 arm:   "0000000000000000000000000000000000000000000000000000000000000000",
         intel: "0000000000000000000000000000000000000000000000000000000000000000"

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
