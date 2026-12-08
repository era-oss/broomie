# License: GPL-3.0-only
cask "broomie" do
  arch arm: "aarch64-apple-darwin", intel: "x86_64-apple-darwin"

  version "1.1.0"
  sha256 arm:   "56c107653c6eb9fa864e0d08b3422dd9f9a58fa1eba723a1caf220130cd0be9c",
         intel: "02376f7b204750a6e73fd8b29c2a1ec671f3836c3472692868c0311f35a3d1b3"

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
