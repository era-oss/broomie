{
  description = "Broomie — cross-platform system/dev cleaner, live resource monitor, agent reaper, and O_RDONLY data recovery suite";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      supportedSystems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs supportedSystems (system: f system);
      cargoToml = builtins.fromTOML (builtins.readFile ./Cargo.toml);
      version = cargoToml.workspace.package.version;
    in
    {
      packages = forAllSystems (system:
        let
          pkgs = import nixpkgs { inherit system; };
          inherit (pkgs) lib stdenv;

          linuxGuiBuildInputs = lib.optionals stdenv.isLinux (with pkgs; [
            fontconfig
            libxkbcommon
            wayland
            xorg.libX11
            xorg.libxcb
            vulkan-loader
            libGL
          ]);

          linuxGuiRuntimeLibs = lib.makeLibraryPath linuxGuiBuildInputs;

          commonMeta = {
            homepage = "https://github.com/era-oss/broomie";
            license = lib.licenses.gpl3Only;
            platforms = lib.platforms.unix;
          };

          cargoLockCfg = {
            lockFile = ./Cargo.lock;
            # Cargo.lock pins `anomalyco/rune` at immutable rev 18266e2165cdf532dfdec35de9068624e33abec4.
            allowBuiltinFetchGit = true;
          };

          broomie-cli = pkgs.rustPlatform.buildRustPackage {
            pname = "broomie";
            inherit version;
            src = lib.cleanSource self;
            cargoLock = cargoLockCfg;
            cargoBuildFlags = [ "-p" "broomie-cli" ];
            cargoTestFlags = [ "-p" "broomie-cli" "--bin" "broomie" ];
            nativeBuildInputs = with pkgs; [ pkg-config installShellFiles ];

            postInstall = ''
              installManPage packaging/man/broomie.1
              installShellCompletion --cmd broomie \
                --bash <($out/bin/broomie completions bash) \
                --zsh <($out/bin/broomie completions zsh) \
                --fish <($out/bin/broomie completions fish)
            '' + lib.optionalString stdenv.isLinux ''
              install -Dm644 packaging/linux/broomie.service \
                "$out/lib/systemd/user/broomie.service"
            '';

            meta = commonMeta // {
              description = "Broomie CLI, 10-tab TUI, background daemon, and 41-tool read-only MCP server";
              mainProgram = "broomie";
            };
          };

          broomie-helper = pkgs.rustPlatform.buildRustPackage {
            pname = "broomie-helper";
            inherit version;
            src = lib.cleanSource self;
            cargoLock = cargoLockCfg;
            cargoBuildFlags = [ "-p" "broomie-helper" ];
            cargoTestFlags = [ "-p" "broomie-helper" ];
            nativeBuildInputs = with pkgs; [ pkg-config ];

            postInstall = lib.optionalString stdenv.isLinux ''
              install -Dm644 packaging/linux/broomie-helper.service \
                "$out/lib/systemd/system/broomie-helper.service"
            '';

            meta = commonMeta // {
              description = "Optional minimal-privilege service helper for Broomie";
              mainProgram = "broomie-helper";
            };
          };

          broomie-gui = pkgs.rustPlatform.buildRustPackage {
            pname = "broomie-gui";
            inherit version;
            src = lib.cleanSource self;
            cargoLock = cargoLockCfg;
            cargoBuildFlags = [ "-p" "broomie-gui" ];
            cargoTestFlags = [ "-p" "broomie-gui" "--no-default-features" "--lib" ];
            nativeBuildInputs = with pkgs; [ pkg-config ]
              ++ lib.optionals stdenv.isLinux [ makeWrapper ];
            buildInputs = linuxGuiBuildInputs;

            postInstall = lib.optionalString stdenv.isLinux ''
              wrapProgram "$out/bin/broomie-gui" \
                --prefix LD_LIBRARY_PATH : "${linuxGuiRuntimeLibs}" \
                --prefix PATH : "${lib.makeBinPath [ broomie-cli broomie-helper ]}"
              install -Dm644 assets/linux/broomie.desktop \
                "$out/share/applications/dev.broomie.app.desktop"
              install -Dm644 packaging/linux/dev.broomie.app.metainfo.xml \
                "$out/share/metainfo/dev.broomie.app.metainfo.xml"
              install -Dm644 assets/icons/broomie.svg \
                "$out/share/icons/hicolor/scalable/apps/broomie.svg"
              install -Dm644 assets/icons/broomie-128.png \
                "$out/share/icons/hicolor/128x128/apps/broomie.png"
              install -Dm644 assets/icons/broomie-256.png \
                "$out/share/icons/hicolor/256x256/apps/broomie.png"
              install -Dm644 assets/icons/broomie-512.png \
                "$out/share/icons/hicolor/512x512/apps/broomie.png"
            '';

            meta = commonMeta // {
              description = "Native GPU desktop GUI for Broomie (6-Hub IA)";
              mainProgram = "broomie-gui";
            };
          };

          broomie = pkgs.symlinkJoin {
            name = "broomie-suite-${version}";
            paths = [ broomie-cli broomie-gui broomie-helper ];
            meta = commonMeta // {
              description = "Complete Broomie suite (CLI/TUI/MCP, Desktop GUI, and opt-in helper)";
              mainProgram = "broomie";
            };
          };
        in
        {
          default = broomie;
          inherit broomie broomie-cli broomie-gui broomie-helper;
        });

      apps = forAllSystems (system: {
        default = {
          type = "app";
          program = "${self.packages.${system}.broomie-cli}/bin/broomie";
        };
        gui = {
          type = "app";
          program = "${self.packages.${system}.broomie-gui}/bin/broomie-gui";
        };
        helper = {
          type = "app";
          program = "${self.packages.${system}.broomie-helper}/bin/broomie-helper";
        };
      });

      devShells = forAllSystems (system:
        let
          pkgs = import nixpkgs { inherit system; };
          inherit (pkgs) lib stdenv;
        in
        {
          default = pkgs.mkShell {
            packages = with pkgs; [
              cargo
              rustc
              clippy
              rustfmt
              pkg-config
              cargo-nextest
              cargo-deny
              cargo-audit
              taplo
              typos
            ] ++ lib.optionals stdenv.isLinux (with pkgs; [
              fontconfig
              libxkbcommon
              wayland
              xorg.libX11
              xorg.libxcb
              vulkan-loader
              libGL
              xvfb-run
            ]);

            LD_LIBRARY_PATH = lib.optionalString stdenv.isLinux (lib.makeLibraryPath (with pkgs; [
              fontconfig
              libxkbcommon
              wayland
              xorg.libX11
              xorg.libxcb
              vulkan-loader
              libGL
            ]));
          };
        });
    };
}
