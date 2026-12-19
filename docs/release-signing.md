# Release Signing & Upstream Package Registry Runbook

This runbook documents Broomie's fail-closed release signing architecture, every GitHub Actions secret and variable required by [`.github/workflows/release.yml`](../.github/workflows/release.yml) and [`.github/workflows/auto-release.yml`](../.github/workflows/auto-release.yml), Minisign key rotation for the fail-closed self-updater, automated upstream package registry publishing, and Flatpak sandbox boundaries.

---

## 1. Fail-Closed Signing Policy (`BROOMIE_SIGNING_POLICY`)

Tagged releases (`vX.Y.Z` tag pushes and `workflow_call` invocations from `auto-release.yml`) **default to `BROOMIE_SIGNING_POLICY=required`**. If any required signing, notarization, GPG, or Minisign secret is missing, `scripts/release/check_signing_credentials.sh` aborts the `plan` job before any multi-platform build starts, and the `publish` job re-verifies all required signature files before creating a GitHub Release.

| Trigger / Mode | `BROOMIE_SIGNING_POLICY` | GitHub Release | Registry Publishing | Behavior |
| :--- | :--- | :--- | :--- | :--- |
| Tag push (`vX.Y.Z`) | `required` (default) | Created | Enabled | Fail-closed if any signing/notarization/Minisign/GPG secret is missing. |
| Prerelease tag (`vX.Y.Z-rc.N`) | `required` (default) | Created (`prerelease: true`) | Skipped | Signed and attested, never pushed to stable registries. |
| `workflow_call` (Auto Release) | `required` (default) | Created | Enabled (non-prerelease) | Preflight runs in `auto-release.yml` before tagging `main`. |
| `workflow_dispatch` (`dry_run: true`, `allow_unsigned: false`) | `required` (default) | Skipped | Skipped | Tests full signed build & attestation pipeline without publishing. |
| `workflow_dispatch` (`dry_run: true`, `allow_unsigned: true`) | `optional` (`BROOMIE_ALLOW_UNSIGNED_SMOKE=1`) | Skipped | Skipped | Produces ad-hoc macOS `.dmg` and unsigned Windows/checksum artifacts for CI smoke testing only. |
| `workflow_dispatch` (`dry_run: false`, `allow_unsigned: true`) | Rejected | — | — | **Fail-closed error** in `plan` (`allow_unsigned=true` is forbidden outside `dry_run=true`). |

---

## 2. GitHub Actions Secrets & Variables Reference

### 2.1 macOS Developer ID Signing & Apple Notarization

Implemented by `scripts/release/sign-macos-standalone.sh` and `scripts/release/package-macos-dmg.sh`. Binaries are signed **inside-out** (`dev.broomie.helper` -> `broomie-helper` -> `broomie` -> `Broomie.app`) with `--options runtime --timestamp` and explicit reverse-DNS identifiers (`dev.broomie.helper`, `dev.broomie.cli`, `dev.broomie.app`), verified strictly with `codesign --verify --deep --strict` and `codesign -d -r-` Designated Requirement checks, notarized via `xcrun notarytool submit --wait`, and stapled/validated via `xcrun stapler staple` + `xcrun stapler validate`.

| Name | Type | Required When | Purpose |
| :--- | :--- | :--- | :--- |
| `APPLE_CERTIFICATE_BASE64` | Secret | `developer-id` (default) | Base64-encoded PKCS#12 (`.p12`) Developer ID Application certificate. |
| `APPLE_CERTIFICATE_PASSWORD` | Secret | `developer-id` | Password protecting `APPLE_CERTIFICATE_BASE64`. |
| `APPLE_SIGNING_IDENTITY` | Secret | `developer-id` | Certificate common name or SHA-1 hash (`Developer ID Application: ...`). |
| `APPLE_API_KEY_BASE64` (or `APPLE_NOTARY_KEY`) | Secret | `developer-id` (preferred) | Base64-encoded App Store Connect API `.p8` key for `notarytool`. |
| `APPLE_API_KEY_ID` | Secret | With `APPLE_API_KEY_BASE64` | App Store Connect Key ID. |
| `APPLE_API_ISSUER_ID` | Secret | With `APPLE_API_KEY_BASE64` | App Store Connect Issuer UUID. |
| `APPLE_ID` / `APPLE_APP_PASSWORD` / `APPLE_TEAM_ID` | Secrets | Fallback if no API key | App-specific password notarization credentials for `notarytool`. |
| `MACOS_SIGNING_MODE` | Variable | Optional (default `developer-id`) | `developer-id`, `self-signed`, `auto`, or `adhoc` (smoke dry-run only). |
| `BROOMIE_REQUIRE_NOTARIZATION` | Variable | Optional (default `1` on required) | Set to `0` only on non-notarized test setups; enforced `1` on `developer-id` releases. |
| `MACOS_SELF_SIGNED_CERT_BASE64` / `PASSWORD` / `IDENTITY` | Secrets | Only if `MACOS_SIGNING_MODE=self-signed` | Custom/self-hosted root certificate fallback with stable `certificate root = H"..."` DR. |

### 2.2 Windows Authenticode & Azure Trusted Signing

Implemented by `scripts/release/sign-windows.ps1` in two phases: `-SignBinariesOnly` before WiX `.msi` bundling, then `.zip` repacking, `.msi` WiX rebuild + signing, `signtool.exe verify /pa`, and `.sha256` regeneration.

| Name | Type | Required When | Purpose |
| :--- | :--- | :--- | :--- |
| `AZURE_TENANT_ID` | Secret | Azure Trusted Signing (preferred) | Microsoft Entra ID tenant UUID. |
| `AZURE_CLIENT_ID` | Secret | Azure Trusted Signing | Service principal / app registration client ID with *Trusted Signing Certificate Profile Signer*. |
| `AZURE_CLIENT_SECRET` | Secret | Azure Trusted Signing | Client secret for `EnvironmentCredential`. |
| `AZURE_SIGNING_ENDPOINT` | Var or Secret | Azure Trusted Signing | Regional Trusted Signing endpoint (e.g. `https://eus.codesigning.azure.net/`). |
| `AZURE_CODE_SIGNING_ACCOUNT_NAME` | Var or Secret | Azure Trusted Signing | Azure Trusted Signing account name. |
| `AZURE_CERT_PROFILE_NAME` | Var or Secret | Azure Trusted Signing | Certificate profile name (`PublicTrust`). |
| `WINDOWS_SIGN_PFX_BASE64` | Secret | PFX fallback (`pfx` mode) | Base64-encoded Authenticode `.pfx` code-signing certificate. |
| `WINDOWS_SIGN_PASSWORD` | Secret | PFX fallback (`pfx` mode) | Password protecting `WINDOWS_SIGN_PFX_BASE64`. |
| `WINDOWS_SIGNING_MODE` | Variable | Optional (default `auto`) | `auto` (prefers Azure Trusted Signing when set, else PFX), `azure-trusted-signing`, or `pfx`. |

### 2.3 Checksum Signing, Provenance & Minisign Self-Update Verification

`crates/broomie-core/src/update_sig.rs` enforces fail-closed Ed25519/Minisign verification on `sha256.sum` via `sha256.sum.minisig` before any CLI or GUI self-update swaps binaries. `build-global-artifacts` generates `sha256.sum.minisig`, `broomie-release-signing-key.minisign.pub`, GPG `*.asc`, Cosign `*.cosign.bundle`, and SLSA build provenance, then verifies `minisign -V` against the compiled-in public key before uploading.

| Name | Type | Required When | Purpose |
| :--- | :--- | :--- | :--- |
| `MINISIGN_SECRET_KEY` | Secret | Always on required releases | Raw or base64-encoded Minisign secret key signing `sha256.sum` -> `sha256.sum.minisig`. |
| `MINISIGN_PASSWORD` | Secret | If key is encrypted | Passphrase protecting `MINISIGN_SECRET_KEY` (empty if unencrypted). |
| `BROOMIE_RELEASE_MINISIGN_PUBKEY` | Variable | Optional override / rotation | Single-line `RW...` Minisign public key injected at compile time via `option_env!`. Defaults to `DEFAULT_RELEASE_MINISIGN_PUBKEY` in `crates/broomie-core/src/update_sig.rs`. |
| `GPG_PRIVATE_KEY` | Secret | Always on required releases | Armored GPG private key producing `*.asc` detached signatures and `broomie-release-signing-key.asc`. |
| `GPG_PASSPHRASE` | Secret | If GPG key is encrypted | Passphrase for `GPG_PRIVATE_KEY`. |
| `COSIGN_PRIVATE_KEY` / `COSIGN_PASSWORD` | Secrets | Optional | Keyed Cosign signing (`cosign sign-blob`); defaults to keyless OIDC (`id-token: write`) when unset. |

#### Minisign Key Rotation Procedure

Because installed Broomie binaries verify `sha256.sum.minisig` using their **compiled-in** public key (`DEFAULT_RELEASE_MINISIGN_PUBKEY` or `BROOMIE_RELEASE_MINISIGN_PUBKEY`), rotating `MINISIGN_SECRET_KEY` directly in one release would break in-app self-updates from older binaries:

1. **Generate the new keypair offline**: `minisign -G -p broomie-next.pub -s broomie-next.key`.
2. **Bridge release (recommended)**: Ship a release `vX.Y.Z` still signed with the *current* `MINISIGN_SECRET_KEY`, while updating `DEFAULT_RELEASE_MINISIGN_PUBKEY` in `crates/broomie-core/src/update_sig.rs` (or announcing the key migration in release notes) only after clients are on the bridge or documented manual upgrade path.
   - If you want zero-downtime rotation without breaking existing clients, keep signing with the existing key through a transition release that documents the upcoming key switch, or publish dual signatures / guide users on manual upgrade if an emergency revocation occurs.
3. **Update repository config atomically for the new key release**:
   - Update `DEFAULT_RELEASE_MINISIGN_PUBKEY` in `crates/broomie-core/src/update_sig.rs` (and/or set `vars.BROOMIE_RELEASE_MINISIGN_PUBKEY` to the new `RW...` public key).
   - Update `secrets.MINISIGN_SECRET_KEY` and `secrets.MINISIGN_PASSWORD` to the new secret key.
4. **Verify**: `build-global-artifacts` compiles all targets with `BROOMIE_RELEASE_MINISIGN_PUBKEY` and runs `minisign -V` against the newly signed `sha256.sum.minisig`; any mismatch aborts the release before publishing.

### 2.4 Upstream Package Registry Automation Secrets & Variables

After `publish` creates the GitHub Release and runs `scripts/release/update_packaging_manifests.py --backfill-checksums` + `--check --require-real-checksums` (rejecting any `000000...` placeholder hash or missing MSI `ProductCode`), `scripts/release/check_registry_targets.sh` evaluates secret availability for the five parallel jobs (`publish-homebrew`, `publish-winget`, `publish-scoop`, `publish-aur`, `publish-flathub`) when `publish_registries == 'true'`.

| Registry | Job | Secret(s) | Optional Variables (Defaults) | Target |
| :--- | :--- | :--- | :--- | :--- |
| **Homebrew Tap** | `publish-homebrew` | `HOMEBREW_TAP_TOKEN` (PAT with `repo` / PR access) | `HOMEBREW_TAP_REPO` (`era-oss/homebrew-tap`) | `Formula/broomie.rb` + `Casks/broomie.rb` PR |
| **WinGet** | `publish-winget` | `WINGET_PAT` (PAT with `public_repo` scope) | `WINGET_PACKAGE_ID` (`EraOss.Broomie`) | `microsoft/winget-pkgs` PR via `wingetcreate validate` + `submit` |
| **Scoop** | `publish-scoop` | `SCOOP_BUCKET_TOKEN` (PAT with `repo` / PR access) | `SCOOP_BUCKET_REPO` (`era-oss/scoop-bucket`) | `bucket/broomie.json` PR |
| **AUR** | `publish-aur` | `AUR_SSH_PRIVATE_KEY` (AUR maintainer SSH key) | `AUR_PACKAGE_NAME` (`broomie`), `AUR_GIT_USER_NAME`, `AUR_GIT_USER_EMAIL` | `ssh://aur@aur.archlinux.org/broomie.git` (`PKGBUILD` + `.SRCINFO`) |
| **Flathub** | `publish-flathub` | `FLATHUB_TOKEN` (PAT with `public_repo` / PR access) | `FLATHUB_REPO` (`flathub/dev.broomie.app`), `FLATHUB_FORK_REPO` (optional fork) | `dev.broomie.app.yml` + `dev.broomie.app.metainfo.xml` PR |
| **In-Repo Backfill** | `publish` | `GITHUB_TOKEN` | `BROOMIE_OPEN_BACKFILL_PR` (`false`) | Optional `chore/release-backfill-<tag>` PR on `main` |

By default on tagged releases (`BROOMIE_REGISTRY_POLICY` unset or `optional`), any registry whose secret is not configured is cleanly skipped with a `::warning::` annotation and summary note so the release workflow finishes green instead of failing on unconfigured external repos. Set repository variable `BROOMIE_REGISTRY_POLICY=required` to fail closed if any registry secret is missing. Manual `workflow_dispatch` runs with `publish_registries: true` default to `required` unless `BROOMIE_REGISTRY_POLICY=optional` is explicitly set. The underlying publisher scripts (`publish_github_pr_registry.sh`, `publish_aur.sh`, `publish_winget.ps1`) always fail closed if invoked directly without their required secret.

---

## 3. Flatpak Sandbox Restrictions & Feature Scope

Broomie's Flatpak manifest ([`packaging/linux/flatpak/dev.broomie.app.yml`](../packaging/linux/flatpak/dev.broomie.app.yml)) and AppStream metadata ([`packaging/linux/dev.broomie.app.metainfo.xml`](../packaging/linux/dev.broomie.app.metainfo.xml)) build `broomie` (CLI) and `broomie-gui` offline from the release source tarball and `broomie-<tag>-vendor.tar.xz` with `--filesystem=home`.

Because Flatpak runs inside an unprivileged user namespace and mount sandbox:

- **Supported inside Flatpak**:
  - Home-directory disk space analysis, exact/perceptual duplicate detection, broken-file scans, and developer/browser cache cleanup under `$HOME` (`~/.cache`, `~/.cargo`, `~/.npm`, coding-agent storage, etc.).
  - Trash-by-default deletions via XDG Trash inside `$HOME` and desktop notifications (`org.freedesktop.Notifications`).
- **Restricted by the Flatpak sandbox**:
  - **System-wide cleanup**: Host paths outside `$HOME` (`/var/cache`, `/var/log`, `/etc`, `/usr`), OS package manager caches (`apt`, `pacman`, `dnf`), and host systemd unit inspection are isolated from the sandbox.
  - **Opt-in `broomie-helper` daemon**: `broomie-helper` and `broomie-helper.service` are intentionally omitted from the Flatpak build; sandboxed Flatpak apps cannot install or connect to privileged host systemd socket units.
  - **Pro Recovery raw block devices**: Read-only (`O_RDONLY`) partition carving, raw `/dev/sd*` or `/dev/nvme*` inspection, and host Btrfs/ZFS snapshot management require device/host privileges outside the Flatpak sandbox.

For full system-wide cleaning, `broomie-helper` IPC, and raw block-device Pro Recovery on Linux, use the native `.deb`, `.rpm`, AUR (`broomie` + `broomie-gui`), or `.AppImage` packages.
