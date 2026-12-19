# Sổ tay Ký Phát hành & Đẩy Gói Tự động Lên Kho Nguồn

Tài liệu này mô tả kiến trúc ký phát hành fail-closed của Broomie, toàn bộ GitHub Actions secret và variable cần thiết cho [`.github/workflows/release.yml`](../.github/workflows/release.yml) và [`.github/workflows/auto-release.yml`](../.github/workflows/auto-release.yml), quy trình xoay khóa Minisign cho cơ chế tự cập nhật fail-closed, tự động đẩy gói lên các kho upstream, và giới hạn sandbox của Flatpak.

---

## 1. Chính sách Ký Fail-Closed (`BROOMIE_SIGNING_POLICY`)

Mọi bản phát hành gắn tag (`vX.Y.Z` hoặc `workflow_call` từ `auto-release.yml`) **mặc định bật `BROOMIE_SIGNING_POLICY=required`**. Nếu thiếu bất kỳ secret ký số, công chứng (notarization), GPG hoặc Minisign nào, `scripts/release/check_signing_credentials.sh` sẽ chặn ngay ở job `plan` trước khi build đa nền tảng, và job `publish` tiếp tục kiểm tra lại chữ ký trước khi tạo GitHub Release.

| Sự kiện / Chế độ | `BROOMIE_SIGNING_POLICY` | GitHub Release | Đẩy lên Registry | Hành vi |
| :--- | :--- | :--- | :--- | :--- |
| Push tag (`vX.Y.Z`) | `required` (mặc định) | Có tạo | Bật | Fail-closed nếu thiếu secret ký/notarization/Minisign/GPG. |
| Tag tiền phát hành (`vX.Y.Z-rc.N`) | `required` (mặc định) | Có (`prerelease: true`) | Bỏ qua | Ký và chứng thực đầy đủ, không đẩy lên kho ổn định. |
| `workflow_call` (Auto Release) | `required` (mặc định) | Có tạo | Bật (bản chính thức) | Kiểm tra preflight trong `auto-release.yml` trước khi gắn tag `main`. |
| `workflow_dispatch` (`dry_run: true`, `allow_unsigned: false`) | `required` (mặc định) | Bỏ qua | Bỏ qua | Kiểm thử toàn bộ pipeline build & ký số mà không phát hành. |
| `workflow_dispatch` (`dry_run: true`, `allow_unsigned: true`) | `optional` (`BROOMIE_ALLOW_UNSIGNED_SMOKE=1`) | Bỏ qua | Bỏ qua | Cho phép build `.dmg` ad-hoc và artifact chưa ký chỉ để kiểm thử dry-run. |
| `workflow_dispatch` (`dry_run: false`, `allow_unsigned: true`) | Bị từ chối | — | — | **Lỗi fail-closed** ở `plan` (`allow_unsigned=true` bị cấm nếu `dry_run` khác `true`). |

---

## 2. Danh sách Secret & Variable trong GitHub Actions

### 2.1 Ký Developer ID & Công chứng Apple (macOS)

Thực thi bởi `scripts/release/sign-macos-standalone.sh` và `scripts/release/package-macos-dmg.sh`. Các tệp nhị phân được ký **từ trong ra ngoài** (`dev.broomie.helper` -> `broomie-helper` -> `broomie` -> `Broomie.app`) với `--options runtime --timestamp` và định danh reverse-DNS cố định (`dev.broomie.helper`, `dev.broomie.cli`, `dev.broomie.app`), xác minh bằng `codesign --verify --deep --strict` và `codesign -d -r-`, gửi công chứng qua `xcrun notarytool submit --wait`, rồi gắn và kiểm tra ticket qua `xcrun stapler staple` + `xcrun stapler validate`.

| Tên | Loại | Bắt buộc khi | Mục đích |
| :--- | :--- | :--- | :--- |
| `APPLE_CERTIFICATE_BASE64` | Secret | `developer-id` (mặc định) | Chứng chỉ Developer ID Application định dạng `.p12` mã hóa Base64. |
| `APPLE_CERTIFICATE_PASSWORD` | Secret | `developer-id` | Mật khẩu mở khóa `APPLE_CERTIFICATE_BASE64`. |
| `APPLE_SIGNING_IDENTITY` | Secret | `developer-id` | Tên định danh hoặc SHA-1 của chứng chỉ (`Developer ID Application: ...`). |
| `APPLE_API_KEY_BASE64` (hoặc `APPLE_NOTARY_KEY`) | Secret | `developer-id` (khuyên dùng) | Khóa API App Store Connect `.p8` mã hóa Base64 cho `notarytool`. |
| `APPLE_API_KEY_ID` | Secret | Kèm `APPLE_API_KEY_BASE64` | Key ID của App Store Connect API. |
| `APPLE_API_ISSUER_ID` | Secret | Kèm `APPLE_API_KEY_BASE64` | Issuer UUID của App Store Connect. |
| `APPLE_ID` / `APPLE_APP_PASSWORD` / `APPLE_TEAM_ID` | Secrets | Dự phòng nếu không dùng API key | Thông tin Apple ID + mật khẩu ứng dụng cho `notarytool`. |
| `MACOS_SIGNING_MODE` | Variable | Tùy chọn (mặc định `developer-id`) | `developer-id`, `self-signed`, `auto`, hoặc `adhoc` (chỉ dry-run). |
| `BROOMIE_REQUIRE_NOTARIZATION` | Variable | Tùy chọn (mặc định `1` khi required) | Đặt `0` chỉ trong môi trường thử nghiệm; mặc định `1` với `developer-id`. |
| `MACOS_SELF_SIGNED_CERT_BASE64` / `PASSWORD` / `IDENTITY` | Secrets | Chỉ khi `MACOS_SIGNING_MODE=self-signed` | Chứng chỉ tự ký dự phòng với Designated Requirement `certificate root = H"..."`. |

### 2.2 Ký Authenticode & Azure Trusted Signing (Windows)

Thực thi bởi `scripts/release/sign-windows.ps1` theo 2 pha: `-SignBinariesOnly` trước khi đóng gói WiX `.msi`, sau đó đóng gói lại `.zip`, rebuild và ký `.msi`, xác minh `signtool.exe verify /pa` và cập nhật tệp `.sha256`.

| Tên | Loại | Bắt buộc khi | Mục đích |
| :--- | :--- | :--- | :--- |
| `AZURE_TENANT_ID` | Secret | Azure Trusted Signing (khuyên dùng) | UUID Tenant Microsoft Entra ID. |
| `AZURE_CLIENT_ID` | Secret | Azure Trusted Signing | Client ID của Service Principal có quyền *Trusted Signing Certificate Profile Signer*. |
| `AZURE_CLIENT_SECRET` | Secret | Azure Trusted Signing | Client Secret cho `EnvironmentCredential`. |
| `AZURE_SIGNING_ENDPOINT` | Var hoặc Secret | Azure Trusted Signing | Endpoint vùng của Azure Trusted Signing (vd: `https://eus.codesigning.azure.net/`). |
| `AZURE_CODE_SIGNING_ACCOUNT_NAME` | Var hoặc Secret | Azure Trusted Signing | Tên tài khoản Azure Trusted Signing. |
| `AZURE_CERT_PROFILE_NAME` | Var hoặc Secret | Azure Trusted Signing | Tên hồ sơ chứng chỉ (`PublicTrust`). |
| `WINDOWS_SIGN_PFX_BASE64` | Secret | Dự phòng PFX (chế độ `pfx`) | Chứng chỉ Authenticode `.pfx` mã hóa Base64. |
| `WINDOWS_SIGN_PASSWORD` | Secret | Dự phòng PFX (chế độ `pfx`) | Mật khẩu của tệp `.pfx`. |
| `WINDOWS_SIGNING_MODE` | Variable | Tùy chọn (mặc định `auto`) | `auto` (ưu tiên Azure Trusted Signing nếu đủ cấu hình, sau đó mới tới PFX), `azure-trusted-signing`, hoặc `pfx`. |

### 2.3 Ký Checksum, Chứng thực Nguồn & Xoay Khóa Minisign

`crates/broomie-core/src/update_sig.rs` thực thi xác minh Ed25519/Minisign fail-closed trên `sha256.sum` qua `sha256.sum.minisig` trước khi CLI hoặc GUI tự cập nhật thay thế tệp nhị phân. Job `build-global-artifacts` tạo `sha256.sum.minisig`, `broomie-release-signing-key.minisign.pub`, chữ ký GPG `*.asc`, Cosign `*.cosign.bundle` và SLSA build provenance, đồng thời chạy `minisign -V` với khóa công khai biên dịch sẵn trước khi tải lên.

| Tên | Loại | Bắt buộc khi | Mục đích |
| :--- | :--- | :--- | :--- |
| `MINISIGN_SECRET_KEY` | Secret | Luôn bắt buộc khi required | Khóa bí mật Minisign (dạng thô hoặc base64) ký `sha256.sum` -> `sha256.sum.minisig`. |
| `MINISIGN_PASSWORD` | Secret | Nếu khóa có mật khẩu | Mật khẩu mở khóa `MINISIGN_SECRET_KEY`. |
| `BROOMIE_RELEASE_MINISIGN_PUBKEY` | Variable | Tùy chọn ghi đè / xoay khóa | Khóa công khai Minisign dạng `RW...` nạp lúc biên dịch qua `option_env!`. Mặc định dùng `DEFAULT_RELEASE_MINISIGN_PUBKEY` trong `crates/broomie-core/src/update_sig.rs`. |
| `GPG_PRIVATE_KEY` | Secret | Luôn bắt buộc khi required | Khóa riêng GPG tạo chữ ký rời `*.asc` và `broomie-release-signing-key.asc`. |
| `GPG_PASSPHRASE` | Secret | Nếu khóa GPG có mật khẩu | Mật khẩu cho `GPG_PRIVATE_KEY`. |
| `COSIGN_PRIVATE_KEY` / `COSIGN_PASSWORD` | Secrets | Tùy chọn | Ký Cosign bằng khóa riêng (`cosign sign-blob`); mặc định dùng OIDC không khóa (`id-token: write`). |

#### Quy trình Xoay Khóa Minisign

Do các bản Broomie đã cài xác minh `sha256.sum.minisig` bằng khóa công khai **được biên dịch sẵn** (`DEFAULT_RELEASE_MINISIGN_PUBKEY` hoặc `BROOMIE_RELEASE_MINISIGN_PUBKEY`), việc đổi thẳng `MINISIGN_SECRET_KEY` trong một lần sẽ khiến bản cũ từ chối tự cập nhật:

1. **Tạo cặp khóa mới ngoại tuyến**: `minisign -G -p broomie-next.pub -s broomie-next.key`.
2. **Bản phát hành chuyển tiếp (khuyến nghị)**: Giữ `MINISIGN_SECRET_KEY` hiện tại trong bản chuyển tiếp để thông báo kế hoạch xoay khóa trong release notes, hoặc hướng dẫn cập nhật thủ công nếu cần thu hồi khóa khẩn cấp.
3. **Cập nhật đồng bộ cho bản dùng khóa mới**:
   - Cập nhật `DEFAULT_RELEASE_MINISIGN_PUBKEY` trong `crates/broomie-core/src/update_sig.rs` (và/hoặc đặt `vars.BROOMIE_RELEASE_MINISIGN_PUBKEY` thành khóa công khai `RW...` mới).
   - Cập nhật `secrets.MINISIGN_SECRET_KEY` và `secrets.MINISIGN_PASSWORD` sang khóa bí mật mới.
4. **Kiểm chứng**: `build-global-artifacts` biên dịch mọi target với `BROOMIE_RELEASE_MINISIGN_PUBKEY` mới và chạy `minisign -V` trên `sha256.sum.minisig`; mọi sai lệch sẽ làm job thất bại trước khi phát hành.

### 2.4 Secret & Variable cho Đẩy Gói Tự động Lên Kho Upstream

Sau khi `publish` tạo GitHub Release và chạy `scripts/release/update_packaging_manifests.py --backfill-checksums` + `--check --require-real-checksums` (từ chối mọi mã hash giả `000000...` hoặc thiếu MSI `ProductCode`), `scripts/release/check_registry_targets.sh` kiểm tra secret sẵn có cho năm job song song (`publish-homebrew`, `publish-winget`, `publish-scoop`, `publish-aur`, `publish-flathub`) khi `publish_registries == 'true'`.

| Kho gói | Job | Secret | Variable tùy chọn (Mặc định) | Đích cập nhật |
| :--- | :--- | :--- | :--- | :--- |
| **Homebrew Tap** | `publish-homebrew` | `HOMEBREW_TAP_TOKEN` (PAT quyền `repo` / PR) | `HOMEBREW_TAP_REPO` (`era-oss/homebrew-tap`) | PR cập nhật `Formula/broomie.rb` + `Casks/broomie.rb` |
| **WinGet** | `publish-winget` | `WINGET_PAT` (PAT quyền `public_repo`) | `WINGET_PACKAGE_ID` (`EraOss.Broomie`) | PR tới `microsoft/winget-pkgs` qua `wingetcreate validate` + `submit` |
| **Scoop** | `publish-scoop` | `SCOOP_BUCKET_TOKEN` (PAT quyền `repo` / PR) | `SCOOP_BUCKET_REPO` (`era-oss/scoop-bucket`) | PR cập nhật `bucket/broomie.json` |
| **AUR** | `publish-aur` | `AUR_SSH_PRIVATE_KEY` (khóa SSH maintainer AUR) | `AUR_PACKAGE_NAME` (`broomie`), `AUR_GIT_USER_NAME`, `AUR_GIT_USER_EMAIL` | Push `PKGBUILD` + `.SRCINFO` lên `ssh://aur@aur.archlinux.org/broomie.git` |
| **Flathub** | `publish-flathub` | `FLATHUB_TOKEN` (PAT quyền `public_repo` / PR) | `FLATHUB_REPO` (`flathub/dev.broomie.app`), `FLATHUB_FORK_REPO` (tùy chọn) | PR cập nhật `dev.broomie.app.yml` + `dev.broomie.app.metainfo.xml` |
| **Backfill PR nội bộ** | `publish` | `GITHUB_TOKEN` | `BROOMIE_OPEN_BACKFILL_PR` (`false`) | Tùy chọn mở PR `chore/release-backfill-<tag>` vào `main` |

Mặc định với các bản phát hành gắn tag (khi `BROOMIE_REGISTRY_POLICY` chưa đặt hoặc là `optional`), kho nào chưa cấu hình secret sẽ được bỏ qua gọn gàng kèm cảnh báo `::warning::` và ghi chú trong summary để workflow Release vẫn xanh thay vì báo lỗi đỏ. Đặt biến repository `BROOMIE_REGISTRY_POLICY=required` nếu muốn bắt buộc fail-closed khi thiếu bất kỳ secret nào. Lệnh chạy thủ công `workflow_dispatch` với `publish_registries: true` mặc định áp dụng `required` trừ khi bạn đặt rõ `BROOMIE_REGISTRY_POLICY=optional`. Các script xuất bản trực tiếp (`publish_github_pr_registry.sh`, `publish_aur.sh`, `publish_winget.ps1`) vẫn luôn fail-closed nếu gọi trực tiếp mà thiếu secret.

---

## 3. Giới hạn Sandbox của Flatpak & Phạm vi Tính năng

Manifest Flatpak ([`packaging/linux/flatpak/dev.broomie.app.yml`](../packaging/linux/flatpak/dev.broomie.app.yml)) và siêu dữ liệu AppStream ([`packaging/linux/dev.broomie.app.metainfo.xml`](../packaging/linux/dev.broomie.app.metainfo.xml)) biên dịch offline `broomie` (CLI) và `broomie-gui` từ mã nguồn phát hành cùng `broomie-<tag>-vendor.tar.xz` với quyền `--filesystem=home`.

Do Flatpak chạy trong user namespace và mount sandbox bị cô lập:

- **Hoạt động đầy đủ trong Flatpak**:
  - Phân tích cây thư mục trong `$HOME`, phát hiện tệp trùng lặp, kiểm tra tệp hỏng và dọn cache lập trình viên/trình duyệt thuộc thư mục người dùng (`~/.cache`, `~/.cargo`, `~/.npm`, lưu trữ coding-agent, v.v.).
  - Xóa an toàn vào Thùng rác XDG trong `$HOME` và gửi thông báo desktop (`org.freedesktop.Notifications`).
- **Bị giới hạn bởi sandbox Flatpak**:
  - **Dọn dẹp cấp hệ thống**: Các đường dẫn ngoài `$HOME` (`/var/cache`, `/var/log`, `/etc`, `/usr`), bộ nhớ đệm trình quản lý gói (`apt`, `pacman`, `dnf`) và kiểm tra systemd unit của host bị cô lập khỏi sandbox.
  - **Dịch vụ `broomie-helper` tùy chọn**: `broomie-helper` và `broomie-helper.service` không được đóng gói trong Flatpak vì ứng dụng trong sandbox không thể cài đặt hoặc kết nối tới socket dịch vụ hệ thống đặc quyền trên host.
  - **Khôi phục dữ liệu thô Pro Recovery**: Quét thiết bị khối chỉ đọc (`O_RDONLY`) trên `/dev/sd*`, `/dev/nvme*` và quản lý snapshot Btrfs/ZFS của host đòi hỏi quyền thiết bị/hệ thống ngoài sandbox Flatpak.

Để sử dụng đầy đủ tính năng dọn dẹp toàn hệ thống, `broomie-helper` và Pro Recovery trên thiết bị khối thô trên Linux, hãy cài đặt gói `.deb`, `.rpm`, AUR (`broomie` + `broomie-gui`), hoặc `.AppImage`.
