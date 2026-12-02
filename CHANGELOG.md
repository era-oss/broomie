# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Initial Cargo workspace scaffold (Rust Edition 2024, dual `MIT OR Apache-2.0`).
- `broomie-platform`: OS/distro/arch/WSL/container/package-manager/toolchain detection, `StandardPaths`, `ElevationPlan`, and cross-platform `ProcessInspector` / `ProcessSignaler`.
- `broomie-storage`: Bundled SQLite storage (`rusqlite`) for clean audit logs, directory growth snapshots, and process write telemetry.
- GitHub Actions CI (`ubuntu-latest`, `macos-latest`, `windows-latest`) and `cargo-dist` release workflows.
