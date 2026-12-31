# Changelog

All notable changes to `sys2rust` will be documented in this file.
Releases follow **GUAP Policy G10** (`YYYY.MM.DD-<h4>` Git tags; Cargo SemVer `YYYY.M.D+<h4>`).

## [Unreleased]

### Removed
- **Win32 Desktop UI Retirement (`sys2rust-win32`, `guap-gui-win32`)**: Removed `crates/sys2rust-win32` and the `guap-gui-win32` dependency, consolidating desktop launching (`sys2rust gui`, keeping `--iced` as a compatibility flag), packaging manifests, and CI/release workflows onto `sys2rust-iced` (`iced 0.14` with `tiny-skia` software rendering). Non-GUI Win32/OS inspection backends in `sys2rust-{os,hw,proc,shell}` remain intact.

### Added & Changed
- **MSRV Alignment (`1.92`)**: Aligned declared `rust-version` and current docs from `1.89` to `1.92` to match resolved `rfd 0.18.0` (`rust-version = "1.92"`).
- **Compensating `guap/rollback` & `--rollback-dir <PATH>`**: Implemented `ActionCommand::rollback()` across **16 restorable** mutating actions (`hw_service_control`, `hw_device_control`, `hw_task_control`, `hw_codec_control`, `proc_thread_control`, and 11 `shell_*` configuration actions), while the **6 irreversible** actions (`proc_terminate`, `proc_close_handle`, `proc_debug_attach`, `shell_uninstall_run`, `shell_com_clean_orphan`, `shell_privacy_audit_clean`) emit `restorable: false` snapshots. Added `--rollback-dir <PATH>` on `sys2rust-mcp` for persistent `*.rollback.json` receipts and `guap/rollback` dispatch advertising `capabilities.experimental.guapRollback = true` with `-32003` policy precedence before `-32602` JSON Schema validation.
- **Bare `--offline` Flag on `sys2rust-mcp`**: Updated `sys2rust-mcp` CLI parsing to accept bare `--offline` as well as `--offline <PATH>` and `--offline-dir <PATH>` alongside `--tools`.
- **Automated Security Scanning & Policy G10 Releases**: Added `.github/workflows/codeql.yml` (CodeQL static analysis for Rust and GitHub Actions), enforced `cargo-deny` (`advisories bans licenses sources`), initially standardized workspace MSRV to Rust `1.89` (subsequently raised to `1.92` for `rfd 0.18.0`), and aligned `.github/workflows/release.yml` to Policy G10 (`YYYY.MM.DD-<h4>`) tags with protected `release-approval` environments.

## [0.1.0] - 2026-11-23
### Added
- Initial 10-crate workspace release covering all 48 tools across `sys2rust-proc` (13), `sys2rust-hw` (10), `sys2rust-shell` (19), and `sys2rust-pe` (6).
- `sys2rust-core`: Shared errors with privilege/hardware diagnostics, `Binary` decoders (FILETIME, DMTF, UTF-16LE, NTSTATUS, GUID, SHA-256, access masks), backend traits, and stderr `tracing` setup.
- `sys2rust-report`: `guap-export` integration across all 7 formats plus SHA-256/512 Merkle chain-of-custody manifests.
- `sys2rust-mcp`: JSON-RPC 2.0 (`2024-11-05`) stdio server registering all 48 `TableProvider`s and mutating `ActionCommand`s with `-32003` policy gates.
- `sys2rust-cli`, `sys2rust-win32`, and `sys2rust-iced`: Unified CLI (`sys2rust`) and dual native Win32 (`winsafe`) / cross-platform Iced (`0.14`) desktop consoles.
