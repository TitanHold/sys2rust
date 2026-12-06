#![deny(unsafe_code)]

pub mod backend;
#[cfg(windows)]
#[allow(unsafe_code)]
pub mod live_win32;
pub mod mock;
pub mod parsers;
pub mod providers;

use std::sync::Arc;

use sys2rust_core::Sys2RustConfig;

pub use backend::{
    AppCompatItem, AppxPkgItem, ComRegItem, DesktopIconItem, DesktopIconPosition, EnvVarItem, ExplorerExtItem,
    FileTypeItem, LegacyUninstallItem, MsiPackageItem, MuiVerItem, OpenWithItem, PrivacyAuditItem, ShellBackend,
    ShellExtItem, ShellMenuItem, ShellNewItem, StartupItem, TrayIconItem, UninstallItem, UnsupportedShellBackend,
    UrlProtoItem,
};
pub use mock::SyntheticShellBackend;
pub use providers::{all_shell_actions, all_shell_actions_with_rollback, all_shell_providers};

pub fn default_shell_backend(cfg: Sys2RustConfig) -> Arc<dyn ShellBackend> {
    if cfg.offline_fixture_dir.is_some() {
        return Arc::new(SyntheticShellBackend::new());
    }
    #[cfg(windows)]
    {
        Arc::new(live_win32::LiveWin32ShellBackend::new(cfg))
    }
    #[cfg(not(windows))]
    {
        Arc::new(UnsupportedShellBackend)
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use sys2rust_core::Sys2RustError;

    use super::*;

    #[test]
    fn unsupported_shell_backend_returns_not_supported() {
        let backend = UnsupportedShellBackend;
        assert!(matches!(backend.list_startup(), Err(Sys2RustError::NotSupported(_))));
        assert!(matches!(
            backend.toggle_startup("SecurityHealth", false, true),
            Err(Sys2RustError::NotSupported(_))
        ));
    }

    #[test]
    fn default_shell_backend_honors_offline_fixture_dir() {
        let cfg = Sys2RustConfig {
            offline_fixture_dir: Some(PathBuf::from(".")),
            ..Sys2RustConfig::default()
        };
        let backend = default_shell_backend(cfg);
        assert!(!backend.list_startup().unwrap().is_empty());
    }
}
