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
    BatteryEntry, CodecEntry, DeviceEntry, DriverEntry, FirmwareTableEntry, HwBackend, ServiceEntry,
    SpecialFolderEntry, TaskEntry, TimeZoneEntry, UnsupportedHwBackend, WmiRowEntry,
};
pub use mock::MockHwBackend;
pub use providers::{all_hw_actions, all_hw_actions_with_rollback, all_hw_providers};

pub fn default_hw_backend(cfg: Sys2RustConfig) -> Arc<dyn HwBackend> {
    if cfg.offline_fixture_dir.is_some() {
        return Arc::new(MockHwBackend::new());
    }
    #[cfg(windows)]
    {
        Arc::new(live_win32::LiveHwBackend::new(cfg))
    }
    #[cfg(not(windows))]
    {
        Arc::new(UnsupportedHwBackend)
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use sys2rust_core::Sys2RustError;

    use super::*;

    #[test]
    fn unsupported_hw_backend_returns_not_supported() {
        let backend = UnsupportedHwBackend;
        assert!(matches!(backend.list_services(), Err(Sys2RustError::NotSupported(_))));
        assert!(matches!(
            backend.control_service("Spooler", "start", None, true),
            Err(Sys2RustError::NotSupported(_))
        ));
    }

    #[test]
    fn default_hw_backend_honors_offline_fixture_dir() {
        let cfg = Sys2RustConfig {
            offline_fixture_dir: Some(PathBuf::from(".")),
            ..Sys2RustConfig::default()
        };
        let backend = default_hw_backend(cfg);
        assert!(!backend.list_services().unwrap().is_empty());
    }
}
