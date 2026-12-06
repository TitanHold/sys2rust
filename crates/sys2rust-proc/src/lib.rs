#![deny(unsafe_code)]

pub mod backend;
#[cfg(windows)]
#[allow(unsafe_code)]
pub mod live_win32;
pub mod mock;
pub mod providers;

use std::sync::Arc;

use sys2rust_core::Sys2RustConfig;

pub use backend::{
    DebugEventEntry, EtwLifecycleEntry, FileActivityEntry, GdiProcessEntry, HandleEntry, HeapBlockEntry,
    HungWindowEntry, LoadedDllEntry, MemoryRegionEntry, OpenFileEntry, ProcBackend, ProcessEntry, ProcessEnvEntry,
    RawEtwEvent, ThreadEntry, UnsupportedProcBackend, decode_kernel_file_events, decode_kernel_process_events,
    parse_peb_environment_block, query_with_timeout,
};
pub use mock::MockProcBackend;
pub use providers::{all_proc_actions, all_proc_actions_with_rollback, all_proc_providers};

pub fn default_proc_backend(cfg: Sys2RustConfig) -> Arc<dyn ProcBackend> {
    if cfg.offline_fixture_dir.is_some() {
        return Arc::new(MockProcBackend::new());
    }
    #[cfg(windows)]
    {
        Arc::new(live_win32::LiveProcBackend::new(cfg))
    }
    #[cfg(not(windows))]
    {
        Arc::new(UnsupportedProcBackend)
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use sys2rust_core::Sys2RustError;

    use super::*;

    #[test]
    fn unsupported_proc_backend_returns_not_supported() {
        let backend = UnsupportedProcBackend;
        assert!(matches!(backend.list_processes(), Err(Sys2RustError::NotSupported(_))));
        assert!(matches!(
            backend.terminate_process(4200, 1, true),
            Err(Sys2RustError::NotSupported(_))
        ));
    }

    #[test]
    fn default_proc_backend_honors_offline_fixture_dir() {
        let cfg = Sys2RustConfig {
            offline_fixture_dir: Some(PathBuf::from(".")),
            ..Sys2RustConfig::default()
        };
        let backend = default_proc_backend(cfg);
        assert!(!backend.list_processes().unwrap().is_empty());
    }
}
