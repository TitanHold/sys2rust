#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
#![forbid(unsafe_code)]

use guap_gui_iced::{IcedSuiteConfig, run_iced_cockpit, run_iced_suite};
use guap_table::{GuapShellMode, TableProvidersWorkbenchHost, UiPolicyPosture};
use sys2rust_core::{Sys2RustConfig, init_logging};
use sys2rust_mcp::build_suite_wiring;

fn main() -> anyhow::Result<()> {
    init_logging(false);
    let cockpit = std::env::args().any(|a| a == "--cockpit");
    let cfg = Sys2RustConfig::default();
    let wiring = build_suite_wiring(&cfg);
    if cockpit {
        let host = TableProvidersWorkbenchHost::new(
            "sys2rust",
            "sys2rust — Process, Kernel Handle, Firmware & PE/.NET Console",
            UiPolicyPosture::DryRunOnly,
            wiring.providers,
        );
        return run_iced_cockpit(host, GuapShellMode::StandaloneSuite, "sys2rust — 5-Zone Cockpit (Iced)")
            .map_err(|e| anyhow::anyhow!("Iced GUI error: {e}"));
    }
    let suite_cfg = IcedSuiteConfig {
        app_title: "sys2rust — Windows System, Shell & PE Console (Iced)".to_string(),
        dark_mode: true,
        window_size: (1360.0, 820.0),
        forensic_clipboard_locked: false,
    };
    run_iced_suite(suite_cfg, wiring.providers).map_err(|e| anyhow::anyhow!("Iced GUI error: {e}"))
}

#[cfg(test)]
mod tests {
    use guap_export::ExportFormat;
    use guap_gui_iced::{DataGridMessage, IcedDataGrid};
    use sys2rust_mcp::build_synthetic_suite_wiring;

    #[test]
    fn iced_data_grid_drives_all_48_tools_offline() {
        let wiring = build_synthetic_suite_wiring(None);
        assert_eq!(wiring.providers.len(), 48);
        let tool_ids: Vec<String> = wiring.providers.iter().map(|p| p.tool_id().to_string()).collect();

        let tmp = tempfile::tempdir().unwrap();
        let mut grid = IcedDataGrid::new(wiring.providers)
            .with_export_dir(tmp.path().to_path_buf())
            .with_dark_mode(true)
            .with_page_size(200);

        for tid in &tool_ids {
            let _ = grid.update(DataGridMessage::SelectTool(tid.clone()));
            assert_eq!(grid.active_tool_id(), Some(tid.as_str()));
            assert!(!grid.columns().is_empty(), "tool {tid} has empty columns");
            assert!(
                grid.last_error().is_none(),
                "tool {tid} errored: {:?}",
                grid.last_error()
            );
        }

        let _ = grid.update(DataGridMessage::SelectTool("pe_exports".to_string()));
        assert_eq!(grid.total_rows(), 4);
        let _ = grid.update(DataGridMessage::FilterChanged("FooInit".to_string()));
        assert_eq!(grid.total_rows(), 1);
        let _ = grid.update(DataGridMessage::FilterChanged(String::new()));
        let _ = grid.update(DataGridMessage::SortColumn(0));
        let _ = grid.update(DataGridMessage::SelectRow(0));
        let _ = grid.update(DataGridMessage::Export(ExportFormat::Json));
        assert!(grid.last_export_manifest().is_some());
    }

    #[test]
    fn cockpit_host_mounts_48_tools_offline() {
        let wiring = build_synthetic_suite_wiring(None);
        let host = guap_table::TableProvidersWorkbenchHost::new(
            "sys2rust",
            "sys2rust — Process, Kernel Handle, Firmware & PE/.NET Console",
            guap_table::UiPolicyPosture::DryRunOnly,
            wiring.providers,
        );
        let app = guap_gui_iced::IcedCockpitApp::new(host, guap_table::GuapShellMode::StandaloneSuite);
        assert!(!app.state().ai_drawer_open);
        assert!(app.state().current_snapshot.is_some());
    }
}
