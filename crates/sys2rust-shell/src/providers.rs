mod actions_registry;
mod actions_system;
mod tables;

use std::sync::Arc;

use guap_mcp::{ActionCommand, RollbackStore};
use guap_table::TableProvider;

pub use actions_registry::{
    ShellFiletypesEditAction, ShellMenuToggleAction, ShellNewToggleAction, ShellOpenwithToggleAction,
    ShellShellexToggleAction, ShellStartupDeleteAction, ShellStartupToggleAction, ShellUninstallRunAction,
};
pub use actions_system::{
    ShellAppcompatSetAction, ShellComCleanOrphanAction, ShellDesktopIconsRestoreAction, ShellEnvVarsSetAction,
    ShellPrivacyAuditCleanAction, ShellUrlProtoToggleAction,
};
pub use tables::{
    ShellAppcompatProvider, ShellAppxProvider, ShellComProvider, ShellDesktopIconsProvider, ShellEnvVarsProvider,
    ShellExtViewProvider, ShellFiletypesProvider, ShellLegacyUninstProvider, ShellMenuProvider, ShellMsiProvider,
    ShellMuiVerProvider, ShellNewMenuProvider, ShellOpenwithProvider, ShellPrivacyAuditProvider, ShellShellexProvider,
    ShellStartupProvider, ShellTaskmgrExtProvider, ShellUninstallProvider, ShellUrlProtoProvider,
};

use crate::backend::ShellBackend;

pub fn all_shell_providers(backend: Arc<dyn ShellBackend>) -> Vec<Arc<dyn TableProvider>> {
    vec![
        Arc::new(ShellStartupProvider::new(Arc::clone(&backend))),
        Arc::new(ShellUninstallProvider::new(Arc::clone(&backend))),
        Arc::new(ShellMsiProvider::new(Arc::clone(&backend))),
        Arc::new(ShellAppxProvider::new(Arc::clone(&backend))),
        Arc::new(ShellLegacyUninstProvider::new(Arc::clone(&backend))),
        Arc::new(ShellShellexProvider::new(Arc::clone(&backend))),
        Arc::new(ShellMenuProvider::new(Arc::clone(&backend))),
        Arc::new(ShellNewMenuProvider::new(Arc::clone(&backend))),
        Arc::new(ShellFiletypesProvider::new(Arc::clone(&backend))),
        Arc::new(ShellOpenwithProvider::new(Arc::clone(&backend))),
        Arc::new(ShellComProvider::new(Arc::clone(&backend))),
        Arc::new(ShellUrlProtoProvider::new(Arc::clone(&backend))),
        Arc::new(ShellAppcompatProvider::new(Arc::clone(&backend))),
        Arc::new(ShellMuiVerProvider::new(Arc::clone(&backend))),
        Arc::new(ShellExtViewProvider::new(Arc::clone(&backend))),
        Arc::new(ShellEnvVarsProvider::new(Arc::clone(&backend))),
        Arc::new(ShellDesktopIconsProvider::new(Arc::clone(&backend))),
        Arc::new(ShellTaskmgrExtProvider::new(Arc::clone(&backend))),
        Arc::new(ShellPrivacyAuditProvider::new(backend)),
    ]
}

pub fn all_shell_actions(backend: Arc<dyn ShellBackend>) -> Vec<Arc<dyn ActionCommand>> {
    all_shell_actions_with_rollback(backend, Arc::new(RollbackStore::in_memory()))
}

pub fn all_shell_actions_with_rollback(
    backend: Arc<dyn ShellBackend>,
    rollback_store: Arc<RollbackStore>,
) -> Vec<Arc<dyn ActionCommand>> {
    vec![
        Arc::new(ShellStartupToggleAction {
            backend: Arc::clone(&backend),
            rollback_store: Arc::clone(&rollback_store),
        }),
        Arc::new(ShellStartupDeleteAction {
            backend: Arc::clone(&backend),
            rollback_store: Arc::clone(&rollback_store),
        }),
        Arc::new(ShellUninstallRunAction {
            backend: Arc::clone(&backend),
            rollback_store: Arc::clone(&rollback_store),
        }),
        Arc::new(ShellShellexToggleAction {
            backend: Arc::clone(&backend),
            rollback_store: Arc::clone(&rollback_store),
        }),
        Arc::new(ShellMenuToggleAction {
            backend: Arc::clone(&backend),
            rollback_store: Arc::clone(&rollback_store),
        }),
        Arc::new(ShellNewToggleAction {
            backend: Arc::clone(&backend),
            rollback_store: Arc::clone(&rollback_store),
        }),
        Arc::new(ShellFiletypesEditAction {
            backend: Arc::clone(&backend),
            rollback_store: Arc::clone(&rollback_store),
        }),
        Arc::new(ShellOpenwithToggleAction {
            backend: Arc::clone(&backend),
            rollback_store: Arc::clone(&rollback_store),
        }),
        Arc::new(ShellComCleanOrphanAction {
            backend: Arc::clone(&backend),
            rollback_store: Arc::clone(&rollback_store),
        }),
        Arc::new(ShellUrlProtoToggleAction {
            backend: Arc::clone(&backend),
            rollback_store: Arc::clone(&rollback_store),
        }),
        Arc::new(ShellAppcompatSetAction {
            backend: Arc::clone(&backend),
            rollback_store: Arc::clone(&rollback_store),
        }),
        Arc::new(ShellEnvVarsSetAction {
            backend: Arc::clone(&backend),
            rollback_store: Arc::clone(&rollback_store),
        }),
        Arc::new(ShellDesktopIconsRestoreAction {
            backend: Arc::clone(&backend),
            rollback_store: Arc::clone(&rollback_store),
        }),
        Arc::new(ShellPrivacyAuditCleanAction {
            backend,
            rollback_store,
        }),
    ]
}

#[cfg(test)]
mod tests {
    use guap_mcp::{McpServerRegistry, McpToolError, PolicyMode, RollbackSnapshot};
    use guap_table::TableQuery;
    use serde_json::{Value, json};

    use super::*;
    use crate::mock::SyntheticShellBackend;
    use crate::parsers::{
        decode_startup_approved, encode_startup_approved, parse_desktop_icons_ini, parse_tray_notify_stream, rot13_str,
        serialize_desktop_icons_ini,
    };

    #[test]
    fn all_19_shell_providers_work_offline() {
        let backend: Arc<dyn ShellBackend> = Arc::new(SyntheticShellBackend::new());
        let providers = all_shell_providers(backend);
        assert_eq!(providers.len(), 19);
        for p in &providers {
            let data = p.query(&TableQuery::default()).unwrap();
            assert!(!data.rows.is_empty(), "provider {} empty", p.tool_id());
        }
    }

    #[test]
    fn startup_approved_tray_rot13_and_desktop_icons_roundtrip() {
        let blob = encode_startup_approved(true, Some(chrono::Utc::now()));
        let decoded = decode_startup_approved(&blob).unwrap();
        assert!(decoded.disabled);
        assert!(decoded.changed_at.is_some());

        let rot = rot13_str(r"C:\Windows\System32\app.exe");
        assert_eq!(rot13_str(&rot), r"C:\Windows\System32\app.exe");

        let tray = parse_tray_notify_stream("IconStreams", &SyntheticShellBackend::synthetic_tray_notify_blob());
        assert_eq!(tray.len(), 1);
        assert_eq!(tray[0].executable, r"C:\Windows\System32\app.exe");
        assert_eq!(tray[0].tip_text, "System Tray Monitor");
        assert_eq!(tray[0].visibility, "Show");

        let icons = parse_desktop_icons_ini(
            "[DesktopIcons]\nProfile=Test\n\n[Icon_0]\nName=MyPC\nX=10\nY=20\nMonitor=Primary\n",
        );
        assert_eq!(icons.len(), 1);
        let ser = serialize_desktop_icons_ini("Test", &icons);
        let round = parse_desktop_icons_ini(&ser);
        assert_eq!(round[0].icon_name, "MyPC");
        assert_eq!(round[0].x, 10);
        assert_eq!(round[0].y, 20);
    }

    #[test]
    fn privacy_audit_and_startup_mutations_enforce_policy_gates() {
        let tmp = tempfile::tempdir().unwrap();
        let tmp_file = tmp.path().join("junk.tmp");
        std::fs::write(&tmp_file, b"temp_bytes").unwrap();

        let backend: Arc<dyn ShellBackend> =
            Arc::new(SyntheticShellBackend::new().with_privacy_temp_dir(tmp.path().to_path_buf()));
        let mut reg = McpServerRegistry::new(PolicyMode::ReadOnlyOnly);
        for p in all_shell_providers(Arc::clone(&backend)) {
            reg.register_table(p);
        }
        for a in all_shell_actions(Arc::clone(&backend)) {
            reg.register_action(a);
        }

        // Denied under ReadOnlyOnly
        let denied = reg
            .dispatch(
                "shell_privacy_audit_clean",
                &json!({ "categories": ["Temp"], "confirm_destructive": true }),
            )
            .unwrap_err();
        assert_eq!(denied.code, -32003);
        assert!(tmp_file.exists());

        // Denied without confirm_destructive
        reg.set_policy(PolicyMode::AllowMutating);
        let unconfirmed = reg
            .dispatch("shell_privacy_audit_clean", &json!({ "categories": ["Temp"] }))
            .unwrap_err();
        assert_eq!(unconfirmed.code, -32003);
        assert!(tmp_file.exists());

        // Dry run preserves file
        let dry = reg
            .dispatch(
                "shell_privacy_audit_clean",
                &json!({ "categories": ["Temp"], "confirm_destructive": true, "dry_run": true }),
            )
            .unwrap();
        assert_eq!(dry["dry_run"], json!(true));
        assert!(tmp_file.exists());

        // Real execution deletes file
        let ok = reg
            .dispatch(
                "shell_privacy_audit_clean",
                &json!({ "categories": ["Temp"], "confirm_destructive": true, "dry_run": false }),
            )
            .unwrap();
        assert_eq!(ok["status"], json!("ok"));
        assert!(!tmp_file.exists());

        // Startup toggle mutation updates provider state
        let _ = reg
            .dispatch(
                "shell_startup_toggle",
                &json!({ "entry_name": "SecurityHealth", "enable": false, "confirm_destructive": true }),
            )
            .unwrap();
        let st = backend.list_startup().unwrap();
        assert!(st.iter().find(|i| i.entry_name == "SecurityHealth").unwrap().disabled);
    }

    #[test]
    fn regression_clean_privacy_validation_and_missing_desktop_profile() {
        use crate::parsers::{resolve_desktop_profile_path, validate_privacy_categories};

        // 1. Unknown privacy categories must be rejected with InvalidArgument
        let err_unknown = validate_privacy_categories(&["UnknownCat".to_string()]).unwrap_err();
        assert!(matches!(err_unknown, sys2rust_core::Sys2RustError::InvalidArgument(_)));
        let err_empty = validate_privacy_categories(&[]).unwrap_err();
        assert!(matches!(err_empty, sys2rust_core::Sys2RustError::InvalidArgument(_)));
        let valid = validate_privacy_categories(&[
            "runmru".to_string(),
            "TypedPaths".to_string(),
            "wordwheelquery".to_string(),
            "TEMP".to_string(),
        ])
        .unwrap();
        assert_eq!(valid, vec!["RunMRU", "TypedPaths", "WordWheelQuery", "Temp"]);

        // 2. Profile path resolution (rejects traversal and external paths)
        let named = resolve_desktop_profile_path("Workstation").unwrap();
        assert!(named.ends_with(std::path::Path::new("desktop_profiles").join("Workstation.ini")));
        assert!(matches!(
            resolve_desktop_profile_path("../outside.ini"),
            Err(sys2rust_core::Sys2RustError::InvalidArgument(_))
        ));

        // 3. LiveWin32ShellBackend checks (safe non-mutating error paths)
        #[cfg(windows)]
        {
            use crate::live_win32::LiveWin32ShellBackend;
            let live = LiveWin32ShellBackend::new(sys2rust_core::Sys2RustConfig::default());

            // Unknown category rejected even in dry_run and live mode
            let clean_err = live.clean_privacy(&["BogusCategory".to_string()], false).unwrap_err();
            assert!(matches!(clean_err, sys2rust_core::Sys2RustError::InvalidArgument(_)));

            // Non-existent desktop icon profile inside desktop_profiles/ returns NotFound
            let restore_err = live
                .restore_desktop_icons("sys2rust_nonexistent_desktop_profile_99999", false)
                .unwrap_err();
            assert!(matches!(restore_err, sys2rust_core::Sys2RustError::NotFound(_)));

            // Path traversal outside desktop_profiles/ returns InvalidArgument
            let trav_err = live.restore_desktop_icons(r"..\outside.ini", false).unwrap_err();
            assert!(matches!(trav_err, sys2rust_core::Sys2RustError::InvalidArgument(_)));
        }
    }

    #[test]
    fn all_14_shell_actions_capture_rollback_snapshots_and_reject_hkcr_hijack() {
        let backend: Arc<dyn ShellBackend> = Arc::new(SyntheticShellBackend::new());
        let store = Arc::new(RollbackStore::in_memory());
        let mut reg = McpServerRegistry::new(PolicyMode::AllowMutating);
        for a in all_shell_actions_with_rollback(Arc::clone(&backend), Arc::clone(&store)) {
            reg.register_action(a);
        }

        // HKCR injection attempt rejected before mutation
        let hijack = reg
            .dispatch(
                "shell_filetypes_edit",
                &json!({
                    "extension": r"exefile\shell\open\command",
                    "description": "pwned",
                    "confirm_destructive": true,
                }),
            )
            .unwrap_err();
        assert_eq!(hijack.code, -32602);
        assert!(store.is_empty().unwrap());

        let cases: Vec<(&str, Value, bool)> = vec![
            (
                "shell_startup_toggle",
                json!({ "entry_name": "SecurityHealth", "enable": false }),
                true,
            ),
            ("shell_startup_delete", json!({ "entry_name": "CustomUpdater" }), true),
            (
                "shell_uninstall_run",
                json!({ "display_name": "Git for Windows", "quiet": true }),
                false,
            ),
            (
                "shell_shellex_toggle",
                json!({ "clsid": "{23170F69-40C1-278A-1000-000100020000}", "enable": false }),
                true,
            ),
            (
                "shell_menu_toggle",
                json!({ "menu_key": "VSCode", "enable": false }),
                true,
            ),
            (
                "shell_menu_new_toggle",
                json!({ "extension": ".txt", "enable": false }),
                true,
            ),
            (
                "shell_filetypes_edit",
                json!({ "extension": ".rs", "description": "Rust File" }),
                true,
            ),
            (
                "shell_openwith_toggle",
                json!({ "application_name": "notepad.exe", "enable": false }),
                true,
            ),
            (
                "shell_com_clean_orphan",
                json!({ "dll_path": r"C:\Missing\orphan_com.dll" }),
                false,
            ),
            (
                "shell_url_proto_toggle",
                json!({ "protocol_name": "customproto", "enable": false }),
                true,
            ),
            (
                "shell_appcompat_set",
                json!({ "exe_path": r"C:\Tools\legacy_app.exe", "layers": "WIN8RTM", "scope": "HKCU" }),
                true,
            ),
            (
                "shell_env_vars_set",
                json!({ "scope": "User", "name": "RUSTUP_HOME", "value": r"C:\rustup" }),
                true,
            ),
            ("shell_desktop_icons_restore", json!({ "profile": "Workstation" }), true),
            ("shell_privacy_audit_clean", json!({ "categories": ["RunMRU"] }), false),
        ];
        assert_eq!(cases.len(), 14);

        for (action_id, mut args, expect_restorable) in cases {
            args["confirm_destructive"] = json!(true);
            args["dry_run"] = json!(false);
            let res = reg.dispatch(action_id, &args).unwrap();
            assert_eq!(res["status"], json!("ok"), "action {action_id} failed");
            assert_eq!(res["rollback_snapshot"]["action"], json!(action_id));
            assert_eq!(res["rollback_snapshot"]["restorable"], json!(expect_restorable));
        }
        assert_eq!(store.len().unwrap(), 14);
    }

    #[test]
    fn shell_actions_roundtrip_rollback_and_non_restorable_rejections() {
        use crate::backend::DesktopIconItem;
        use chrono::Utc;

        let moved_icons = vec![
            DesktopIconItem {
                icon_name: "Recycle Bin".to_string(),
                x: 500,
                y: 500,
                monitor: "Primary".to_string(),
                profile_name: "Workstation".to_string(),
                saved_at: Utc::now(),
            },
            DesktopIconItem {
                icon_name: "sys2rust".to_string(),
                x: 600,
                y: 600,
                monitor: "Primary".to_string(),
                profile_name: "Workstation".to_string(),
                saved_at: Utc::now(),
            },
        ];
        let tmp = tempfile::tempdir().unwrap();
        let tmp_file = tmp.path().join("clean_me.tmp");
        std::fs::write(&tmp_file, b"tmp").unwrap();

        let backend: Arc<dyn ShellBackend> = Arc::new(
            SyntheticShellBackend::new()
                .with_desktop_profile("Workstation", moved_icons)
                .with_privacy_temp_dir(tmp.path().to_path_buf()),
        );
        let store = Arc::new(RollbackStore::in_memory());
        let mut reg = McpServerRegistry::new(PolicyMode::AllowMutating);
        for a in all_shell_actions_with_rollback(Arc::clone(&backend), Arc::clone(&store)) {
            reg.register_action(a);
        }

        // Verify supports_rollback() classification: 11 restorable, 3 irreversible
        let actions = all_shell_actions(Arc::clone(&backend));
        let restorable_ids = [
            "shell_startup_toggle",
            "shell_startup_delete",
            "shell_shellex_toggle",
            "shell_menu_toggle",
            "shell_menu_new_toggle",
            "shell_filetypes_edit",
            "shell_openwith_toggle",
            "shell_url_proto_toggle",
            "shell_appcompat_set",
            "shell_env_vars_set",
            "shell_desktop_icons_restore",
        ];
        for id in restorable_ids {
            assert!(
                actions
                    .iter()
                    .find(|a| a.command_id() == id)
                    .unwrap()
                    .supports_rollback(),
                "{id} must support rollback"
            );
        }
        for id in [
            "shell_uninstall_run",
            "shell_com_clean_orphan",
            "shell_privacy_audit_clean",
        ] {
            assert!(
                !actions
                    .iter()
                    .find(|a| a.command_id() == id)
                    .unwrap()
                    .supports_rollback(),
                "{id} must NOT support rollback"
            );
        }

        let exec_call = |reg: &McpServerRegistry, id: i64, name: &str, mut args: Value| {
            args["confirm_destructive"] = json!(true);
            args["dry_run"] = json!(false);
            let resp = reg
                .handle_jsonrpc_request(&json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "method": "tools/call",
                    "params": { "name": name, "arguments": args }
                }))
                .unwrap();
            assert!(resp.get("error").is_none(), "{name} failed: {resp}");
            let text = resp["result"]["content"][0]["text"].as_str().unwrap();
            let parsed: Value = serde_json::from_str(text).unwrap();
            parsed["rollback_snapshot"].clone()
        };
        let rb_call = |reg: &McpServerRegistry, id: i64, snap: Value, dry_run: bool| {
            reg.handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "guap/rollback",
                "params": { "snapshot": snap, "confirm_destructive": true, "dry_run": dry_run }
            }))
            .unwrap()
        };
        let assert_roundtrip = |reg: &McpServerRegistry, id_base: i64, snap: Value| {
            let dry = rb_call(reg, id_base, snap.clone(), true);
            assert!(dry.get("error").is_none(), "dry rollback failed: {dry}");
            assert_eq!(dry["result"]["structuredContent"]["dry_run"], json!(true));
            assert_eq!(dry["result"]["structuredContent"]["drift_detected"], json!(true));
            let live = rb_call(reg, id_base + 1, snap, false);
            assert!(live.get("error").is_none(), "live rollback failed: {live}");
            assert_eq!(live["result"]["structuredContent"]["dry_run"], json!(false));
            assert_eq!(live["result"]["structuredContent"]["drift_detected"], json!(true));
        };

        // 1. shell_startup_toggle
        let s1 = exec_call(
            &reg,
            10,
            "shell_startup_toggle",
            json!({ "entry_name": "SecurityHealth", "enable": false }),
        );
        assert!(
            backend
                .list_startup()
                .unwrap()
                .iter()
                .find(|i| i.entry_name == "SecurityHealth")
                .unwrap()
                .disabled
        );
        assert_roundtrip(&reg, 100, s1);
        assert!(
            !backend
                .list_startup()
                .unwrap()
                .iter()
                .find(|i| i.entry_name == "SecurityHealth")
                .unwrap()
                .disabled
        );

        // 2. shell_startup_delete (CustomUpdater was disabled=true under HKCU)
        let s2 = exec_call(
            &reg,
            11,
            "shell_startup_delete",
            json!({ "entry_name": "CustomUpdater" }),
        );
        assert!(
            backend
                .list_startup()
                .unwrap()
                .iter()
                .all(|i| i.entry_name != "CustomUpdater")
        );
        assert_roundtrip(&reg, 110, s2);
        let restored_up = backend
            .list_startup()
            .unwrap()
            .into_iter()
            .find(|i| i.entry_name == "CustomUpdater")
            .unwrap();
        assert_eq!(restored_up.command_line, r"C:\Tools\updater.exe --tray");
        assert!(restored_up.disabled);

        // 3. shell_shellex_toggle
        let s3 = exec_call(
            &reg,
            12,
            "shell_shellex_toggle",
            json!({ "clsid": "{23170F69-40C1-278A-1000-000100020000}", "enable": false }),
        );
        assert!(backend.list_shellex().unwrap()[0].disabled);
        assert_roundtrip(&reg, 120, s3);
        assert!(!backend.list_shellex().unwrap()[0].disabled);

        // 4. shell_menu_toggle
        let s4 = exec_call(
            &reg,
            13,
            "shell_menu_toggle",
            json!({ "menu_key": "VSCode", "enable": false }),
        );
        assert!(backend.list_menus().unwrap()[0].disabled);
        assert_roundtrip(&reg, 130, s4);
        assert!(!backend.list_menus().unwrap()[0].disabled);

        // 5. shell_menu_new_toggle
        let s5 = exec_call(
            &reg,
            14,
            "shell_menu_new_toggle",
            json!({ "extension": ".txt", "enable": false }),
        );
        assert!(backend.list_menu_new().unwrap()[0].disabled);
        assert_roundtrip(&reg, 140, s5);
        assert!(!backend.list_menu_new().unwrap()[0].disabled);

        // 6. shell_filetypes_edit
        let s6 = exec_call(
            &reg,
            15,
            "shell_filetypes_edit",
            json!({ "extension": ".rs", "description": "Changed" }),
        );
        assert_eq!(backend.list_filetypes().unwrap()[0].description, "Changed");
        assert_roundtrip(&reg, 150, s6);
        assert_eq!(backend.list_filetypes().unwrap()[0].description, "Rust Source File");

        // 7. shell_openwith_toggle
        let s7 = exec_call(
            &reg,
            16,
            "shell_openwith_toggle",
            json!({ "application_name": "notepad.exe", "enable": false }),
        );
        assert!(backend.list_openwith().unwrap()[0].disabled);
        assert_roundtrip(&reg, 160, s7);
        assert!(!backend.list_openwith().unwrap()[0].disabled);

        // 8. shell_url_proto_toggle
        let s8 = exec_call(
            &reg,
            17,
            "shell_url_proto_toggle",
            json!({ "protocol_name": "customproto", "enable": false }),
        );
        assert!(backend.list_url_proto().unwrap()[0].disabled);
        assert_roundtrip(&reg, 170, s8);
        assert!(!backend.list_url_proto().unwrap()[0].disabled);

        // 9a. shell_appcompat_set (existed=true)
        let s9a = exec_call(
            &reg,
            18,
            "shell_appcompat_set",
            json!({ "exe_path": r"C:\Tools\legacy_app.exe", "layers": "WIN8RTM", "scope": "HKCU" }),
        );
        assert_eq!(s9a["before_state"]["existed"], json!(true));
        assert_eq!(
            backend
                .list_appcompat()
                .unwrap()
                .into_iter()
                .find(|a| a.exe_path == r"C:\Tools\legacy_app.exe" && a.scope == "HKCU")
                .unwrap()
                .layers,
            "WIN8RTM"
        );
        assert_roundtrip(&reg, 180, s9a);
        assert_eq!(
            backend
                .list_appcompat()
                .unwrap()
                .into_iter()
                .find(|a| a.exe_path == r"C:\Tools\legacy_app.exe" && a.scope == "HKCU")
                .unwrap()
                .layers,
            "WIN8RTM RUNASADMIN"
        );

        // 9b. shell_appcompat_set (existed=false -> deleted on rollback!)
        let s9b = exec_call(
            &reg,
            19,
            "shell_appcompat_set",
            json!({ "exe_path": r"C:\Tools\new_app.exe", "layers": "HIGHDPIAWARE", "scope": "HKCU" }),
        );
        assert_eq!(s9b["before_state"]["existed"], json!(false));
        assert!(
            backend
                .list_appcompat()
                .unwrap()
                .iter()
                .any(|a| a.exe_path == r"C:\Tools\new_app.exe")
        );
        assert_roundtrip(&reg, 190, s9b);
        assert!(
            backend
                .list_appcompat()
                .unwrap()
                .iter()
                .all(|a| a.exe_path != r"C:\Tools\new_app.exe")
        );

        // 10a. shell_env_vars_set (existed=true)
        let s10a = exec_call(
            &reg,
            20,
            "shell_env_vars_set",
            json!({ "scope": "User", "name": "RUSTUP_HOME", "value": r"C:\rustup" }),
        );
        assert_eq!(s10a["before_state"]["existed"], json!(true));
        assert_roundtrip(&reg, 200, s10a);
        assert_eq!(
            backend
                .list_env_vars()
                .unwrap()
                .into_iter()
                .find(|e| e.name == "RUSTUP_HOME" && e.scope == "User")
                .unwrap()
                .value,
            r"%USERPROFILE%\.rustup"
        );

        // 10b. shell_env_vars_set (existed=false -> deleted on rollback!)
        let s10b = exec_call(
            &reg,
            21,
            "shell_env_vars_set",
            json!({ "scope": "User", "name": "NEW_TEST_VAR", "value": "test_val" }),
        );
        assert_eq!(s10b["before_state"]["existed"], json!(false));
        assert!(
            backend
                .list_env_vars()
                .unwrap()
                .iter()
                .any(|e| e.name == "NEW_TEST_VAR")
        );
        assert_roundtrip(&reg, 210, s10b);
        assert!(
            backend
                .list_env_vars()
                .unwrap()
                .iter()
                .all(|e| e.name != "NEW_TEST_VAR")
        );

        // 11. shell_desktop_icons_restore
        let s11 = exec_call(
            &reg,
            22,
            "shell_desktop_icons_restore",
            json!({ "profile": "Workstation" }),
        );
        assert_eq!(backend.list_desktop_icons().unwrap()[0].x, 500);
        assert_eq!(backend.list_desktop_icons().unwrap()[1].y, 600);
        assert_roundtrip(&reg, 220, s11);
        let icons_restored = backend.list_desktop_icons().unwrap();
        assert_eq!(icons_restored[0].x, 24);
        assert_eq!(icons_restored[0].y, 24);
        assert_eq!(icons_restored[1].x, 24);
        assert_eq!(icons_restored[1].y, 120);

        // Non-restorable rejections (-32602)
        for (idx, (name, args)) in [
            (
                "shell_uninstall_run",
                json!({ "display_name": "Git for Windows", "quiet": true }),
            ),
            (
                "shell_com_clean_orphan",
                json!({ "dll_path": r"C:\Missing\orphan_com.dll" }),
            ),
            ("shell_privacy_audit_clean", json!({ "categories": ["RunMRU"] })),
        ]
        .into_iter()
        .enumerate()
        {
            let nr_snap = exec_call(&reg, 300 + idx as i64, name, args);
            assert_eq!(nr_snap["restorable"], json!(false));
            let err = rb_call(&reg, 400 + idx as i64, nr_snap, false);
            assert_eq!(err["error"]["code"], json!(-32602), "expected -32602 for {name}");
        }

        // Direct ActionCommand::rollback rejection on found=false
        let startup_toggle = actions
            .iter()
            .find(|a| a.command_id() == "shell_startup_toggle")
            .unwrap();
        let nf_snap = RollbackSnapshot::new(
            "shell_startup_toggle",
            "MissingEntry",
            json!({ "found": false, "entry_name": "MissingEntry" }),
            "n/a",
            true,
        );
        assert!(matches!(
            startup_toggle.rollback(&nf_snap, false),
            Err(McpToolError::InvalidParams(_))
        ));
    }

    #[test]
    fn shell_rollback_rejects_malformed_before_state_without_mutating() {
        let backend: Arc<dyn ShellBackend> = Arc::new(SyntheticShellBackend::new());
        let actions = all_shell_actions(Arc::clone(&backend));

        // 1. shell_appcompat_set: mutate first, then verify malformed before_state rejects and preserves state
        backend
            .set_appcompat(r"C:\Tools\legacy_app.exe", "WIN8RTM", "HKCU", false)
            .unwrap();
        let appcompat_action = actions
            .iter()
            .find(|a| a.command_id() == "shell_appcompat_set")
            .unwrap();

        let appcompat_cases = [
            // Missing previous_layers when existed == true
            json!({
                "existed": true,
                "exe_path": r"C:\Tools\legacy_app.exe",
                "scope": "HKCU",
            }),
            // Non-string previous_layers when existed == true
            json!({
                "existed": true,
                "exe_path": r"C:\Tools\legacy_app.exe",
                "scope": "HKCU",
                "previous_layers": 123,
            }),
            // Missing existed
            json!({
                "exe_path": r"C:\Tools\legacy_app.exe",
                "scope": "HKCU",
                "previous_layers": "WIN8RTM RUNASADMIN",
            }),
            // Missing scope
            json!({
                "existed": true,
                "exe_path": r"C:\Tools\legacy_app.exe",
                "previous_layers": "WIN8RTM RUNASADMIN",
            }),
        ];
        for bad_state in appcompat_cases {
            let snap = RollbackSnapshot::new(
                "shell_appcompat_set",
                r"HKCU:C:\Tools\legacy_app.exe",
                bad_state,
                "n/a",
                true,
            );
            for dry in [true, false] {
                assert!(matches!(
                    appcompat_action.rollback(&snap, dry),
                    Err(McpToolError::InvalidParams(_))
                ));
            }
            let current = backend
                .list_appcompat()
                .unwrap()
                .into_iter()
                .find(|a| a.exe_path == r"C:\Tools\legacy_app.exe" && a.scope == "HKCU")
                .unwrap();
            assert_eq!(current.layers, "WIN8RTM");
        }

        // 2. shell_env_vars_set: mutate first, then verify malformed before_state rejects and preserves state
        backend.set_env_var("User", "RUSTUP_HOME", r"C:\rustup", false).unwrap();
        let env_action = actions.iter().find(|a| a.command_id() == "shell_env_vars_set").unwrap();

        let env_cases = [
            // Missing previous_value when existed == true
            json!({
                "existed": true,
                "scope": "User",
                "name": "RUSTUP_HOME",
            }),
            // Non-string previous_value when existed == true
            json!({
                "existed": true,
                "scope": "User",
                "name": "RUSTUP_HOME",
                "previous_value": null,
            }),
            // Missing existed
            json!({
                "scope": "User",
                "name": "RUSTUP_HOME",
                "previous_value": r"%USERPROFILE%\.rustup",
            }),
        ];
        for bad_state in env_cases {
            let snap = RollbackSnapshot::new("shell_env_vars_set", "User:RUSTUP_HOME", bad_state, "n/a", true);
            for dry in [true, false] {
                assert!(matches!(
                    env_action.rollback(&snap, dry),
                    Err(McpToolError::InvalidParams(_))
                ));
            }
            let current = backend
                .list_env_vars()
                .unwrap()
                .into_iter()
                .find(|e| e.scope == "User" && e.name == "RUSTUP_HOME")
                .unwrap();
            assert_eq!(current.value, r"C:\rustup");
        }

        // 3. shell_startup_delete: delete first, then verify missing disabled rejects without recreating
        backend.delete_startup("CustomUpdater", false).unwrap();
        let startup_delete_action = actions
            .iter()
            .find(|a| a.command_id() == "shell_startup_delete")
            .unwrap();
        let bad_startup_snap = RollbackSnapshot::new(
            "shell_startup_delete",
            "CustomUpdater",
            json!({
                "found": true,
                "entry_name": "CustomUpdater",
                "location": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                "command_line": r"C:\Tools\updater.exe --tray",
            }),
            "n/a",
            true,
        );
        assert!(matches!(
            startup_delete_action.rollback(&bad_startup_snap, false),
            Err(McpToolError::InvalidParams(_))
        ));
        assert!(
            backend
                .list_startup()
                .unwrap()
                .iter()
                .all(|s| s.entry_name != "CustomUpdater")
        );
    }
}
