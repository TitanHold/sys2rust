#![forbid(unsafe_code)]

use std::path::Path;
use std::sync::Arc;

use guap_mcp::{ActionCommand, McpServerRegistry, PolicyMode, RollbackStore};
use guap_table::{TableData, TableError, TableProvider, TableQuery, TableSchema};
use sys2rust_core::Sys2RustConfig;
use sys2rust_hw::{MockHwBackend, all_hw_actions_with_rollback, all_hw_providers, default_hw_backend};
use sys2rust_pe::{PeTargetSource, all_pe_providers, default_pe_source};
use sys2rust_proc::{MockProcBackend, all_proc_actions_with_rollback, all_proc_providers, default_proc_backend};
use sys2rust_shell::{
    SyntheticShellBackend, all_shell_actions_with_rollback, all_shell_providers, default_shell_backend,
};

/// Create a private per-instance temporary GAC fixture tree dropped when the returned guard drops.
pub fn create_synthetic_gac_dir() -> anyhow::Result<tempfile::TempDir> {
    let tmp = tempfile::Builder::new().prefix("sys2rust-gac-").tempdir()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700))?;
    }
    sys2rust_pe::fixture::create_synthetic_gac_tree(tmp.path())?;
    Ok(tmp)
}

struct GuardedTableProvider {
    inner: Arc<dyn TableProvider>,
    _guard: Arc<tempfile::TempDir>,
}

impl TableProvider for GuardedTableProvider {
    fn tool_id(&self) -> &'static str {
        self.inner.tool_id()
    }

    fn description(&self) -> &'static str {
        self.inner.description()
    }

    fn schema(&self) -> TableSchema {
        self.inner.schema()
    }

    fn query(&self, req: &TableQuery) -> Result<TableData, TableError> {
        self.inner.query(req)
    }
}

fn wrap_pe_providers_with_gac_guard(
    providers: Vec<Arc<dyn TableProvider>>,
    guard: Option<Arc<tempfile::TempDir>>,
) -> Vec<Arc<dyn TableProvider>> {
    match guard {
        Some(g) => providers
            .into_iter()
            .map(|p| {
                Arc::new(GuardedTableProvider {
                    inner: p,
                    _guard: Arc::clone(&g),
                }) as Arc<dyn TableProvider>
            })
            .collect(),
        None => providers,
    }
}

#[derive(Clone)]
pub struct SuiteWiring {
    pub providers: Vec<Arc<dyn TableProvider>>,
    pub actions: Vec<Arc<dyn ActionCommand>>,
    pub rollback_store: Arc<RollbackStore>,
}

pub fn build_suite_wiring(cfg: &Sys2RustConfig) -> SuiteWiring {
    build_suite_wiring_with_rollback_store(cfg, Arc::new(RollbackStore::in_memory()))
}

pub fn build_suite_wiring_with_rollback_store(cfg: &Sys2RustConfig, rollback_store: Arc<RollbackStore>) -> SuiteWiring {
    let mut providers = Vec::with_capacity(48);
    let mut actions = Vec::with_capacity(22);

    let proc_backend = default_proc_backend(cfg.clone());
    providers.extend(all_proc_providers(Arc::clone(&proc_backend)));
    actions.extend(all_proc_actions_with_rollback(
        proc_backend,
        Arc::clone(&rollback_store),
    ));

    let hw_backend = default_hw_backend(cfg.clone());
    providers.extend(all_hw_providers(Arc::clone(&hw_backend), cfg.clone()));
    actions.extend(all_hw_actions_with_rollback(hw_backend, Arc::clone(&rollback_store)));

    let shell_backend = default_shell_backend(cfg.clone());
    providers.extend(all_shell_providers(Arc::clone(&shell_backend)));
    actions.extend(all_shell_actions_with_rollback(
        shell_backend,
        Arc::clone(&rollback_store),
    ));

    let mut gac_guard: Option<Arc<tempfile::TempDir>> = None;
    let pe_source = if let Some(ref offline_dir) = cfg.offline_fixture_dir {
        let gac_root = if offline_dir.join("gac").exists() {
            offline_dir.join("gac")
        } else if offline_dir != Path::new(".") && offline_dir.exists() {
            offline_dir.clone()
        } else {
            let dir = create_synthetic_gac_dir().expect("create private synthetic GAC tempdir");
            let path = dir.path().to_path_buf();
            gac_guard = Some(Arc::new(dir));
            path
        };
        if let Some(ref target) = cfg.pe_target {
            default_pe_source(Some(target.clone()), Some(gac_root))
        } else {
            Arc::new(PeTargetSource::Bytes {
                label: "synthetic_fixture.dll".to_string(),
                bytes: sys2rust_pe::fixture::build_synthetic_pe32_dll(),
                gac_root: Some(gac_root),
            })
        }
    } else {
        default_pe_source(cfg.pe_target.clone(), None)
    };
    providers.extend(wrap_pe_providers_with_gac_guard(all_pe_providers(pe_source), gac_guard));

    SuiteWiring {
        providers,
        actions,
        rollback_store,
    }
}

pub fn build_synthetic_suite_wiring(pe_bytes: Option<Vec<u8>>) -> SuiteWiring {
    build_synthetic_suite_wiring_with_rollback_store(pe_bytes, Arc::new(RollbackStore::in_memory()))
}

pub fn build_synthetic_suite_wiring_with_rollback_store(
    pe_bytes: Option<Vec<u8>>,
    rollback_store: Arc<RollbackStore>,
) -> SuiteWiring {
    let mut providers = Vec::with_capacity(48);
    let mut actions = Vec::with_capacity(22);

    let proc_backend = Arc::new(MockProcBackend::new());
    providers.extend(all_proc_providers(proc_backend.clone()));
    actions.extend(all_proc_actions_with_rollback(
        proc_backend,
        Arc::clone(&rollback_store),
    ));

    let hw_backend = Arc::new(MockHwBackend::new());
    providers.extend(all_hw_providers(hw_backend.clone(), Sys2RustConfig::default()));
    actions.extend(all_hw_actions_with_rollback(hw_backend, Arc::clone(&rollback_store)));

    let shell_backend = Arc::new(SyntheticShellBackend::new());
    providers.extend(all_shell_providers(shell_backend.clone()));
    actions.extend(all_shell_actions_with_rollback(
        shell_backend,
        Arc::clone(&rollback_store),
    ));

    let gac_dir = Arc::new(create_synthetic_gac_dir().expect("create private synthetic GAC tempdir"));
    let pe_src = Arc::new(PeTargetSource::Bytes {
        label: "synthetic_fixture.dll".to_string(),
        bytes: pe_bytes.unwrap_or_else(sys2rust_pe::fixture::build_synthetic_pe32_dll),
        gac_root: Some(gac_dir.path().to_path_buf()),
    });
    providers.extend(wrap_pe_providers_with_gac_guard(
        all_pe_providers(pe_src),
        Some(gac_dir),
    ));

    SuiteWiring {
        providers,
        actions,
        rollback_store,
    }
}

fn open_rollback_store(rollback_dir: Option<&Path>) -> anyhow::Result<Arc<RollbackStore>> {
    match rollback_dir {
        Some(dir) => Ok(Arc::new(RollbackStore::with_dir(dir)?)),
        None => Ok(Arc::new(RollbackStore::in_memory())),
    }
}

pub fn build_sys2rust_registry(policy: PolicyMode, cfg: &Sys2RustConfig) -> McpServerRegistry {
    let wiring = build_suite_wiring(cfg);
    registry_from_wiring(policy, wiring)
}

pub fn build_sys2rust_registry_with_rollback_dir(
    policy: PolicyMode,
    cfg: &Sys2RustConfig,
    rollback_dir: Option<&Path>,
) -> anyhow::Result<McpServerRegistry> {
    let store = open_rollback_store(rollback_dir)?;
    let wiring = build_suite_wiring_with_rollback_store(cfg, store);
    Ok(registry_from_wiring(policy, wiring))
}

pub fn registry_from_wiring(policy: PolicyMode, wiring: SuiteWiring) -> McpServerRegistry {
    let mut reg = McpServerRegistry::new(policy)
        .with_server_info("sys2rust", env!("CARGO_PKG_VERSION"))
        .with_rollback_store(wiring.rollback_store);
    for provider in wiring.providers {
        reg.register_table(provider);
    }
    for action in wiring.actions {
        reg.register_action(action);
    }
    reg
}

pub fn print_tools_manifest_json(policy: PolicyMode, cfg: &Sys2RustConfig) -> anyhow::Result<String> {
    let reg = build_sys2rust_registry(policy, cfg);
    Ok(serde_json::to_string_pretty(&reg.list_tools())?)
}

pub fn serve_mcp_stdio(policy: PolicyMode, cfg: &Sys2RustConfig) -> anyhow::Result<()> {
    serve_mcp_stdio_with_rollback_dir(policy, cfg, None)
}

pub fn serve_mcp_stdio_with_rollback_dir(
    policy: PolicyMode,
    cfg: &Sys2RustConfig,
    rollback_dir: Option<&Path>,
) -> anyhow::Result<()> {
    let reg = build_sys2rust_registry_with_rollback_dir(policy, cfg, rollback_dir)?;
    reg.serve_stdio()
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use guap_mcp::MCP_PROTOCOL_VERSION;
    use serde_json::{Value, json};

    use super::*;

    #[test]
    fn registers_all_48_tables_and_enforces_32003_policy_gates() {
        let wiring = build_synthetic_suite_wiring(None);
        assert_eq!(wiring.providers.len(), 48, "expected exactly 48 TableProviders");
        assert_eq!(wiring.actions.len(), 22, "expected 22 ActionCommands");
        let rollback_store = Arc::clone(&wiring.rollback_store);

        let mut reg = registry_from_wiring(PolicyMode::ReadOnlyOnly, wiring);

        // Verify initialize handshake (2024-11-05)
        let init_resp = reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": MCP_PROTOCOL_VERSION }
            }))
            .unwrap();
        assert_eq!(init_resp["result"]["protocolVersion"], json!(MCP_PROTOCOL_VERSION));
        assert_eq!(
            init_resp["result"]["capabilities"]["experimental"]["guapRollback"],
            json!(true)
        );

        // Verify tools/list returns all 48 tables + 22 actions = 70 MCP tools
        let list_resp = reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/list"
            }))
            .unwrap();
        let tools = list_resp["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 70);

        // Verify ReadOnlyOnly blocks mutating tools with -32003 even if confirm_destructive=true
        let blocked_ro = reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "shell_privacy_audit_clean",
                    "arguments": { "categories": ["Temp"], "confirm_destructive": true }
                }
            }))
            .unwrap();
        assert_eq!(blocked_ro["error"]["code"], json!(-32003));

        // Verify AllowMutating still blocks without confirm_destructive=true
        reg.set_policy(PolicyMode::AllowMutating);
        let blocked_unconfirmed = reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "proc_terminate",
                    "arguments": { "pid": 4200 }
                }
            }))
            .unwrap();
        assert_eq!(blocked_unconfirmed["error"]["code"], json!(-32003));

        // Verify AllowMutating + confirm_destructive=true + dry_run=true succeeds
        let dry_ok = reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "hw_service_control",
                    "arguments": {
                        "service_name": "Spooler",
                        "action": "stop",
                        "confirm_destructive": true,
                        "dry_run": true
                    }
                }
            }))
            .unwrap();
        assert!(dry_ok.get("error").is_none());
        let text = dry_ok["result"]["content"][0]["text"].as_str().unwrap();
        let parsed: Value = serde_json::from_str(text).unwrap();
        assert_eq!(parsed["dry_run"], json!(true));
        assert!(parsed.get("rollback_snapshot").is_some());
        assert!(rollback_store.is_empty().unwrap());

        // Verify DryRunOnly allows dry_run=true and blocks live mutations even with confirm_destructive=true
        reg.set_policy(PolicyMode::DryRunOnly);
        let dry_only_preview = reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 51,
                "method": "tools/call",
                "params": {
                    "name": "hw_service_control",
                    "arguments": {
                        "service_name": "Spooler",
                        "action": "stop",
                        "dry_run": true
                    }
                }
            }))
            .unwrap();
        assert!(dry_only_preview.get("error").is_none());
        let dry_only_blocked = reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 52,
                "method": "tools/call",
                "params": {
                    "name": "hw_service_control",
                    "arguments": {
                        "service_name": "Spooler",
                        "action": "stop",
                        "confirm_destructive": true,
                        "dry_run": false
                    }
                }
            }))
            .unwrap();
        assert_eq!(dry_only_blocked["error"]["code"], json!(-32003));
        assert!(rollback_store.is_empty().unwrap());

        // Verify live AllowMutating call records a RollbackSnapshot in the shared RollbackStore
        reg.set_policy(PolicyMode::AllowMutating);
        let applied = reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 53,
                "method": "tools/call",
                "params": {
                    "name": "hw_service_control",
                    "arguments": {
                        "service_name": "Spooler",
                        "action": "stop",
                        "confirm_destructive": true,
                        "dry_run": false
                    }
                }
            }))
            .unwrap();
        assert!(applied.get("error").is_none());
        let applied_text = applied["result"]["content"][0]["text"].as_str().unwrap();
        let applied_json: Value = serde_json::from_str(applied_text).unwrap();
        let snap_id = applied_json["rollback_snapshot"]["snapshot_id"].as_str().unwrap();
        assert_eq!(rollback_store.len().unwrap(), 1);
        assert!(rollback_store.get(snap_id).unwrap().is_some());

        // Verify ReadOnly table query via tools/call
        let pe_ok = reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "pe_info",
                    "arguments": {}
                }
            }))
            .unwrap();
        assert!(pe_ok.get("error").is_none());
    }

    #[test]
    fn synthetic_gac_root_uses_private_per_instance_tempdir() {
        let dir = create_synthetic_gac_dir().unwrap();
        let root = dir.path().to_path_buf();
        assert!(root.is_dir());
        assert_ne!(
            root.file_name().and_then(|n| n.to_str()),
            Some("sys2rust_synthetic_gac_root")
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&root).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "expected 0700 private tempdir, got {mode:o}");
        }
        drop(dir);
        assert!(
            !root.exists(),
            "expected synthetic GAC tempdir to be cleaned up on drop"
        );
    }

    #[test]
    fn guap_rollback_policy_precedence_and_rollback_dir_persistence() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = Sys2RustConfig {
            allow_mutating: true,
            offline_fixture_dir: Some(PathBuf::from(".")),
            ..Sys2RustConfig::default()
        };
        let mut reg =
            build_sys2rust_registry_with_rollback_dir(PolicyMode::AllowMutating, &cfg, Some(tmp.path())).unwrap();

        let list_resp = reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 100,
                "method": "tools/list"
            }))
            .unwrap();
        assert_eq!(list_resp["result"]["tools"].as_array().unwrap().len(), 70);

        // Execute live mutation (Spooler: Stopped -> Running)
        let exec_resp = reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 101,
                "method": "tools/call",
                "params": {
                    "name": "hw_service_control",
                    "arguments": {
                        "service_name": "Spooler",
                        "action": "start",
                        "confirm_destructive": true,
                        "dry_run": false
                    }
                }
            }))
            .unwrap();
        assert!(exec_resp.get("error").is_none());
        let exec_parsed: Value =
            serde_json::from_str(exec_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        let snapshot_val = exec_parsed["rollback_snapshot"].clone();
        let snapshot_id = snapshot_val["snapshot_id"].as_str().unwrap().to_string();

        // Verify persisted on disk and reloadable via RollbackStore::with_dir
        let expected_file = tmp.path().join(format!("{snapshot_id}.rollback.json"));
        assert!(
            expected_file.is_file(),
            "expected rollback file at {}",
            expected_file.display()
        );
        let reloaded = RollbackStore::with_dir(tmp.path()).unwrap();
        assert_eq!(reloaded.len().unwrap(), 1);
        assert!(reloaded.get(&snapshot_id).unwrap().is_some());

        // Policy precedence on guap/rollback:
        // 1. ReadOnlyOnly -> -32003 (even on dry_run=true or non-restorable snapshot)
        reg.set_policy(PolicyMode::ReadOnlyOnly);
        let ro_err = reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 102,
                "method": "guap/rollback",
                "params": { "snapshot": snapshot_val.clone(), "dry_run": true }
            }))
            .unwrap();
        assert_eq!(ro_err["error"]["code"], json!(-32003));

        // 2. DryRunOnly -> allows dry_run=true, blocks dry_run=false with -32003
        reg.set_policy(PolicyMode::DryRunOnly);
        let dry_ok = reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 103,
                "method": "guap/rollback",
                "params": { "snapshot": snapshot_val.clone(), "dry_run": true }
            }))
            .unwrap();
        assert!(dry_ok.get("error").is_none());
        assert_eq!(dry_ok["result"]["structuredContent"]["dry_run"], json!(true));
        assert_eq!(dry_ok["result"]["structuredContent"]["drift_detected"], json!(true));

        let dry_blocked = reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 104,
                "method": "guap/rollback",
                "params": { "snapshot": snapshot_val.clone(), "confirm_destructive": true, "dry_run": false }
            }))
            .unwrap();
        assert_eq!(dry_blocked["error"]["code"], json!(-32003));

        // 3. AllowMutating without confirm_destructive=true -> -32003
        reg.set_policy(PolicyMode::AllowMutating);
        let unconfirmed = reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 105,
                "method": "guap/rollback",
                "params": { "snapshot": snapshot_val.clone(), "dry_run": false }
            }))
            .unwrap();
        assert_eq!(unconfirmed["error"]["code"], json!(-32003));

        // 4. AllowMutating + confirm_destructive=true -> 200 OK with structuredContent
        let rb_ok = reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 106,
                "method": "guap/rollback",
                "params": { "snapshot": snapshot_val.clone(), "confirm_destructive": true, "dry_run": false }
            }))
            .unwrap();
        assert!(rb_ok.get("error").is_none());
        assert_eq!(rb_ok["result"]["isError"], json!(false));
        assert_eq!(rb_ok["result"]["structuredContent"]["status"], json!("ok"));
        assert_eq!(rb_ok["result"]["structuredContent"]["dry_run"], json!(false));
        assert_eq!(rb_ok["result"]["structuredContent"]["drift_detected"], json!(true));

        // Live rollback atomically consumes the persisted receipt so replay fails closed with -32003.
        assert!(
            !expected_file.exists(),
            "consumed rollback file should be deleted at {}",
            expected_file.display()
        );
        let replay_err = reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 107,
                "method": "guap/rollback",
                "params": { "snapshot": snapshot_val, "confirm_destructive": true, "dry_run": false }
            }))
            .unwrap();
        assert_eq!(replay_err["error"]["code"], json!(-32003));
    }

    #[test]
    fn guap_rollback_authenticates_persisted_snapshot_across_restarts_and_is_single_use() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = Sys2RustConfig {
            allow_mutating: true,
            offline_fixture_dir: Some(PathBuf::from(".")),
            ..Sys2RustConfig::default()
        };

        // Process 1: execute a live mutation and drop the registry to simulate restart.
        let (snapshot_val, snapshot_id) = {
            let reg1 =
                build_sys2rust_registry_with_rollback_dir(PolicyMode::AllowMutating, &cfg, Some(tmp.path())).unwrap();
            let exec_resp = reg1
                .handle_jsonrpc_request(&json!({
                    "jsonrpc": "2.0",
                    "id": 201,
                    "method": "tools/call",
                    "params": {
                        "name": "hw_service_control",
                        "arguments": {
                            "service_name": "Spooler",
                            "action": "start",
                            "confirm_destructive": true,
                            "dry_run": false
                        }
                    }
                }))
                .unwrap();
            assert!(exec_resp.get("error").is_none());
            let exec_parsed: Value =
                serde_json::from_str(exec_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
            let snap = exec_parsed["rollback_snapshot"].clone();
            let id = snap["snapshot_id"].as_str().unwrap().to_string();
            (snap, id)
        };

        let expected_file = tmp.path().join(format!("{snapshot_id}.rollback.json"));
        assert!(expected_file.is_file());

        // Process 2: fresh registry with empty in-memory issued_snapshots authenticates via RollbackStore.
        let reg2 =
            build_sys2rust_registry_with_rollback_dir(PolicyMode::AllowMutating, &cfg, Some(tmp.path())).unwrap();

        // Tampered snapshot must fail closed (-32003) and leave the persisted receipt intact.
        let mut tampered = snapshot_val.clone();
        tampered["before_state"]["status"] = json!("Running");
        let tampered_err = reg2
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 202,
                "method": "guap/rollback",
                "params": { "snapshot": tampered, "confirm_destructive": true, "dry_run": false }
            }))
            .unwrap();
        assert_eq!(tampered_err["error"]["code"], json!(-32003));
        assert!(expected_file.is_file());

        // Untampered persisted snapshot succeeds across process restart and is consumed on disk.
        let rb_ok = reg2
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 203,
                "method": "guap/rollback",
                "params": { "snapshot": snapshot_val.clone(), "confirm_destructive": true, "dry_run": false }
            }))
            .unwrap();
        assert!(rb_ok.get("error").is_none(), "cross-process rollback failed: {rb_ok}");
        assert_eq!(rb_ok["result"]["isError"], json!(false));
        assert_eq!(rb_ok["result"]["structuredContent"]["status"], json!("ok"));
        assert!(!expected_file.exists());

        // Replaying the consumed snapshot on reg2 or a third restarted registry fails closed.
        let replay_same = reg2
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 204,
                "method": "guap/rollback",
                "params": { "snapshot": snapshot_val.clone(), "confirm_destructive": true, "dry_run": false }
            }))
            .unwrap();
        assert_eq!(replay_same["error"]["code"], json!(-32003));

        let reg3 =
            build_sys2rust_registry_with_rollback_dir(PolicyMode::AllowMutating, &cfg, Some(tmp.path())).unwrap();
        let replay_fresh = reg3
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 205,
                "method": "guap/rollback",
                "params": { "snapshot": snapshot_val, "confirm_destructive": true, "dry_run": false }
            }))
            .unwrap();
        assert_eq!(replay_fresh["error"]["code"], json!(-32003));
    }
}
