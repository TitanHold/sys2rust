use std::sync::Arc;

use guap_mcp::{ActionCommand, ActionRiskLevel, McpToolError, RollbackSnapshot, RollbackStore};
use serde_json::{Value, json};

use crate::backend::ShellBackend;

pub(super) fn finalize_rollback_snapshot(
    store: &RollbackStore,
    snapshot: RollbackSnapshot,
    dry_run: bool,
) -> Result<RollbackSnapshot, McpToolError> {
    if dry_run { Ok(snapshot) } else { store.record(snapshot) }
}

pub(super) fn validate_rollback_snapshot(
    cmd_id: &str,
    snapshot: &RollbackSnapshot,
    require_found: bool,
) -> Result<(), McpToolError> {
    if snapshot.action != cmd_id {
        return Err(McpToolError::InvalidParams(format!(
            "snapshot action '{}' does not match '{cmd_id}'",
            snapshot.action
        )));
    }
    if !snapshot.restorable {
        return Err(McpToolError::InvalidParams(format!(
            "snapshot '{}' for '{cmd_id}' is marked non-restorable",
            snapshot.snapshot_id
        )));
    }
    if require_found && snapshot.before_state.get("found").and_then(Value::as_bool) != Some(true) {
        return Err(McpToolError::InvalidParams(format!(
            "cannot rollback {cmd_id}: target was not found before execution"
        )));
    }
    Ok(())
}

pub(super) fn rollback_response(
    action: &str,
    snapshot: &RollbackSnapshot,
    dry_run: bool,
    drift_detected: bool,
    plan: Vec<String>,
    message: String,
    current_state: Value,
) -> Value {
    json!({
        "status": "ok",
        "dry_run": dry_run,
        "action": action,
        "snapshot_id": snapshot.snapshot_id,
        "target": snapshot.target,
        "drift_detected": drift_detected,
        "plan": plan,
        "message": message,
        "before_state": snapshot.before_state,
        "current_state": current_state,
    })
}

pub struct ShellStartupToggleAction {
    pub(super) backend: Arc<dyn ShellBackend>,
    pub(super) rollback_store: Arc<RollbackStore>,
}
impl ActionCommand for ShellStartupToggleAction {
    fn command_id(&self) -> &'static str {
        "shell_startup_toggle"
    }
    fn description(&self) -> &'static str {
        "Enable or disable a Windows startup entry via StartupApproved"
    }
    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::Mutating
    }
    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": { "entry_name": { "type": "string" }, "enable": { "type": "boolean" } },
            "required": ["entry_name", "enable"],
            "additionalProperties": false
        })
    }
    fn execute(&self, args: &Value, dry_run: bool) -> Result<Value, McpToolError> {
        let name = args
            .get("entry_name")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("missing 'entry_name'".to_string()))?;
        let enable = args
            .get("enable")
            .and_then(Value::as_bool)
            .ok_or_else(|| McpToolError::InvalidParams("missing 'enable'".to_string()))?;

        let before = self
            .backend
            .list_startup()
            .ok()
            .and_then(|list| list.into_iter().find(|s| s.entry_name.eq_ignore_ascii_case(name)));
        let prev_enabled = before.as_ref().map(|s| !s.disabled).unwrap_or(!enable);
        let before_state = match &before {
            Some(s) => json!({
                "found": true,
                "entry_name": s.entry_name,
                "disabled": s.disabled,
                "location": s.location,
                "command_line": s.command_line,
            }),
            None => json!({ "found": false, "entry_name": name }),
        };
        let snapshot = RollbackSnapshot::new(
            self.command_id(),
            name,
            before_state,
            format!("Call shell_startup_toggle(entry_name='{name}', enable={prev_enabled}) to restore"),
            true,
        );

        let msg = self.backend.toggle_startup(name, enable, dry_run)?;
        let snapshot = finalize_rollback_snapshot(&self.rollback_store, snapshot, dry_run)?;
        Ok(json!({
            "status": "ok",
            "dry_run": dry_run,
            "message": msg,
            "rollback_snapshot": snapshot,
        }))
    }

    fn supports_rollback(&self) -> bool {
        true
    }

    fn rollback(&self, snapshot: &RollbackSnapshot, dry_run: bool) -> Result<Value, McpToolError> {
        validate_rollback_snapshot(self.command_id(), snapshot, true)?;
        let entry_name = snapshot
            .before_state
            .get("entry_name")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(snapshot.target.as_str());
        let before_disabled = snapshot
            .before_state
            .get("disabled")
            .and_then(Value::as_bool)
            .ok_or_else(|| McpToolError::InvalidParams("snapshot missing 'before_state.disabled'".to_string()))?;

        let current = self
            .backend
            .list_startup()?
            .into_iter()
            .find(|s| s.entry_name.eq_ignore_ascii_case(entry_name))
            .ok_or_else(|| McpToolError::NotFound(format!("startup entry '{entry_name}'")))?;

        let drift_detected = current.disabled != before_disabled;
        let enable_target = !before_disabled;
        let plan = if drift_detected {
            vec![format!("toggle_startup('{entry_name}', enable={enable_target})")]
        } else {
            Vec::new()
        };
        let current_state = json!({
            "entry_name": current.entry_name,
            "disabled": current.disabled,
            "location": current.location,
            "command_line": current.command_line,
        });
        let msg = if !drift_detected {
            format!("startup entry '{entry_name}' already matches captured before_state (disabled={before_disabled})")
        } else {
            self.backend.toggle_startup(entry_name, enable_target, dry_run)?
        };
        Ok(rollback_response(
            self.command_id(),
            snapshot,
            dry_run,
            drift_detected,
            plan,
            msg,
            current_state,
        ))
    }
}

pub struct ShellStartupDeleteAction {
    pub(super) backend: Arc<dyn ShellBackend>,
    pub(super) rollback_store: Arc<RollbackStore>,
}
impl ActionCommand for ShellStartupDeleteAction {
    fn command_id(&self) -> &'static str {
        "shell_startup_delete"
    }
    fn description(&self) -> &'static str {
        "Delete a Windows startup entry from Run registry key"
    }
    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::Mutating
    }
    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": { "entry_name": { "type": "string" } },
            "required": ["entry_name"],
            "additionalProperties": false
        })
    }
    fn execute(&self, args: &Value, dry_run: bool) -> Result<Value, McpToolError> {
        let name = args
            .get("entry_name")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("missing 'entry_name'".to_string()))?;

        let before = self
            .backend
            .list_startup()
            .ok()
            .and_then(|list| list.into_iter().find(|s| s.entry_name.eq_ignore_ascii_case(name)));
        let (before_state, hint, restorable) = match &before {
            Some(s) => (
                json!({
                    "found": true,
                    "entry_name": s.entry_name,
                    "location": s.location,
                    "command_line": s.command_line,
                    "exe_path": s.exe_path,
                    "disabled": s.disabled,
                    "user": s.user,
                }),
                format!(
                    "Recreate registry value '{}' = '{}' under '{}'",
                    s.entry_name, s.command_line, s.location
                ),
                true,
            ),
            None => (
                json!({ "found": false, "entry_name": name }),
                format!("No pre-existing startup Run value captured for '{name}'"),
                false,
            ),
        };
        let snapshot = RollbackSnapshot::new(self.command_id(), name, before_state, hint, restorable);

        let msg = self.backend.delete_startup(name, dry_run)?;
        let snapshot = finalize_rollback_snapshot(&self.rollback_store, snapshot, dry_run)?;
        Ok(json!({
            "status": "ok",
            "dry_run": dry_run,
            "message": msg,
            "rollback_snapshot": snapshot,
        }))
    }

    fn supports_rollback(&self) -> bool {
        true
    }

    fn rollback(&self, snapshot: &RollbackSnapshot, dry_run: bool) -> Result<Value, McpToolError> {
        validate_rollback_snapshot(self.command_id(), snapshot, true)?;
        let entry_name = snapshot
            .before_state
            .get("entry_name")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(snapshot.target.as_str());
        let location = snapshot
            .before_state
            .get("location")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("snapshot missing 'before_state.location'".to_string()))?;
        let command_line = snapshot
            .before_state
            .get("command_line")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("snapshot missing 'before_state.command_line'".to_string()))?;
        let before_disabled = snapshot
            .before_state
            .get("disabled")
            .and_then(Value::as_bool)
            .ok_or_else(|| {
                McpToolError::InvalidParams("snapshot missing boolean 'before_state.disabled'".to_string())
            })?;

        let current = self
            .backend
            .list_startup()?
            .into_iter()
            .find(|s| s.entry_name.eq_ignore_ascii_case(entry_name));

        let drift_detected = match &current {
            Some(c) => {
                c.command_line != command_line
                    || c.disabled != before_disabled
                    || !c.location.eq_ignore_ascii_case(location)
            }
            None => true,
        };
        let plan = if drift_detected {
            vec![format!(
                "restore_startup_run('{entry_name}', '{location}', '{command_line}', disabled={before_disabled})"
            )]
        } else {
            Vec::new()
        };
        let current_state = match &current {
            Some(c) => json!({
                "found": true,
                "entry_name": c.entry_name,
                "location": c.location,
                "command_line": c.command_line,
                "disabled": c.disabled,
            }),
            None => json!({ "found": false, "entry_name": entry_name }),
        };
        let msg = if !drift_detected {
            format!("startup Run entry '{entry_name}' already matches captured before_state")
        } else {
            self.backend
                .restore_startup_run(entry_name, location, command_line, before_disabled, dry_run)?
        };
        Ok(rollback_response(
            self.command_id(),
            snapshot,
            dry_run,
            drift_detected,
            plan,
            msg,
            current_state,
        ))
    }
}

pub struct ShellUninstallRunAction {
    pub(super) backend: Arc<dyn ShellBackend>,
    pub(super) rollback_store: Arc<RollbackStore>,
}
impl ActionCommand for ShellUninstallRunAction {
    fn command_id(&self) -> &'static str {
        "shell_uninstall_run"
    }
    fn description(&self) -> &'static str {
        "Invoke an installed program's uninstaller"
    }
    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::PrivilegedMutating
    }
    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": { "display_name": { "type": "string" }, "quiet": { "type": "boolean", "default": true } },
            "required": ["display_name"],
            "additionalProperties": false
        })
    }
    fn execute(&self, args: &Value, dry_run: bool) -> Result<Value, McpToolError> {
        let name = args
            .get("display_name")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("missing 'display_name'".to_string()))?;
        let quiet = args.get("quiet").and_then(Value::as_bool).unwrap_or(true);

        let before = self
            .backend
            .list_uninstall()
            .ok()
            .and_then(|list| list.into_iter().find(|u| u.display_name.eq_ignore_ascii_case(name)));
        let before_state = match &before {
            Some(u) => json!({
                "found": true,
                "display_name": u.display_name,
                "version": u.version,
                "publisher": u.publisher,
                "install_location": u.install_location,
                "uninstall_string": u.uninstall_string,
                "registry_key": u.registry_key,
            }),
            None => json!({ "found": false, "display_name": name }),
        };
        let snapshot = RollbackSnapshot::non_restorable(
            self.command_id(),
            name,
            before_state,
            format!("Uninstallation of '{name}' is irreversible; reinstall from original installer if needed"),
        );

        let msg = self.backend.run_uninstall(name, quiet, dry_run)?;
        let snapshot = finalize_rollback_snapshot(&self.rollback_store, snapshot, dry_run)?;
        Ok(json!({
            "status": "ok",
            "dry_run": dry_run,
            "message": msg,
            "rollback_snapshot": snapshot,
        }))
    }
}

pub struct ShellShellexToggleAction {
    pub(super) backend: Arc<dyn ShellBackend>,
    pub(super) rollback_store: Arc<RollbackStore>,
}
impl ActionCommand for ShellShellexToggleAction {
    fn command_id(&self) -> &'static str {
        "shell_shellex_toggle"
    }
    fn description(&self) -> &'static str {
        "Enable or disable an Explorer shell extension by CLSID"
    }
    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::Mutating
    }
    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": { "clsid": { "type": "string" }, "enable": { "type": "boolean" } },
            "required": ["clsid", "enable"],
            "additionalProperties": false
        })
    }
    fn execute(&self, args: &Value, dry_run: bool) -> Result<Value, McpToolError> {
        let clsid = args
            .get("clsid")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("missing 'clsid'".to_string()))?;
        let enable = args
            .get("enable")
            .and_then(Value::as_bool)
            .ok_or_else(|| McpToolError::InvalidParams("missing 'enable'".to_string()))?;

        let before = self
            .backend
            .list_shellex()
            .ok()
            .and_then(|list| list.into_iter().find(|s| s.clsid.eq_ignore_ascii_case(clsid)));
        let prev_enabled = before.as_ref().map(|s| !s.disabled).unwrap_or(!enable);
        let before_state = match &before {
            Some(s) => json!({
                "found": true,
                "clsid": s.clsid,
                "extension_name": s.extension_name,
                "disabled": s.disabled,
                "filename": s.filename,
            }),
            None => json!({ "found": false, "clsid": clsid }),
        };
        let snapshot = RollbackSnapshot::new(
            self.command_id(),
            clsid,
            before_state,
            format!("Call shell_shellex_toggle(clsid='{clsid}', enable={prev_enabled}) to restore"),
            true,
        );

        let msg = self.backend.toggle_shellex(clsid, enable, dry_run)?;
        let snapshot = finalize_rollback_snapshot(&self.rollback_store, snapshot, dry_run)?;
        Ok(json!({
            "status": "ok",
            "dry_run": dry_run,
            "message": msg,
            "rollback_snapshot": snapshot,
        }))
    }

    fn supports_rollback(&self) -> bool {
        true
    }

    fn rollback(&self, snapshot: &RollbackSnapshot, dry_run: bool) -> Result<Value, McpToolError> {
        validate_rollback_snapshot(self.command_id(), snapshot, true)?;
        let clsid = snapshot
            .before_state
            .get("clsid")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(snapshot.target.as_str());
        let before_disabled = snapshot
            .before_state
            .get("disabled")
            .and_then(Value::as_bool)
            .ok_or_else(|| McpToolError::InvalidParams("snapshot missing 'before_state.disabled'".to_string()))?;

        let current = self
            .backend
            .list_shellex()?
            .into_iter()
            .find(|s| s.clsid.eq_ignore_ascii_case(clsid))
            .ok_or_else(|| McpToolError::NotFound(format!("shell extension '{clsid}'")))?;

        let drift_detected = current.disabled != before_disabled;
        let enable_target = !before_disabled;
        let plan = if drift_detected {
            vec![format!("toggle_shellex('{clsid}', enable={enable_target})")]
        } else {
            Vec::new()
        };
        let current_state = json!({
            "clsid": current.clsid,
            "extension_name": current.extension_name,
            "disabled": current.disabled,
            "filename": current.filename,
        });
        let msg = if !drift_detected {
            format!("shell extension '{clsid}' already matches captured before_state (disabled={before_disabled})")
        } else {
            self.backend.toggle_shellex(clsid, enable_target, dry_run)?
        };
        Ok(rollback_response(
            self.command_id(),
            snapshot,
            dry_run,
            drift_detected,
            plan,
            msg,
            current_state,
        ))
    }
}

pub struct ShellMenuToggleAction {
    pub(super) backend: Arc<dyn ShellBackend>,
    pub(super) rollback_store: Arc<RollbackStore>,
}
impl ActionCommand for ShellMenuToggleAction {
    fn command_id(&self) -> &'static str {
        "shell_menu_toggle"
    }
    fn description(&self) -> &'static str {
        "Enable or disable an Explorer context menu verb"
    }
    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::Mutating
    }
    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": { "menu_key": { "type": "string" }, "enable": { "type": "boolean" } },
            "required": ["menu_key", "enable"],
            "additionalProperties": false
        })
    }
    fn execute(&self, args: &Value, dry_run: bool) -> Result<Value, McpToolError> {
        let key = args
            .get("menu_key")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("missing 'menu_key'".to_string()))?;
        let enable = args
            .get("enable")
            .and_then(Value::as_bool)
            .ok_or_else(|| McpToolError::InvalidParams("missing 'enable'".to_string()))?;

        let before = self.backend.list_menus().ok().and_then(|list| {
            list.into_iter()
                .find(|m| m.menu_key.eq_ignore_ascii_case(key) || m.registry_key.eq_ignore_ascii_case(key))
        });
        let prev_enabled = before.as_ref().map(|m| !m.disabled).unwrap_or(!enable);
        let before_state = match &before {
            Some(m) => json!({
                "found": true,
                "menu_key": m.menu_key,
                "menu_name": m.menu_name,
                "registry_key": m.registry_key,
                "disabled": m.disabled,
            }),
            None => json!({ "found": false, "menu_key": key }),
        };
        let snapshot = RollbackSnapshot::new(
            self.command_id(),
            key,
            before_state,
            format!("Call shell_menu_toggle(menu_key='{key}', enable={prev_enabled}) to restore"),
            true,
        );

        let msg = self.backend.toggle_menu(key, enable, dry_run)?;
        let snapshot = finalize_rollback_snapshot(&self.rollback_store, snapshot, dry_run)?;
        Ok(json!({
            "status": "ok",
            "dry_run": dry_run,
            "message": msg,
            "rollback_snapshot": snapshot,
        }))
    }

    fn supports_rollback(&self) -> bool {
        true
    }

    fn rollback(&self, snapshot: &RollbackSnapshot, dry_run: bool) -> Result<Value, McpToolError> {
        validate_rollback_snapshot(self.command_id(), snapshot, true)?;
        let registry_key = snapshot
            .before_state
            .get("registry_key")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty());
        let menu_key = snapshot
            .before_state
            .get("menu_key")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty());
        let toggle_target = registry_key.or(menu_key).unwrap_or(snapshot.target.as_str());
        let before_disabled = snapshot
            .before_state
            .get("disabled")
            .and_then(Value::as_bool)
            .ok_or_else(|| McpToolError::InvalidParams("snapshot missing 'before_state.disabled'".to_string()))?;

        let current = self
            .backend
            .list_menus()?
            .into_iter()
            .find(|m| {
                registry_key.is_some_and(|rk| m.registry_key.eq_ignore_ascii_case(rk))
                    || menu_key.is_some_and(|mk| m.menu_key.eq_ignore_ascii_case(mk))
                    || m.menu_key.eq_ignore_ascii_case(toggle_target)
                    || m.registry_key.eq_ignore_ascii_case(toggle_target)
            })
            .ok_or_else(|| McpToolError::NotFound(format!("shell menu '{toggle_target}'")))?;

        let drift_detected = current.disabled != before_disabled;
        let enable_target = !before_disabled;
        let plan = if drift_detected {
            vec![format!("toggle_menu('{toggle_target}', enable={enable_target})")]
        } else {
            Vec::new()
        };
        let current_state = json!({
            "menu_key": current.menu_key,
            "menu_name": current.menu_name,
            "registry_key": current.registry_key,
            "disabled": current.disabled,
        });
        let msg = if !drift_detected {
            format!("shell menu '{toggle_target}' already matches captured before_state (disabled={before_disabled})")
        } else {
            self.backend.toggle_menu(toggle_target, enable_target, dry_run)?
        };
        Ok(rollback_response(
            self.command_id(),
            snapshot,
            dry_run,
            drift_detected,
            plan,
            msg,
            current_state,
        ))
    }
}

pub struct ShellNewToggleAction {
    pub(super) backend: Arc<dyn ShellBackend>,
    pub(super) rollback_store: Arc<RollbackStore>,
}
impl ActionCommand for ShellNewToggleAction {
    fn command_id(&self) -> &'static str {
        "shell_menu_new_toggle"
    }
    fn description(&self) -> &'static str {
        "Enable or disable an Explorer 'New' submenu item"
    }
    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::Mutating
    }
    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": { "extension": { "type": "string" }, "enable": { "type": "boolean" } },
            "required": ["extension", "enable"],
            "additionalProperties": false
        })
    }
    fn execute(&self, args: &Value, dry_run: bool) -> Result<Value, McpToolError> {
        let ext = args
            .get("extension")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("missing 'extension'".to_string()))?;
        let enable = args
            .get("enable")
            .and_then(Value::as_bool)
            .ok_or_else(|| McpToolError::InvalidParams("missing 'enable'".to_string()))?;

        let before = self
            .backend
            .list_menu_new()
            .ok()
            .and_then(|list| list.into_iter().find(|m| m.extension.eq_ignore_ascii_case(ext)));
        let prev_enabled = before.as_ref().map(|m| !m.disabled).unwrap_or(!enable);
        let before_state = match &before {
            Some(m) => json!({
                "found": true,
                "extension": m.extension,
                "file_type": m.file_type,
                "template_type": m.template_type,
                "disabled": m.disabled,
                "registry_key": m.registry_key,
            }),
            None => json!({ "found": false, "extension": ext }),
        };
        let snapshot = RollbackSnapshot::new(
            self.command_id(),
            ext,
            before_state,
            format!("Call shell_menu_new_toggle(extension='{ext}', enable={prev_enabled}) to restore"),
            true,
        );

        let msg = self.backend.toggle_menu_new(ext, enable, dry_run)?;
        let snapshot = finalize_rollback_snapshot(&self.rollback_store, snapshot, dry_run)?;
        Ok(json!({
            "status": "ok",
            "dry_run": dry_run,
            "message": msg,
            "rollback_snapshot": snapshot,
        }))
    }

    fn supports_rollback(&self) -> bool {
        true
    }

    fn rollback(&self, snapshot: &RollbackSnapshot, dry_run: bool) -> Result<Value, McpToolError> {
        validate_rollback_snapshot(self.command_id(), snapshot, true)?;
        let ext = snapshot
            .before_state
            .get("extension")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(snapshot.target.as_str());
        let before_disabled = snapshot
            .before_state
            .get("disabled")
            .and_then(Value::as_bool)
            .ok_or_else(|| McpToolError::InvalidParams("snapshot missing 'before_state.disabled'".to_string()))?;

        let current = self
            .backend
            .list_menu_new()?
            .into_iter()
            .find(|m| m.extension.eq_ignore_ascii_case(ext))
            .ok_or_else(|| McpToolError::NotFound(format!("ShellNew '{ext}'")))?;

        let drift_detected = current.disabled != before_disabled;
        let enable_target = !before_disabled;
        let plan = if drift_detected {
            vec![format!("toggle_menu_new('{ext}', enable={enable_target})")]
        } else {
            Vec::new()
        };
        let current_state = json!({
            "extension": current.extension,
            "file_type": current.file_type,
            "template_type": current.template_type,
            "disabled": current.disabled,
            "registry_key": current.registry_key,
        });
        let msg = if !drift_detected {
            format!("ShellNew '{ext}' already matches captured before_state (disabled={before_disabled})")
        } else {
            self.backend.toggle_menu_new(ext, enable_target, dry_run)?
        };
        Ok(rollback_response(
            self.command_id(),
            snapshot,
            dry_run,
            drift_detected,
            plan,
            msg,
            current_state,
        ))
    }
}

pub struct ShellFiletypesEditAction {
    pub(super) backend: Arc<dyn ShellBackend>,
    pub(super) rollback_store: Arc<RollbackStore>,
}
impl ActionCommand for ShellFiletypesEditAction {
    fn command_id(&self) -> &'static str {
        "shell_filetypes_edit"
    }
    fn description(&self) -> &'static str {
        "Update description for a registered file extension"
    }
    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::Mutating
    }
    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": { "extension": { "type": "string" }, "description": { "type": "string" } },
            "required": ["extension", "description"],
            "additionalProperties": false
        })
    }
    fn execute(&self, args: &Value, dry_run: bool) -> Result<Value, McpToolError> {
        let ext = args
            .get("extension")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("missing 'extension'".to_string()))?;
        let desc = args
            .get("description")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("missing 'description'".to_string()))?;

        let before = self
            .backend
            .list_filetypes()
            .ok()
            .and_then(|list| list.into_iter().find(|f| f.extension.eq_ignore_ascii_case(ext)));
        let prev_desc = before.as_ref().map(|f| f.description.as_str()).unwrap_or("");
        let before_state = match &before {
            Some(f) => json!({
                "found": true,
                "extension": f.extension,
                "type_name": f.type_name,
                "description": f.description,
                "mime_type": f.mime_type,
                "open_command": f.open_command,
            }),
            None => json!({ "found": false, "extension": ext }),
        };
        let snapshot = RollbackSnapshot::new(
            self.command_id(),
            ext,
            before_state,
            format!("Call shell_filetypes_edit(extension='{ext}', description='{prev_desc}') to restore"),
            true,
        );

        let msg = self.backend.edit_filetype(ext, desc, dry_run)?;
        let snapshot = finalize_rollback_snapshot(&self.rollback_store, snapshot, dry_run)?;
        Ok(json!({
            "status": "ok",
            "dry_run": dry_run,
            "message": msg,
            "rollback_snapshot": snapshot,
        }))
    }

    fn supports_rollback(&self) -> bool {
        true
    }

    fn rollback(&self, snapshot: &RollbackSnapshot, dry_run: bool) -> Result<Value, McpToolError> {
        validate_rollback_snapshot(self.command_id(), snapshot, true)?;
        let ext = snapshot
            .before_state
            .get("extension")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(snapshot.target.as_str());
        let before_desc = snapshot
            .before_state
            .get("description")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("snapshot missing 'before_state.description'".to_string()))?;

        let current = self
            .backend
            .list_filetypes()?
            .into_iter()
            .find(|f| f.extension.eq_ignore_ascii_case(ext))
            .ok_or_else(|| McpToolError::NotFound(format!("file type '{ext}'")))?;

        let drift_detected = current.description != before_desc;
        let plan = if drift_detected {
            vec![format!("edit_filetype('{ext}', '{before_desc}')")]
        } else {
            Vec::new()
        };
        let current_state = json!({
            "extension": current.extension,
            "type_name": current.type_name,
            "description": current.description,
            "mime_type": current.mime_type,
            "open_command": current.open_command,
        });
        let msg = if !drift_detected {
            format!("file type '{ext}' already matches captured before_state description")
        } else {
            self.backend.edit_filetype(ext, before_desc, dry_run)?
        };
        Ok(rollback_response(
            self.command_id(),
            snapshot,
            dry_run,
            drift_detected,
            plan,
            msg,
            current_state,
        ))
    }
}

pub struct ShellOpenwithToggleAction {
    pub(super) backend: Arc<dyn ShellBackend>,
    pub(super) rollback_store: Arc<RollbackStore>,
}
impl ActionCommand for ShellOpenwithToggleAction {
    fn command_id(&self) -> &'static str {
        "shell_openwith_toggle"
    }
    fn description(&self) -> &'static str {
        "Enable or disable an application in Explorer's 'Open With' list"
    }
    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::Mutating
    }
    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": { "application_name": { "type": "string" }, "enable": { "type": "boolean" } },
            "required": ["application_name", "enable"],
            "additionalProperties": false
        })
    }
    fn execute(&self, args: &Value, dry_run: bool) -> Result<Value, McpToolError> {
        let app = args
            .get("application_name")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("missing 'application_name'".to_string()))?;
        let enable = args
            .get("enable")
            .and_then(Value::as_bool)
            .ok_or_else(|| McpToolError::InvalidParams("missing 'enable'".to_string()))?;

        let before = self
            .backend
            .list_openwith()
            .ok()
            .and_then(|list| list.into_iter().find(|o| o.application_name.eq_ignore_ascii_case(app)));
        let prev_enabled = before.as_ref().map(|o| !o.disabled).unwrap_or(!enable);
        let before_state = match &before {
            Some(o) => json!({
                "found": true,
                "application_name": o.application_name,
                "exe_path": o.exe_path,
                "disabled": o.disabled,
                "registry_key": o.registry_key,
            }),
            None => json!({ "found": false, "application_name": app }),
        };
        let snapshot = RollbackSnapshot::new(
            self.command_id(),
            app,
            before_state,
            format!("Call shell_openwith_toggle(application_name='{app}', enable={prev_enabled}) to restore"),
            true,
        );

        let msg = self.backend.toggle_openwith(app, enable, dry_run)?;
        let snapshot = finalize_rollback_snapshot(&self.rollback_store, snapshot, dry_run)?;
        Ok(json!({
            "status": "ok",
            "dry_run": dry_run,
            "message": msg,
            "rollback_snapshot": snapshot,
        }))
    }

    fn supports_rollback(&self) -> bool {
        true
    }

    fn rollback(&self, snapshot: &RollbackSnapshot, dry_run: bool) -> Result<Value, McpToolError> {
        validate_rollback_snapshot(self.command_id(), snapshot, true)?;
        let app = snapshot
            .before_state
            .get("application_name")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(snapshot.target.as_str());
        let before_disabled = snapshot
            .before_state
            .get("disabled")
            .and_then(Value::as_bool)
            .ok_or_else(|| McpToolError::InvalidParams("snapshot missing 'before_state.disabled'".to_string()))?;

        let current = self
            .backend
            .list_openwith()?
            .into_iter()
            .find(|o| o.application_name.eq_ignore_ascii_case(app))
            .ok_or_else(|| McpToolError::NotFound(format!("OpenWith app '{app}'")))?;

        let drift_detected = current.disabled != before_disabled;
        let enable_target = !before_disabled;
        let plan = if drift_detected {
            vec![format!("toggle_openwith('{app}', enable={enable_target})")]
        } else {
            Vec::new()
        };
        let current_state = json!({
            "application_name": current.application_name,
            "exe_path": current.exe_path,
            "disabled": current.disabled,
            "registry_key": current.registry_key,
        });
        let msg = if !drift_detected {
            format!("OpenWith app '{app}' already matches captured before_state (disabled={before_disabled})")
        } else {
            self.backend.toggle_openwith(app, enable_target, dry_run)?
        };
        Ok(rollback_response(
            self.command_id(),
            snapshot,
            dry_run,
            drift_detected,
            plan,
            msg,
            current_state,
        ))
    }
}
