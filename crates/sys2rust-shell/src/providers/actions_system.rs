use std::sync::Arc;

use guap_mcp::{ActionCommand, ActionRiskLevel, McpToolError, RollbackSnapshot, RollbackStore};
use serde_json::{Value, json};

use super::actions_registry::{finalize_rollback_snapshot, rollback_response, validate_rollback_snapshot};
use crate::backend::{DesktopIconPosition, ShellBackend};

pub struct ShellComCleanOrphanAction {
    pub(super) backend: Arc<dyn ShellBackend>,
    pub(super) rollback_store: Arc<RollbackStore>,
}
impl ActionCommand for ShellComCleanOrphanAction {
    fn command_id(&self) -> &'static str {
        "shell_com_clean_orphan"
    }
    fn description(&self) -> &'static str {
        "Remove an orphaned COM DLL registration whose target DLL no longer exists on disk"
    }
    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::Mutating
    }
    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": { "dll_path": { "type": "string" } },
            "required": ["dll_path"],
            "additionalProperties": false
        })
    }
    fn execute(&self, args: &Value, dry_run: bool) -> Result<Value, McpToolError> {
        let dll = args
            .get("dll_path")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("missing 'dll_path'".to_string()))?;

        let before = self
            .backend
            .list_com()
            .ok()
            .and_then(|list| list.into_iter().find(|c| c.dll_path.eq_ignore_ascii_case(dll)));
        let before_state = match &before {
            Some(c) => json!({
                "found": true,
                "dll_path": c.dll_path,
                "clsid_count": c.clsid_count,
                "prog_ids": c.prog_ids,
                "type_lib": c.type_lib,
                "arch": c.arch,
            }),
            None => json!({ "found": false, "dll_path": dll }),
        };
        let snapshot = RollbackSnapshot::non_restorable(
            self.command_id(),
            dll,
            before_state,
            format!("Removed orphaned HKCR\\CLSID tree; restore DLL and re-register '{dll}' via regsvr32 if needed"),
        );

        let msg = self.backend.clean_com_orphan(dll, dry_run)?;
        let snapshot = finalize_rollback_snapshot(&self.rollback_store, snapshot, dry_run)?;
        Ok(json!({
            "status": "ok",
            "dry_run": dry_run,
            "message": msg,
            "rollback_snapshot": snapshot,
        }))
    }
}

pub struct ShellUrlProtoToggleAction {
    pub(super) backend: Arc<dyn ShellBackend>,
    pub(super) rollback_store: Arc<RollbackStore>,
}
impl ActionCommand for ShellUrlProtoToggleAction {
    fn command_id(&self) -> &'static str {
        "shell_url_proto_toggle"
    }
    fn description(&self) -> &'static str {
        "Enable or disable a custom URL protocol handler"
    }
    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::Mutating
    }
    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": { "protocol_name": { "type": "string" }, "enable": { "type": "boolean" } },
            "required": ["protocol_name", "enable"],
            "additionalProperties": false
        })
    }
    fn execute(&self, args: &Value, dry_run: bool) -> Result<Value, McpToolError> {
        let proto = args
            .get("protocol_name")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("missing 'protocol_name'".to_string()))?;
        let enable = args
            .get("enable")
            .and_then(Value::as_bool)
            .ok_or_else(|| McpToolError::InvalidParams("missing 'enable'".to_string()))?;

        let before = self
            .backend
            .list_url_proto()
            .ok()
            .and_then(|list| list.into_iter().find(|u| u.protocol_name.eq_ignore_ascii_case(proto)));
        let prev_enabled = before.as_ref().map(|u| !u.disabled).unwrap_or(!enable);
        let before_state = match &before {
            Some(u) => json!({
                "found": true,
                "protocol_name": u.protocol_name,
                "description": u.description,
                "command_line": u.command_line,
                "disabled": u.disabled,
                "registry_key": u.registry_key,
            }),
            None => json!({ "found": false, "protocol_name": proto }),
        };
        let snapshot = RollbackSnapshot::new(
            self.command_id(),
            proto,
            before_state,
            format!("Call shell_url_proto_toggle(protocol_name='{proto}', enable={prev_enabled}) to restore"),
            true,
        );

        let msg = self.backend.toggle_url_proto(proto, enable, dry_run)?;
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
        let proto = snapshot
            .before_state
            .get("protocol_name")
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
            .list_url_proto()?
            .into_iter()
            .find(|u| u.protocol_name.eq_ignore_ascii_case(proto))
            .ok_or_else(|| McpToolError::NotFound(format!("URL protocol '{proto}'")))?;

        let drift_detected = current.disabled != before_disabled;
        let enable_target = !before_disabled;
        let plan = if drift_detected {
            vec![format!("toggle_url_proto('{proto}', enable={enable_target})")]
        } else {
            Vec::new()
        };
        let current_state = json!({
            "protocol_name": current.protocol_name,
            "description": current.description,
            "command_line": current.command_line,
            "disabled": current.disabled,
            "registry_key": current.registry_key,
        });
        let msg = if !drift_detected {
            format!("URL protocol '{proto}' already matches captured before_state (disabled={before_disabled})")
        } else {
            self.backend.toggle_url_proto(proto, enable_target, dry_run)?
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

pub struct ShellAppcompatSetAction {
    pub(super) backend: Arc<dyn ShellBackend>,
    pub(super) rollback_store: Arc<RollbackStore>,
}
impl ActionCommand for ShellAppcompatSetAction {
    fn command_id(&self) -> &'static str {
        "shell_appcompat_set"
    }
    fn description(&self) -> &'static str {
        "Set AppCompatFlags compatibility layers for an executable"
    }
    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::Mutating
    }
    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "exe_path": { "type": "string" },
                "layers": { "type": "string" },
                "scope": { "type": "string", "default": "HKCU" }
            },
            "required": ["exe_path", "layers"],
            "additionalProperties": false
        })
    }
    fn execute(&self, args: &Value, dry_run: bool) -> Result<Value, McpToolError> {
        let exe = args
            .get("exe_path")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("missing 'exe_path'".to_string()))?;
        let layers = args
            .get("layers")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("missing 'layers'".to_string()))?;
        let scope = args.get("scope").and_then(Value::as_str).unwrap_or("HKCU");

        let before = self.backend.list_appcompat().ok().and_then(|list| {
            list.into_iter()
                .find(|a| a.exe_path.eq_ignore_ascii_case(exe) && a.scope.eq_ignore_ascii_case(scope))
        });
        let prev_layers = before.as_ref().map(|a| a.layers.as_str()).unwrap_or("");
        let before_state = json!({
            "existed": before.is_some(),
            "exe_path": exe,
            "scope": scope,
            "previous_layers": prev_layers,
        });
        let snapshot = RollbackSnapshot::new(
            self.command_id(),
            format!("{scope}:{exe}"),
            before_state,
            format!("Call shell_appcompat_set(exe_path='{exe}', layers='{prev_layers}', scope='{scope}') to restore"),
            true,
        );

        let msg = self.backend.set_appcompat(exe, layers, scope, dry_run)?;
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
        validate_rollback_snapshot(self.command_id(), snapshot, false)?;
        let existed = snapshot
            .before_state
            .get("existed")
            .and_then(Value::as_bool)
            .ok_or_else(|| {
                McpToolError::InvalidParams("snapshot missing boolean 'before_state.existed'".to_string())
            })?;
        let exe_path = snapshot
            .before_state
            .get("exe_path")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| McpToolError::InvalidParams("snapshot missing 'before_state.exe_path'".to_string()))?;
        let scope = snapshot
            .before_state
            .get("scope")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| McpToolError::InvalidParams("snapshot missing 'before_state.scope'".to_string()))?;
        let prev_layers = if existed {
            Some(
                snapshot
                    .before_state
                    .get("previous_layers")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        McpToolError::InvalidParams(
                            "snapshot missing string 'before_state.previous_layers'".to_string(),
                        )
                    })?,
            )
        } else {
            None
        };

        let current = self
            .backend
            .list_appcompat()?
            .into_iter()
            .find(|a| a.exe_path.eq_ignore_ascii_case(exe_path) && a.scope.eq_ignore_ascii_case(scope));

        let (drift_detected, plan, msg) = if let Some(prev_layers) = prev_layers {
            let drift = current.as_ref().is_none_or(|c| c.layers != prev_layers);
            let plan = if drift {
                vec![format!("set_appcompat('{exe_path}', '{prev_layers}', '{scope}')")]
            } else {
                Vec::new()
            };
            let msg = if !drift {
                format!("AppCompat '{exe_path}' ({scope}) already matches captured previous_layers")
            } else {
                self.backend.set_appcompat(exe_path, prev_layers, scope, dry_run)?
            };
            (drift, plan, msg)
        } else {
            let drift = current.is_some();
            let plan = if drift {
                vec![format!("delete_appcompat('{exe_path}', '{scope}')")]
            } else {
                Vec::new()
            };
            let msg = if !drift {
                format!("AppCompat '{exe_path}' ({scope}) is already absent")
            } else {
                self.backend.delete_appcompat(exe_path, scope, dry_run)?
            };
            (drift, plan, msg)
        };

        let current_state = match &current {
            Some(c) => json!({
                "existed": true,
                "exe_path": c.exe_path,
                "scope": c.scope,
                "layers": c.layers,
            }),
            None => json!({ "existed": false, "exe_path": exe_path, "scope": scope }),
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

pub struct ShellEnvVarsSetAction {
    pub(super) backend: Arc<dyn ShellBackend>,
    pub(super) rollback_store: Arc<RollbackStore>,
}
impl ActionCommand for ShellEnvVarsSetAction {
    fn command_id(&self) -> &'static str {
        "shell_env_vars_set"
    }
    fn description(&self) -> &'static str {
        "Set a User or System environment variable"
    }
    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::Mutating
    }
    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "scope": { "type": "string", "enum": ["User", "System"] },
                "name": { "type": "string" },
                "value": { "type": "string" }
            },
            "required": ["scope", "name", "value"],
            "additionalProperties": false
        })
    }
    fn execute(&self, args: &Value, dry_run: bool) -> Result<Value, McpToolError> {
        let scope = args
            .get("scope")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("missing 'scope'".to_string()))?;
        let name = args
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("missing 'name'".to_string()))?;
        let val = args
            .get("value")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("missing 'value'".to_string()))?;

        let before = self.backend.list_env_vars().ok().and_then(|list| {
            list.into_iter()
                .find(|e| e.scope.eq_ignore_ascii_case(scope) && e.name.eq_ignore_ascii_case(name))
        });
        let prev_val = before.as_ref().map(|e| e.value.as_str()).unwrap_or("");
        let before_state = json!({
            "existed": before.is_some(),
            "scope": scope,
            "name": name,
            "previous_value": prev_val,
            "registry_key": before.as_ref().map(|e| e.registry_key.as_str()).unwrap_or(""),
        });
        let snapshot = RollbackSnapshot::new(
            self.command_id(),
            format!("{scope}:{name}"),
            before_state,
            format!("Call shell_env_vars_set(scope='{scope}', name='{name}', value='{prev_val}') to restore"),
            true,
        );

        let msg = self.backend.set_env_var(scope, name, val, dry_run)?;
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
        validate_rollback_snapshot(self.command_id(), snapshot, false)?;
        let existed = snapshot
            .before_state
            .get("existed")
            .and_then(Value::as_bool)
            .ok_or_else(|| {
                McpToolError::InvalidParams("snapshot missing boolean 'before_state.existed'".to_string())
            })?;
        let scope = snapshot
            .before_state
            .get("scope")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| McpToolError::InvalidParams("snapshot missing 'before_state.scope'".to_string()))?;
        let name = snapshot
            .before_state
            .get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| McpToolError::InvalidParams("snapshot missing 'before_state.name'".to_string()))?;
        let prev_val = if existed {
            Some(
                snapshot
                    .before_state
                    .get("previous_value")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        McpToolError::InvalidParams("snapshot missing string 'before_state.previous_value'".to_string())
                    })?,
            )
        } else {
            None
        };

        let current = self
            .backend
            .list_env_vars()?
            .into_iter()
            .find(|e| e.scope.eq_ignore_ascii_case(scope) && e.name.eq_ignore_ascii_case(name));

        let (drift_detected, plan, msg) = if let Some(prev_val) = prev_val {
            let drift = current.as_ref().is_none_or(|c| c.value != prev_val);
            let plan = if drift {
                vec![format!("set_env_var('{scope}', '{name}', '{prev_val}')")]
            } else {
                Vec::new()
            };
            let msg = if !drift {
                format!("{scope} env var '{name}' already matches captured previous_value")
            } else {
                self.backend.set_env_var(scope, name, prev_val, dry_run)?
            };
            (drift, plan, msg)
        } else {
            let drift = current.is_some();
            let plan = if drift {
                vec![format!("delete_env_var('{scope}', '{name}')")]
            } else {
                Vec::new()
            };
            let msg = if !drift {
                format!("{scope} env var '{name}' is already absent")
            } else {
                self.backend.delete_env_var(scope, name, dry_run)?
            };
            (drift, plan, msg)
        };

        let current_state = match &current {
            Some(c) => json!({
                "existed": true,
                "scope": c.scope,
                "name": c.name,
                "value": c.value,
                "registry_key": c.registry_key,
            }),
            None => json!({ "existed": false, "scope": scope, "name": name }),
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

pub struct ShellDesktopIconsRestoreAction {
    pub(super) backend: Arc<dyn ShellBackend>,
    pub(super) rollback_store: Arc<RollbackStore>,
}
impl ActionCommand for ShellDesktopIconsRestoreAction {
    fn command_id(&self) -> &'static str {
        "shell_desktop_icons_restore"
    }
    fn description(&self) -> &'static str {
        "Restore saved desktop icon coordinates via LVM_SETITEMPOSITION (MAKELPARAM)"
    }
    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::Mutating
    }
    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": { "profile": { "type": "string", "default": "Workstation" } },
            "additionalProperties": false
        })
    }
    fn execute(&self, args: &Value, dry_run: bool) -> Result<Value, McpToolError> {
        let profile = args.get("profile").and_then(Value::as_str).unwrap_or("Workstation");

        let before_icons = self.backend.list_desktop_icons().unwrap_or_default();
        let before_state = json!({
            "icon_count": before_icons.len(),
            "icons": before_icons.iter().map(|i| json!({
                "icon_name": i.icon_name,
                "x": i.x,
                "y": i.y,
                "monitor": i.monitor,
            })).collect::<Vec<_>>(),
        });
        let snapshot = RollbackSnapshot::new(
            self.command_id(),
            profile,
            before_state,
            "Save captured icon coordinates as a desktop profile INI and invoke shell_desktop_icons_restore",
            true,
        );

        let msg = self.backend.restore_desktop_icons(profile, dry_run)?;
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
        validate_rollback_snapshot(self.command_id(), snapshot, false)?;
        let icons_val = snapshot
            .before_state
            .get("icons")
            .ok_or_else(|| McpToolError::InvalidParams("snapshot missing 'before_state.icons'".to_string()))?;
        let positions: Vec<DesktopIconPosition> = serde_json::from_value(icons_val.clone())
            .map_err(|e| McpToolError::InvalidParams(format!("invalid 'before_state.icons' payload: {e}")))?;

        let current_icons = self.backend.list_desktop_icons()?;
        let drift_detected = positions.iter().any(|pos| {
            current_icons
                .iter()
                .find(|cur| cur.icon_name.eq_ignore_ascii_case(&pos.icon_name))
                .is_none_or(|cur| cur.x != pos.x || cur.y != pos.y || cur.monitor != pos.monitor)
        });
        let plan = if drift_detected {
            vec![format!("apply_desktop_icons({} icon position(s))", positions.len())]
        } else {
            Vec::new()
        };
        let current_state = json!({
            "icon_count": current_icons.len(),
            "icons": current_icons.iter().map(|i| json!({
                "icon_name": i.icon_name,
                "x": i.x,
                "y": i.y,
                "monitor": i.monitor,
            })).collect::<Vec<_>>(),
        });
        let msg = if positions.is_empty() {
            "no captured desktop icon positions to restore".to_string()
        } else if !drift_detected {
            "desktop icon coordinates already match captured before_state".to_string()
        } else {
            self.backend.apply_desktop_icons(&positions, dry_run)?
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

pub struct ShellPrivacyAuditCleanAction {
    pub(super) backend: Arc<dyn ShellBackend>,
    pub(super) rollback_store: Arc<RollbackStore>,
}
impl ActionCommand for ShellPrivacyAuditCleanAction {
    fn command_id(&self) -> &'static str {
        "shell_privacy_audit_clean"
    }
    fn description(&self) -> &'static str {
        "Clean explicitly selected shell privacy categories (requires AllowMutating + confirm_destructive=true)"
    }
    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::Mutating
    }
    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "categories": {
                    "type": "array",
                    "items": { "type": "string" }
                }
            },
            "required": ["categories"],
            "additionalProperties": false
        })
    }
    fn execute(&self, args: &Value, dry_run: bool) -> Result<Value, McpToolError> {
        let cats: Vec<String> = args
            .get("categories")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
            .unwrap_or_default();
        if cats.is_empty() {
            return Err(McpToolError::InvalidParams(
                "missing non-empty 'categories' array".to_string(),
            ));
        }

        let matched_audit: Vec<Value> = self
            .backend
            .audit_privacy()
            .unwrap_or_default()
            .into_iter()
            .filter(|item| cats.iter().any(|c| c.eq_ignore_ascii_case(&item.category)))
            .map(|item| {
                json!({
                    "category": item.category,
                    "location": item.location,
                    "item_count": item.item_count,
                    "total_bytes": item.total_bytes,
                    "sample_entry": item.sample_entry,
                })
            })
            .collect();
        let snapshot = RollbackSnapshot::non_restorable(
            self.command_id(),
            cats.join(","),
            json!({ "categories": cats, "audit_before": matched_audit }),
            "Cleaned shell MRU history and Temp files cannot be automatically restored",
        );

        let msg = self.backend.clean_privacy(&cats, dry_run)?;
        let snapshot = finalize_rollback_snapshot(&self.rollback_store, snapshot, dry_run)?;
        Ok(json!({
            "status": "ok",
            "dry_run": dry_run,
            "message": msg,
            "rollback_snapshot": snapshot,
        }))
    }
}
