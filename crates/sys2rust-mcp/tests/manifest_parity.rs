#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use guap_mcp::PolicyMode;
use serde_json::{Value, json};
use sys2rust_mcp::{build_synthetic_suite_wiring, registry_from_wiring};

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn unquote_yaml_scalar(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('\\') => out.push('\\'),
                    Some('"') => out.push('"'),
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(c);
            }
        }
        out
    } else if let Some(inner) = trimmed.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        inner.replace("''", "'")
    } else {
        trimmed.to_string()
    }
}

struct ParsedSmithery {
    entrypoint_command: Option<String>,
    entrypoint_args: Vec<String>,
    build_crate: Option<String>,
    tools: BTreeMap<String, String>,
    tool_count: usize,
}

fn parse_smithery_yaml(raw: &str) -> ParsedSmithery {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Section {
        Top,
        Entrypoint,
        EntrypointArgs,
        Build,
        Tools,
    }

    let mut section = Section::Top;
    let mut entrypoint_command = None;
    let mut entrypoint_args = Vec::new();
    let mut build_crate = None;
    let mut tools = BTreeMap::new();
    let mut tool_count = 0usize;
    let mut current_tool: Option<String> = None;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start_matches(' ').len();
        if indent == 0 {
            if let Some(name) = current_tool.take() {
                panic!("smithery.yaml tool '{name}' is missing description");
            }
            if trimmed == "entrypoint:" {
                section = Section::Entrypoint;
            } else if trimmed == "build:" {
                section = Section::Build;
            } else if trimmed == "tools:" {
                section = Section::Tools;
            } else {
                section = Section::Top;
            }
            continue;
        }

        match section {
            Section::Entrypoint | Section::EntrypointArgs => {
                if indent == 2 {
                    section = Section::Entrypoint;
                    if let Some(val) = trimmed.strip_prefix("command:") {
                        entrypoint_command = Some(unquote_yaml_scalar(val));
                    } else if trimmed == "args:" {
                        section = Section::EntrypointArgs;
                    }
                } else if section == Section::EntrypointArgs && trimmed.starts_with("- ") {
                    entrypoint_args.push(unquote_yaml_scalar(&trimmed[2..]));
                }
            }
            Section::Build => {
                if let Some(val) = trimmed.strip_prefix("crate:") {
                    build_crate = Some(unquote_yaml_scalar(val));
                }
            }
            Section::Tools => {
                if let Some(rest) = trimmed.strip_prefix("- name:") {
                    if let Some(prev) = current_tool.take() {
                        panic!("smithery.yaml tool '{prev}' is missing description");
                    }
                    let name = unquote_yaml_scalar(rest);
                    assert!(!name.is_empty(), "empty tool name in smithery.yaml");
                    tool_count += 1;
                    current_tool = Some(name);
                } else if let Some(rest) = trimmed.strip_prefix("description:") {
                    let name = current_tool
                        .take()
                        .expect("description line without preceding '- name:' in smithery.yaml");
                    let desc = unquote_yaml_scalar(rest);
                    assert!(!desc.is_empty(), "empty description for '{name}' in smithery.yaml");
                    assert!(
                        tools.insert(name.clone(), desc).is_none(),
                        "duplicate tool '{name}' in smithery.yaml"
                    );
                }
            }
            Section::Top => {}
        }
    }

    if let Some(name) = current_tool.take() {
        panic!("smithery.yaml tool '{name}' is missing description");
    }

    ParsedSmithery {
        entrypoint_command,
        entrypoint_args,
        build_crate,
        tools,
        tool_count,
    }
}

#[test]
fn manifest_parity_across_registry_metadata_smithery_and_mcp_json() {
    let root = workspace_root();

    // 1. Parse metadata.json (expect 70 tools: 48 read-only + 22 mutating)
    let metadata_raw = std::fs::read_to_string(root.join("metadata.json")).expect("read metadata.json");
    let metadata: Value = serde_json::from_str(&metadata_raw).expect("parse metadata.json");
    assert_eq!(metadata["mcp_tools_count"], json!(70));
    let meta_tools = metadata["tools"].as_array().expect("metadata.json tools array");
    assert_eq!(meta_tools.len(), 70);

    let mut meta_ro_ids = BTreeSet::new();
    let mut meta_mut_ids = BTreeSet::new();
    let mut meta_summaries = BTreeMap::new();
    for entry in meta_tools {
        let id = entry["id"].as_str().expect("metadata tool id").to_string();
        let ro = entry["readOnly"].as_bool().expect("metadata readOnly bool");
        let is_mut = entry["is_mutating"].as_bool().expect("metadata is_mutating bool");
        assert_eq!(ro, !is_mut, "readOnly/is_mutating mismatch for '{id}'");
        let summary = entry["summary"].as_str().expect("metadata summary").to_string();
        assert!(!summary.trim().is_empty(), "empty metadata summary for '{id}'");
        assert!(
            meta_summaries.insert(id.clone(), summary).is_none(),
            "duplicate metadata tool id '{id}'"
        );
        if ro {
            assert!(meta_ro_ids.insert(id), "duplicate RO metadata tool");
        } else {
            assert!(meta_mut_ids.insert(id), "duplicate mutating metadata tool");
        }
    }
    assert_eq!(meta_ro_ids.len(), 48);
    assert_eq!(meta_mut_ids.len(), 22);
    let meta_all_ids: BTreeSet<String> = meta_summaries.keys().cloned().collect();
    assert_eq!(meta_all_ids.len(), 70);

    // 2. Live MCP registry (48 TableProviders + 22 ActionCommands = 70 tools)
    let wiring = build_synthetic_suite_wiring(None);
    let provider_ids: BTreeSet<String> = wiring.providers.iter().map(|p| p.tool_id().to_string()).collect();
    let action_ids: BTreeSet<String> = wiring.actions.iter().map(|a| a.command_id().to_string()).collect();
    assert_eq!(provider_ids.len(), 48);
    assert_eq!(action_ids.len(), 22);
    assert_eq!(provider_ids, meta_ro_ids, "TableProvider IDs differ from metadata.json");
    assert_eq!(action_ids, meta_mut_ids, "ActionCommand IDs differ from metadata.json");

    let reg = registry_from_wiring(PolicyMode::ReadOnlyOnly, wiring);
    let list_val = reg.list_tools();
    let live_ids: BTreeSet<String> = list_val
        .as_array()
        .expect("registry list_tools() array")
        .iter()
        .map(|t| t["name"].as_str().expect("registry tool name").to_string())
        .collect();
    assert_eq!(live_ids.len(), 70);
    assert_eq!(live_ids, meta_all_ids, "live MCP registry differs from metadata.json");

    let rpc_list = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list"
        }))
        .expect("tools/list response");
    let rpc_ids: BTreeSet<String> = rpc_list["result"]["tools"]
        .as_array()
        .expect("tools/list tools array")
        .iter()
        .map(|t| t["name"].as_str().expect("rpc tool name").to_string())
        .collect();
    assert_eq!(rpc_ids, live_ids);

    // 3. smithery.yaml parity (all 70 tool IDs + exact metadata.json descriptions + entrypoint)
    let smithery_raw = std::fs::read_to_string(root.join("smithery.yaml")).expect("read smithery.yaml");
    let smithery = parse_smithery_yaml(&smithery_raw);
    assert_eq!(smithery.tool_count, 70);
    let smithery_ids: BTreeSet<String> = smithery.tools.keys().cloned().collect();
    assert_eq!(
        smithery_ids, live_ids,
        "smithery.yaml tool IDs differ from live MCP registry"
    );
    assert_eq!(
        smithery_ids, meta_all_ids,
        "smithery.yaml tool IDs differ from metadata.json"
    );
    assert_eq!(
        smithery.tools, meta_summaries,
        "smithery.yaml descriptions differ from metadata.json"
    );
    assert_eq!(smithery.entrypoint_command.as_deref(), Some("sys2rust"));
    assert_eq!(smithery.entrypoint_args, vec!["mcp".to_string()]);
    assert_eq!(smithery.build_crate.as_deref(), Some("sys2rust-cli"));

    // 4. mcp.json parity against smithery.yaml entrypoint, metadata.json binaries, and live serverInfo
    let mcp_raw = std::fs::read_to_string(root.join("mcp.json")).expect("read mcp.json");
    let mcp_json: Value = serde_json::from_str(&mcp_raw).expect("parse mcp.json");
    let server_keys: BTreeSet<String> = mcp_json["mcpServers"]
        .as_object()
        .expect("mcp.json mcpServers object")
        .keys()
        .cloned()
        .collect();
    assert_eq!(server_keys, BTreeSet::from(["sys2rust".to_string()]));

    let mcp_entry = &mcp_json["mcpServers"]["sys2rust"];
    let mcp_cmd = mcp_entry["command"].as_str().expect("mcp.json command");
    let mcp_args: Vec<String> = mcp_entry["args"]
        .as_array()
        .expect("mcp.json args array")
        .iter()
        .map(|v| v.as_str().expect("mcp.json arg string").to_string())
        .collect();
    assert_eq!(Some(mcp_cmd), smithery.entrypoint_command.as_deref());
    assert_eq!(mcp_args, smithery.entrypoint_args);

    let meta_binaries: BTreeSet<String> = metadata["binaries"]
        .as_array()
        .expect("metadata.json binaries array")
        .iter()
        .map(|b| b.as_str().expect("binary string").to_string())
        .collect();
    assert!(meta_binaries.contains(mcp_cmd));

    let init_resp = reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "initialize",
            "params": { "protocolVersion": guap_mcp::MCP_PROTOCOL_VERSION }
        }))
        .expect("initialize response");
    assert_eq!(init_resp["result"]["serverInfo"]["name"], json!(mcp_cmd));
}
