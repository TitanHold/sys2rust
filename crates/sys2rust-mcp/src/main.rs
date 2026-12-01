#![forbid(unsafe_code)]

use std::path::PathBuf;

use clap::Parser;
use guap_mcp::PolicyMode;
use sys2rust_core::{Sys2RustConfig, init_logging};
use sys2rust_mcp::{print_tools_manifest_json, serve_mcp_stdio_with_rollback_dir};

#[derive(Parser, Debug)]
#[command(name = "sys2rust-mcp", version, about = "sys2rust MCP JSON-RPC 2.0 stdio server")]
struct Args {
    /// Print tool schemas as JSON and exit
    #[arg(long)]
    tools: bool,
    /// Enable mutating ActionCommands (still requires confirm_destructive=true)
    #[arg(long)]
    allow_mutating: bool,
    /// Allow dry_run=true previews of mutating actions while blocking live mutations (overrides --allow-mutating)
    #[arg(long)]
    dry_run_only: bool,
    /// Use offline synthetic backends
    #[arg(long)]
    offline: Option<PathBuf>,
    /// Directory for persisted rollback snapshots
    #[arg(long, value_name = "PATH")]
    rollback_dir: Option<PathBuf>,
    /// Verbose stderr logging
    #[arg(short, long)]
    verbose: bool,
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    init_logging(args.verbose);
    let policy = PolicyMode::from_flags(args.allow_mutating, args.dry_run_only);
    let cfg = Sys2RustConfig {
        allow_mutating: policy.allows_live_mutation(),
        offline_fixture_dir: args.offline,
        ..Sys2RustConfig::default()
    };
    if args.tools {
        println!("{}", print_tools_manifest_json(policy, &cfg)?);
        return Ok(());
    }
    serve_mcp_stdio_with_rollback_dir(policy, &cfg, args.rollback_dir.as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rollback_dir_cli_flag() {
        let args =
            Args::try_parse_from(["sys2rust-mcp", "--allow-mutating", "--rollback-dir", "/tmp/sys2rust-rb"]).unwrap();
        assert!(args.allow_mutating);
        assert_eq!(args.rollback_dir, Some(PathBuf::from("/tmp/sys2rust-rb")));

        let default_args = Args::try_parse_from(["sys2rust-mcp"]).unwrap();
        assert_eq!(default_args.rollback_dir, None);
    }
}
