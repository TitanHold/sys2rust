use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use sys2rust_core::binary::{decode_utf16le_nul, filetime_to_datetime, format_guid_le, read_u32_le, read_u64_le};
use sys2rust_core::{Sys2RustError, Sys2RustResult};

use crate::backend::{AppxPkgItem, DesktopIconItem, TrayIconItem};

/// Decoded `Explorer\StartupApproved` 12-byte REG_BINARY entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupApprovedState {
    pub disabled: bool,
    pub changed_at: Option<DateTime<Utc>>,
}

/// Decode `Explorer\StartupApproved\{Run,Run32,StartupFolder}` binary value.
/// Byte 0: even (`0x02`, `0x06`) = enabled; odd (`0x03`, `0x07`, etc.) = disabled.
/// Bytes `4..12`: little-endian Windows FILETIME.
pub fn decode_startup_approved(bytes: &[u8]) -> Option<StartupApprovedState> {
    if bytes.len() < 12 {
        return None;
    }
    let disabled = (bytes[0] & 0x01) != 0;
    let ft = read_u64_le(bytes, 4).unwrap_or(0);
    Some(StartupApprovedState {
        disabled,
        changed_at: filetime_to_datetime(ft),
    })
}

pub fn encode_startup_approved(disabled: bool, changed_at: Option<DateTime<Utc>>) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[0] = if disabled { 0x03 } else { 0x02 };
    if disabled && let Some(dt) = changed_at {
        let ft = sys2rust_core::binary::datetime_to_filetime(dt);
        out[4..12].copy_from_slice(&ft.to_le_bytes());
    }
    out
}

/// Apply ROT13 transformation to ASCII alphabetic characters (used by Windows TrayNotify streams).
pub fn rot13_str(input: &str) -> String {
    input
        .chars()
        .map(|c| match c {
            'A'..='Z' => (((c as u8 - b'A' + 13) % 26) + b'A') as char,
            'a'..='z' => (((c as u8 - b'a' + 13) % 26) + b'a') as char,
            other => other,
        })
        .collect()
}

/// Parse Windows 7–10 `TrayNotify\IconStreams` or `PastIconsStream` binary blobs.
/// 20-byte header followed by 1640-byte records:
/// - `[0..528]`: UTF-16LE NUL-terminated ROT13 executable path
/// - `[528..532]`: `u32` visibility (`0` = OnlyNotifications, `1` = Hide, `2` = Show)
/// - `[532..1044]` (or nearby UTF-16LE): ROT13 tooltip string
/// - `[1044..1060]`: 16-byte GUID (optional)
pub fn parse_tray_notify_stream(stream_name: &str, bytes: &[u8]) -> Vec<TrayIconItem> {
    const HEADER_LEN: usize = 20;
    const RECORD_LEN: usize = 1640;
    if bytes.len() < HEADER_LEN + RECORD_LEN {
        return Vec::new();
    }

    let mut items = Vec::new();
    let mut off = HEADER_LEN;
    while off + RECORD_LEN <= bytes.len() {
        let rec = &bytes[off..off + RECORD_LEN];
        let raw_exe = decode_utf16le_nul(&rec[0..528]);
        let exe = rot13_str(&raw_exe);
        let vis_code = read_u32_le(rec, 528).unwrap_or(0);
        let visibility = match vis_code {
            1 => "Hide".to_string(),
            2 => "Show".to_string(),
            _ => "OnlyNotifications".to_string(),
        };
        let raw_tip = decode_utf16le_nul(&rec[532..1044]);
        let tip = rot13_str(&raw_tip);
        let guid = if let Ok(arr) = <[u8; 16]>::try_from(&rec[1044..1060]) {
            if arr.iter().any(|&b| b != 0) {
                format_guid_le(&arr)
            } else {
                String::new()
            }
        } else {
            String::new()
        };

        if !exe.is_empty() {
            items.push(TrayIconItem {
                executable: exe,
                tip_text: tip,
                guid,
                visibility,
                registry_key: format!(
                    r"HKCU\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\TrayNotify\{stream_name}"
                ),
            });
        }
        off += RECORD_LEN;
    }
    items
}

/// Parse `AppxManifest.xml` using `roxmltree`.
pub fn parse_appx_manifest_xml(install_location: &str, family_name: &str, xml: &str) -> Sys2RustResult<AppxPkgItem> {
    let doc = roxmltree::Document::parse(xml).map_err(|e| Sys2RustError::Parse {
        format: "AppxManifest.xml",
        detail: e.to_string(),
    })?;

    let identity = doc.descendants().find(|n| n.has_tag_name("Identity"));
    let package_name = identity
        .and_then(|n| n.attribute("Name"))
        .unwrap_or("UnknownPackage")
        .to_string();
    let version = identity
        .and_then(|n| n.attribute("Version"))
        .unwrap_or("0.0.0.0")
        .to_string();
    let publisher = identity
        .and_then(|n| n.attribute("Publisher"))
        .unwrap_or("")
        .to_string();
    let architecture = identity
        .and_then(|n| n.attribute("ProcessorArchitecture"))
        .unwrap_or("neutral")
        .to_string();

    let is_framework = doc
        .descendants()
        .find(|n| n.has_tag_name("Framework"))
        .and_then(|n| n.text())
        .is_some_and(|t| t.trim().eq_ignore_ascii_case("true"));

    let app_id = doc
        .descendants()
        .find(|n| n.has_tag_name("Application"))
        .and_then(|n| n.attribute("Id"))
        .unwrap_or("App");

    let app_user_model_id = if family_name.is_empty() {
        format!("{package_name}!{app_id}")
    } else {
        format!("{family_name}!{app_id}")
    };

    Ok(AppxPkgItem {
        package_name,
        family_name: family_name.to_string(),
        version,
        publisher,
        architecture,
        install_location: install_location.to_string(),
        is_framework,
        non_removable: false,
        app_user_model_id,
    })
}

/// Serialize desktop icon positions to desktop icon profile INI text.
pub fn serialize_desktop_icons_ini(profile: &str, icons: &[DesktopIconItem]) -> String {
    let mut out = format!("[DesktopIcons]\nProfile={profile}\nCount={}\n", icons.len());
    for (idx, icon) in icons.iter().enumerate() {
        out.push_str(&format!(
            "\n[Icon_{idx}]\nName={}\nX={}\nY={}\nMonitor={}\n",
            icon.icon_name, icon.x, icon.y, icon.monitor
        ));
    }
    out
}

/// Parse desktop icon profile INI text into `DesktopIconItem`s.
pub fn parse_desktop_icons_ini(ini: &str) -> Vec<DesktopIconItem> {
    let mut profile = "Default".to_string();
    let mut icons = Vec::new();
    let mut cur_section = String::new();
    let mut cur_name: Option<String> = None;
    let mut cur_x: i32 = 0;
    let mut cur_y: i32 = 0;
    let mut cur_mon = "Primary".to_string();
    let now = Utc::now();

    let flush = |icons: &mut Vec<DesktopIconItem>,
                 cur_name: &mut Option<String>,
                 cur_x: &mut i32,
                 cur_y: &mut i32,
                 cur_mon: &mut String,
                 profile: &str| {
        if let Some(name) = cur_name.take() {
            icons.push(DesktopIconItem {
                icon_name: name,
                x: *cur_x,
                y: *cur_y,
                monitor: cur_mon.clone(),
                profile_name: profile.to_string(),
                saved_at: now,
            });
        }
        *cur_x = 0;
        *cur_y = 0;
        *cur_mon = "Primary".to_string();
    };

    for raw in ini.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            if cur_section.starts_with("Icon_") {
                flush(
                    &mut icons,
                    &mut cur_name,
                    &mut cur_x,
                    &mut cur_y,
                    &mut cur_mon,
                    &profile,
                );
            }
            cur_section = line[1..line.len() - 1].to_string();
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            if cur_section == "DesktopIcons" && key.eq_ignore_ascii_case("Profile") {
                profile = val.to_string();
            } else if cur_section.starts_with("Icon_") {
                match key {
                    "Name" => cur_name = Some(val.to_string()),
                    "X" => cur_x = val.parse().unwrap_or(0),
                    "Y" => cur_y = val.parse().unwrap_or(0),
                    "Monitor" => cur_mon = val.to_string(),
                    _ => {}
                }
            }
        }
    }
    if cur_section.starts_with("Icon_") {
        flush(
            &mut icons,
            &mut cur_name,
            &mut cur_x,
            &mut cur_y,
            &mut cur_mon,
            &profile,
        );
    }
    icons
}

/// Validate shell privacy categories (rejects empty or unknown categories).
pub fn validate_privacy_categories(categories: &[String]) -> Sys2RustResult<Vec<&'static str>> {
    if categories.is_empty() {
        return Err(Sys2RustError::InvalidArgument(
            "clean_privacy requires explicit non-empty categories".to_string(),
        ));
    }
    let mut out = Vec::with_capacity(categories.len());
    for cat in categories {
        let canonical = if cat.eq_ignore_ascii_case("RunMRU") {
            "RunMRU"
        } else if cat.eq_ignore_ascii_case("TypedPaths") {
            "TypedPaths"
        } else if cat.eq_ignore_ascii_case("WordWheelQuery") {
            "WordWheelQuery"
        } else if cat.eq_ignore_ascii_case("Temp") {
            "Temp"
        } else {
            return Err(Sys2RustError::InvalidArgument(format!(
                "unknown privacy category '{cat}'; expected one of RunMRU, TypedPaths, WordWheelQuery, Temp"
            )));
        };
        if !out.contains(&canonical) {
            out.push(canonical);
        }
    }
    Ok(out)
}

/// Validate a single Windows registry key/value path segment (no separators, traversal, NUL, or control chars).
pub fn validate_registry_segment<'a>(value: &'a str, label: &str) -> Sys2RustResult<&'a str> {
    if value.is_empty() || value.len() > 255 || value != value.trim() {
        return Err(Sys2RustError::InvalidArgument(format!(
            "invalid {label}: must be 1..=255 characters without leading/trailing whitespace"
        )));
    }
    if value == "."
        || value == ".."
        || value.contains("..")
        || value.contains('\\')
        || value.contains('/')
        || value.contains('\0')
        || value.chars().any(char::is_control)
    {
        return Err(Sys2RustError::InvalidArgument(format!(
            "invalid {label} '{value}': path separators, traversal, NUL, and control characters are forbidden"
        )));
    }
    Ok(value)
}

/// Validate a file extension key under `HKCR` (e.g. `.txt`, `.rs`).
pub fn validate_file_extension(ext: &str) -> Sys2RustResult<&str> {
    validate_registry_segment(ext, "file extension")?;
    if !ext.starts_with('.') || ext.len() < 2 || ext.len() > 64 || ext.ends_with('.') {
        return Err(Sys2RustError::InvalidArgument(format!(
            "invalid file extension '{ext}': expected '.<ext>' (2..=64 chars)"
        )));
    }
    if ext[1..]
        .chars()
        .any(|c| c.is_whitespace() || matches!(c, ':' | '*' | '?' | '"' | '<' | '>' | '|'))
    {
        return Err(Sys2RustError::InvalidArgument(format!(
            "invalid file extension '{ext}': contains disallowed characters"
        )));
    }
    Ok(ext)
}

/// Validate a single-segment ProgID / file-type class name read from or written under `HKCR`.
pub fn validate_prog_id(prog_id: &str) -> Sys2RustResult<&str> {
    validate_registry_segment(prog_id, "ProgID")?;
    if prog_id.starts_with('.')
        || prog_id == "*"
        || prog_id.eq_ignore_ascii_case("CLSID")
        || prog_id.eq_ignore_ascii_case("Applications")
        || prog_id.eq_ignore_ascii_case("Directory")
        || prog_id.eq_ignore_ascii_case("Folder")
        || prog_id.eq_ignore_ascii_case("Drive")
    {
        return Err(Sys2RustError::InvalidArgument(format!(
            "invalid ProgID '{prog_id}': reserved or malformed HKCR class name"
        )));
    }
    Ok(prog_id)
}

/// Validate a braced COM CLSID (`{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}`).
pub fn validate_clsid_braced(clsid: &str) -> Sys2RustResult<&str> {
    let b = clsid.as_bytes();
    let ok = b.len() == 38
        && b[0] == b'{'
        && b[37] == b'}'
        && b[9] == b'-'
        && b[14] == b'-'
        && b[19] == b'-'
        && b[24] == b'-'
        && b.iter().enumerate().all(|(i, &ch)| match i {
            0 | 9 | 14 | 19 | 24 | 37 => true,
            _ => ch.is_ascii_hexdigit(),
        });
    if !ok {
        return Err(Sys2RustError::InvalidArgument(format!(
            "invalid CLSID '{clsid}': expected braced GUID '{{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}}'"
        )));
    }
    Ok(clsid)
}

/// Validate and expand a context-menu key into allowed `HKCR\<ftype>\shell\<verb>` subkey candidates.
pub fn validate_menu_key_targets(menu_key: &str) -> Sys2RustResult<Vec<String>> {
    if menu_key.is_empty()
        || menu_key != menu_key.trim()
        || menu_key.contains('/')
        || menu_key.contains("..")
        || menu_key.contains('\0')
        || menu_key.chars().any(char::is_control)
    {
        return Err(Sys2RustError::InvalidArgument(format!(
            "invalid menu_key '{menu_key}': traversal, forward slashes, NUL, and control characters are forbidden"
        )));
    }

    let stripped = if menu_key
        .get(..5)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(r"HKCR\"))
    {
        &menu_key[5..]
    } else {
        menu_key
    };

    if stripped.contains('\\') {
        let parts: Vec<&str> = stripped.split('\\').collect();
        if parts.len() != 3 || !parts[1].eq_ignore_ascii_case("shell") {
            return Err(Sys2RustError::InvalidArgument(format!(
                "invalid menu_key '{menu_key}': qualified paths must match '<file_type>\\shell\\<verb>'"
            )));
        }
        let ftype = parts[0];
        let valid_ftype = ftype == "*"
            || ftype.eq_ignore_ascii_case("Directory")
            || ftype.eq_ignore_ascii_case("Folder")
            || validate_file_extension(ftype).is_ok()
            || validate_prog_id(ftype).is_ok();
        if !valid_ftype {
            return Err(Sys2RustError::InvalidArgument(format!(
                "invalid file type segment '{ftype}' in menu_key '{menu_key}'"
            )));
        }
        let verb = validate_registry_segment(parts[2], "menu verb")?;
        return Ok(vec![format!(r"{ftype}\shell\{verb}")]);
    }

    let verb = validate_registry_segment(stripped, "menu verb")?;
    Ok(["*", "Directory", "Folder"]
        .into_iter()
        .map(|ft| format!(r"{ft}\shell\{verb}"))
        .collect())
}

/// Validate a single-segment application name under `HKCR\Applications\<app_name>`.
pub fn validate_openwith_app(app_name: &str) -> Sys2RustResult<&str> {
    validate_registry_segment(app_name, "OpenWith application name")?;
    if app_name.contains(':') {
        return Err(Sys2RustError::InvalidArgument(format!(
            "invalid OpenWith application name '{app_name}': ':' is forbidden"
        )));
    }
    Ok(app_name)
}

/// Validate a single-segment URL protocol scheme name under `HKCR\<protocol>`.
pub fn validate_url_protocol(protocol: &str) -> Sys2RustResult<&str> {
    validate_registry_segment(protocol, "URL protocol")?;
    if protocol.len() > 64
        || !protocol.bytes().next().is_some_and(|b| b.is_ascii_alphabetic())
        || !protocol
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        || protocol.eq_ignore_ascii_case("CLSID")
        || protocol.eq_ignore_ascii_case("Applications")
        || protocol.eq_ignore_ascii_case("Directory")
        || protocol.eq_ignore_ascii_case("Folder")
        || protocol.eq_ignore_ascii_case("Drive")
    {
        return Err(Sys2RustError::InvalidArgument(format!(
            "invalid URL protocol '{protocol}': expected single RFC3986 scheme name"
        )));
    }
    Ok(protocol)
}

/// Resolve a desktop icon profile name strictly under
/// `<config_dir>/sys2rust/desktop_profiles/<profile>.ini`, rejecting any path traversal or external paths.
pub fn resolve_desktop_profile_path(profile: &str) -> Sys2RustResult<PathBuf> {
    let trimmed = profile.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains(':')
        || trimmed.contains("..")
        || trimmed.contains('\0')
        || trimmed.chars().any(char::is_control)
        || Path::new(trimmed).is_absolute()
    {
        return Err(Sys2RustError::InvalidArgument(format!(
            "invalid desktop profile '{profile}': must be a profile name inside desktop_profiles/ without path separators or traversal"
        )));
    }

    let stem = if trimmed
        .len()
        .checked_sub(4)
        .and_then(|idx| trimmed.get(idx..))
        .is_some_and(|ext| ext.eq_ignore_ascii_case(".ini"))
    {
        &trimmed[..trimmed.len() - 4]
    } else {
        trimmed
    };

    if stem.is_empty()
        || stem == "."
        || stem.starts_with('.')
        || stem.ends_with('.')
        || !stem
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ' ' | '.'))
    {
        return Err(Sys2RustError::InvalidArgument(format!(
            "invalid desktop profile name '{profile}'"
        )));
    }

    let base_dir = dirs::config_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join("sys2rust")
        .join("desktop_profiles");
    let resolved = base_dir.join(format!("{stem}.ini"));
    if resolved.parent() != Some(base_dir.as_path()) {
        return Err(Sys2RustError::InvalidArgument(format!(
            "desktop profile '{profile}' resolves outside desktop_profiles/"
        )));
    }
    Ok(resolved)
}

pub fn extract_exe_from_cmdline(cmd: &str) -> String {
    let t = cmd.trim();
    if let Some(rest) = t.strip_prefix('"') {
        rest.split('"').next().unwrap_or("").to_string()
    } else {
        t.split_whitespace().next().unwrap_or("").to_string()
    }
}

/// Safely parsed Windows registry `UninstallString` / `QuietUninstallString` ready for `CreateProcessW`
/// with explicit `lpApplicationName` (mitigating `C:\Program.exe` unquoted-path interception, Audit W06).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUninstallCommand {
    /// Exact unquoted absolute `.exe` path for `CreateProcessW` `lpApplicationName`.
    pub application: String,
    /// Trimmed argument tail following the executable token.
    pub arguments: String,
    /// Canonical command line with double-quoted `argv[0]` for `CreateProcessW` `lpCommandLine`.
    pub command_line: String,
}

fn expand_percent_vars_with<F>(input: &str, lookup: F) -> String
where
    F: Fn(&str) -> Option<String>,
{
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(open) = rest.find('%') {
        out.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        if let Some(close) = after.find('%') {
            let name = &after[..close];
            if !name.is_empty()
                && let Some(val) = lookup(name)
            {
                out.push_str(&val);
            } else {
                out.push('%');
                out.push_str(name);
                out.push('%');
            }
            rest = &after[close + 1..];
        } else {
            out.push('%');
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

fn is_unc_path(path: &str) -> bool {
    let b = path.trim_start().as_bytes();
    b.len() >= 2 && matches!(b[0], b'\\' | b'/') && matches!(b[1], b'\\' | b'/')
}

fn is_windows_absolute_path(path: &str) -> bool {
    if is_unc_path(path) {
        return false;
    }
    let b = path.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/')
}

fn contains_parent_traversal(path: &str) -> bool {
    path.split(['\\', '/']).any(|seg| seg == "..")
}

fn find_unquoted_exe_boundary(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    if bytes.len() < 4 {
        return None;
    }
    let mut slash_fallback = None;
    for i in 0..=bytes.len() - 4 {
        if s.get(i..i + 4).is_some_and(|sub| sub.eq_ignore_ascii_case(".exe")) {
            let end = i + 4;
            if end == bytes.len() || bytes[end].is_ascii_whitespace() {
                return Some(end);
            }
            if bytes[end] == b'/' && slash_fallback.is_none() {
                let tail = &s[end + 1..];
                if !tail.contains('\\') && !tail.as_bytes().windows(4).any(|w| w.eq_ignore_ascii_case(b".exe")) {
                    slash_fallback = Some(end);
                }
            }
        }
    }
    slash_fallback
}

/// Parse an `UninstallString` / `QuietUninstallString` against an explicit `System32` directory
/// and environment lookup callback.
pub fn parse_uninstall_command_with<F>(
    raw: &str,
    system32_dir: &Path,
    env_lookup: F,
) -> Sys2RustResult<ParsedUninstallCommand>
where
    F: Fn(&str) -> Option<String>,
{
    if raw.contains('\0') || raw.chars().any(|c| matches!(c, '\r' | '\n')) {
        return Err(Sys2RustError::InvalidArgument(
            "invalid UninstallString: NUL and newline characters are forbidden".to_string(),
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Sys2RustError::InvalidArgument(
            "invalid UninstallString: command is empty".to_string(),
        ));
    }

    let (raw_exe, raw_args) = if let Some(after_quote) = trimmed.strip_prefix('"') {
        let Some(close_idx) = after_quote.find('"') else {
            return Err(Sys2RustError::InvalidArgument(format!(
                "invalid UninstallString '{raw}': unclosed leading quote"
            )));
        };
        let exe_token = after_quote[..close_idx].trim();
        let rest = after_quote[close_idx + 1..].trim();
        (exe_token, rest)
    } else {
        let mut bare_sys_match = None;
        for prefix in ["msiexec.exe", "msiexec", "rundll32.exe", "rundll32"] {
            if trimmed.len() >= prefix.len()
                && trimmed
                    .get(..prefix.len())
                    .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
            {
                let rem = &trimmed[prefix.len()..];
                if rem.is_empty() || rem.starts_with(char::is_whitespace) || rem.starts_with('/') {
                    bare_sys_match = Some((&trimmed[..prefix.len()], rem.trim()));
                    break;
                }
            }
        }
        if let Some(matched) = bare_sys_match {
            matched
        } else if let Some(end_idx) = find_unquoted_exe_boundary(trimmed) {
            (&trimmed[..end_idx], trimmed[end_idx..].trim())
        } else {
            return Err(Sys2RustError::InvalidArgument(format!(
                "invalid or ambiguous unquoted UninstallString '{raw}': expected quoted executable, explicit '.exe' boundary, or msiexec.exe"
            )));
        }
    };

    if raw_exe.is_empty()
        || raw_exe.contains('"')
        || raw_exe.contains('\0')
        || raw_exe.chars().any(|c| matches!(c, '\r' | '\n'))
    {
        return Err(Sys2RustError::InvalidArgument(format!(
            "invalid executable token in UninstallString '{raw}'"
        )));
    }
    if is_unc_path(raw_exe) {
        return Err(Sys2RustError::InvalidArgument(format!(
            "refusing UNC uninstaller path '{raw_exe}'"
        )));
    }

    let expanded_exe = if raw_exe.contains('%') {
        expand_percent_vars_with(raw_exe, &env_lookup)
    } else {
        raw_exe.to_string()
    };
    let expanded_trimmed = expanded_exe.trim();

    if expanded_trimmed.is_empty()
        || expanded_trimmed.contains('"')
        || expanded_trimmed.contains('\0')
        || expanded_trimmed.chars().any(|c| matches!(c, '\r' | '\n'))
    {
        return Err(Sys2RustError::InvalidArgument(format!(
            "invalid expanded executable token in UninstallString '{raw}'"
        )));
    }
    if is_unc_path(expanded_trimmed) {
        return Err(Sys2RustError::InvalidArgument(format!(
            "refusing UNC uninstaller path '{expanded_trimmed}'"
        )));
    }

    let application = if !expanded_trimmed.contains(['\\', '/', ':']) {
        if expanded_trimmed.eq_ignore_ascii_case("msiexec") || expanded_trimmed.eq_ignore_ascii_case("msiexec.exe") {
            system32_dir.join("msiexec.exe").to_string_lossy().into_owned()
        } else if expanded_trimmed.eq_ignore_ascii_case("rundll32")
            || expanded_trimmed.eq_ignore_ascii_case("rundll32.exe")
        {
            system32_dir.join("rundll32.exe").to_string_lossy().into_owned()
        } else {
            return Err(Sys2RustError::InvalidArgument(format!(
                "refusing relative uninstaller executable '{expanded_trimmed}' without absolute path"
            )));
        }
    } else {
        if !is_windows_absolute_path(expanded_trimmed) {
            return Err(Sys2RustError::InvalidArgument(format!(
                "uninstaller path '{expanded_trimmed}' must be an absolute drive path"
            )));
        }
        if contains_parent_traversal(expanded_trimmed) {
            return Err(Sys2RustError::InvalidArgument(format!(
                "uninstaller path '{expanded_trimmed}' must not contain '..' traversal"
            )));
        }
        let has_exe_ext = expanded_trimmed
            .len()
            .checked_sub(4)
            .and_then(|idx| expanded_trimmed.get(idx..))
            .is_some_and(|ext| ext.eq_ignore_ascii_case(".exe"));
        if !has_exe_ext {
            return Err(Sys2RustError::InvalidArgument(format!(
                "uninstaller path '{expanded_trimmed}' must target a '.exe' binary"
            )));
        }
        expanded_trimmed.to_string()
    };

    let arguments = raw_args.to_string();
    let command_line = if arguments.is_empty() {
        format!("\"{application}\"")
    } else {
        format!("\"{application}\" {arguments}")
    };

    Ok(ParsedUninstallCommand {
        application,
        arguments,
        command_line,
    })
}

/// Parse an `UninstallString` / `QuietUninstallString` using the host environment and `System32` path.
pub fn parse_uninstall_command(raw: &str, system32_dir: &Path) -> Sys2RustResult<ParsedUninstallCommand> {
    parse_uninstall_command_with(raw, system32_dir, |name| {
        std::env::vars().find_map(|(k, v)| k.eq_ignore_ascii_case(name).then_some(v))
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartupHive {
    Hkcu,
    Hklm,
    Hklm32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StartupRunLocation {
    pub hive: StartupHive,
    pub hive_label: &'static str,
    pub run_path: &'static str,
    pub approved_path: &'static str,
    pub user_label: &'static str,
}

/// Resolve a `StartupItem.location` string against the three allowlisted Windows `Run` hives.
pub fn resolve_startup_run_location(location: &str) -> Sys2RustResult<StartupRunLocation> {
    let trimmed = location.trim();
    if trimmed.eq_ignore_ascii_case(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run") {
        Ok(StartupRunLocation {
            hive: StartupHive::Hkcu,
            hive_label: "HKCU",
            run_path: r"Software\Microsoft\Windows\CurrentVersion\Run",
            approved_path: r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
            user_label: "Current User",
        })
    } else if trimmed.eq_ignore_ascii_case(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run") {
        Ok(StartupRunLocation {
            hive: StartupHive::Hklm,
            hive_label: "HKLM",
            run_path: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            approved_path: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
            user_label: "All Users",
        })
    } else if trimmed.eq_ignore_ascii_case(r"HKLM32\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run") {
        Ok(StartupRunLocation {
            hive: StartupHive::Hklm32,
            hive_label: "HKLM32",
            run_path: r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
            approved_path: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32",
            user_label: "All Users (WOW64)",
        })
    } else {
        Err(Sys2RustError::InvalidArgument(format!(
            "unsupported startup Run location '{location}'"
        )))
    }
}

#[cfg(test)]
mod validator_tests {
    use super::*;

    #[test]
    fn hkcr_validators_accept_legitimate_inputs_and_block_subkey_hijacking() {
        assert_eq!(validate_file_extension(".txt").unwrap(), ".txt");
        assert_eq!(validate_file_extension(".c++").unwrap(), ".c++");
        for bad in [
            "",
            "txt",
            ".",
            "..",
            ".txt\\shell\\open\\command",
            "exefile\\shell\\open\\command",
            ".a/b",
            ".a..b",
            ".a\0b",
            ".a\nb",
            ".a.",
        ] {
            assert!(
                validate_file_extension(bad).is_err(),
                "expected rejection for ext {bad:?}"
            );
        }

        assert_eq!(validate_prog_id("txtfile").unwrap(), "txtfile");
        assert_eq!(validate_prog_id("RustSourceFile.1").unwrap(), "RustSourceFile.1");
        for bad in [
            "",
            "exefile\\shell\\open\\command",
            "CLSID",
            "*",
            ".txt",
            "../evil",
            "a/b",
            "a\0b",
        ] {
            assert!(validate_prog_id(bad).is_err(), "expected rejection for prog_id {bad:?}");
        }

        assert_eq!(
            validate_clsid_braced("{23170F69-40C1-278A-1000-000100020000}").unwrap(),
            "{23170F69-40C1-278A-1000-000100020000}"
        );
        for bad in [
            "",
            "23170F69-40C1-278A-1000-000100020000",
            "{23170F69-40C1-278A-1000-000100020000}\\InprocServer32",
            "{ZZZZZZZZ-40C1-278A-1000-000100020000}",
            "{..}",
        ] {
            assert!(
                validate_clsid_braced(bad).is_err(),
                "expected rejection for clsid {bad:?}"
            );
        }

        assert_eq!(
            validate_menu_key_targets("VSCode").unwrap(),
            vec![r"*\shell\VSCode", r"Directory\shell\VSCode", r"Folder\shell\VSCode"]
        );
        assert_eq!(
            validate_menu_key_targets(r"HKCR\*\shell\VSCode").unwrap(),
            vec![r"*\shell\VSCode"]
        );
        for bad in [
            "",
            r"exefile\shell\open\command",
            r"HKCR\exefile\shell\open\command",
            r"CLSID\{11111111-2222-3333-4444-555555555555}\InprocServer32",
            r"*\not_shell\VSCode",
            "../evil",
            "a/b",
            "verb\0",
        ] {
            assert!(
                validate_menu_key_targets(bad).is_err(),
                "expected rejection for menu_key {bad:?}"
            );
        }

        assert_eq!(validate_openwith_app("notepad.exe").unwrap(), "notepad.exe");
        for bad in [
            "",
            r"notepad.exe\shell\open\command",
            "../a.exe",
            "a/b.exe",
            "C:a.exe",
            "a\0",
        ] {
            assert!(
                validate_openwith_app(bad).is_err(),
                "expected rejection for app {bad:?}"
            );
        }

        assert_eq!(validate_url_protocol("customproto").unwrap(), "customproto");
        assert_eq!(validate_url_protocol("my-app+v2.0").unwrap(), "my-app+v2.0");
        for bad in [
            "",
            r"exefile\shell\open\command",
            "CLSID",
            "Applications",
            "123proto",
            "proto/sub",
            "proto..bad",
            "proto\0",
        ] {
            assert!(
                validate_url_protocol(bad).is_err(),
                "expected rejection for protocol {bad:?}"
            );
        }
    }

    #[test]
    fn desktop_profile_path_rejects_traversal_and_external_paths() {
        let p = resolve_desktop_profile_path("Workstation").unwrap();
        assert!(p.ends_with(Path::new("desktop_profiles").join("Workstation.ini")));

        let p_ini = resolve_desktop_profile_path("Workstation.ini").unwrap();
        assert_eq!(p, p_ini);

        for bad in [
            "",
            "../outside",
            "..\\outside.ini",
            "/etc/passwd",
            r"C:\Windows\win.ini",
            "sub/profile",
            "sub\\profile",
            ".hidden",
            "name\0bad",
        ] {
            assert!(
                resolve_desktop_profile_path(bad).is_err(),
                "expected traversal/path rejection for {bad:?}"
            );
        }
    }

    #[test]
    fn uninstall_command_parser_blocks_unquoted_space_hijacking_and_resolves_msiexec() {
        let sys32 = Path::new(r"C:\Windows\System32");
        let env_fn = |name: &str| -> Option<String> {
            match name.to_ascii_lowercase().as_str() {
                "programfiles" => Some(r"C:\Program Files".to_string()),
                "localappdata" => Some(r"C:\Users\Alice\AppData\Local".to_string()),
                _ => None,
            }
        };

        // 1. Quoted executable with spaces and arguments
        let quoted =
            parse_uninstall_command_with(r#""C:\Program Files\7-Zip\Uninstall.exe" /S --quiet"#, sys32, env_fn)
                .unwrap();
        assert_eq!(quoted.application, r"C:\Program Files\7-Zip\Uninstall.exe");
        assert_eq!(quoted.arguments, "/S --quiet");
        assert_eq!(
            quoted.command_line,
            r#""C:\Program Files\7-Zip\Uninstall.exe" /S --quiet"#
        );

        // 2. Unquoted executable with spaces (mitigates C:\Program.exe interception!)
        let unquoted = parse_uninstall_command_with(
            r"C:\Program Files\Vendor Suite\My App\unins000.exe /VERYSILENT /NORESTART",
            sys32,
            env_fn,
        )
        .unwrap();
        assert_eq!(
            unquoted.application,
            r"C:\Program Files\Vendor Suite\My App\unins000.exe"
        );
        assert_eq!(unquoted.arguments, "/VERYSILENT /NORESTART");
        assert_eq!(
            unquoted.command_line,
            r#""C:\Program Files\Vendor Suite\My App\unins000.exe" /VERYSILENT /NORESTART"#
        );

        // 3. Unquoted path containing `.exe` inside a directory segment AND `.exe` inside arguments
        let nested_exe = parse_uninstall_command_with(
            r#"C:\Program Files\Suite.exe.v2\Uninst.EXE /helper "C:\Temp\cleanup.exe""#,
            sys32,
            env_fn,
        )
        .unwrap();
        assert_eq!(nested_exe.application, r"C:\Program Files\Suite.exe.v2\Uninst.EXE");
        assert_eq!(nested_exe.arguments, r#"/helper "C:\Temp\cleanup.exe""#);

        // 4. Bare MsiExec.exe (with space, without space before `/X`, and without `.exe` suffix)
        for msi_cmd in [
            "MsiExec.exe /X{23170F69-40C1-278A-1000-000100020000} /qn",
            "MsiExec.exe/I{23170F69-40C1-278A-1000-000100020000}",
            "msiexec /x {23170F69-40C1-278A-1000-000100020000}",
            r#""msiexec.exe" /X{23170F69-40C1-278A-1000-000100020000}"#,
        ] {
            let parsed = parse_uninstall_command_with(msi_cmd, sys32, env_fn).unwrap();
            assert_eq!(
                parsed.application,
                sys32.join("msiexec.exe").to_string_lossy().into_owned()
            );
            assert!(parsed.arguments.starts_with('/'));
            assert!(parsed.command_line.starts_with('"'));
        }

        // 5. Environment-variable-prefixed path
        let expanded = parse_uninstall_command_with(
            r#""%LocalAppData%\Programs\MyApp\Uninstall MyApp.exe" --uninstall"#,
            sys32,
            env_fn,
        )
        .unwrap();
        assert_eq!(
            expanded.application,
            r"C:\Users\Alice\AppData\Local\Programs\MyApp\Uninstall MyApp.exe"
        );
        assert_eq!(expanded.arguments, "--uninstall");

        // 6. Rejections: ambiguous unquoted spaces without `.exe`, relative paths, traversal, unclosed quotes, NUL/LF
        for bad in [
            "",
            "   ",
            r"C:\Program Files\Vendor\uninstall /S",
            r#"  "C:\Program Files\Vendor\uninstall.exe /S"#,
            r#""""#,
            "uninstall.exe /S",
            r"relative\dir\uninstall.exe /S",
            r#" "..\evil.exe" /S "#,
            r#" "C:\Program Files\..\..\evil.exe" "#,
            r#" "C:\Program Files\Vendor\script.bat" /S "#,
            "C:\\Program Files\\App\\uninstall.exe\0/S",
            "C:\\Program Files\\App\\uninstall.exe\ncalc.exe",
        ] {
            assert!(
                parse_uninstall_command_with(bad, sys32, env_fn).is_err(),
                "expected rejection for malformed/unsafe UninstallString {bad:?}"
            );
        }
    }

    #[test]
    fn uninstall_command_parser_rejects_unc_paths_before_and_after_env_expansion() {
        let sys32 = Path::new(r"C:\Windows\System32");
        let forbid_lookup = |name: &str| -> Option<String> {
            panic!("env_lookup should not be called for pre-expansion UNC path (var={name})");
        };

        for pre_unc in [
            r"\\server\share\uninst.exe /S",
            r#""\\server\share\My App\uninst.exe" /quiet"#,
            "//server/share/uninst.exe /S",
            r#""//server/share/uninst.exe" /S"#,
            r"\\?\UNC\server\share\uninst.exe /S",
            r#""\\?\UNC\server\share\uninst.exe" /S"#,
            r"\\.\UNC\server\share\uninst.exe /S",
            r"\\server\share\%SUBDIR%\uninst.exe /S",
            r#""//server/share/%SUBDIR%/uninst.exe" /S"#,
            r#""\\?\UNC\server\%SUBDIR%\uninst.exe" /S"#,
        ] {
            let err = parse_uninstall_command_with(pre_unc, sys32, forbid_lookup).unwrap_err();
            assert!(
                err.to_string().contains("UNC") || err.to_string().contains("absolute"),
                "unexpected error for {pre_unc:?}: {err}"
            );
        }

        let unc_env = |name: &str| -> Option<String> {
            match name {
                "UNC_BACKSLASH" => Some(r"\\attacker\share".to_string()),
                "UNC_SLASH" => Some("//attacker/share".to_string()),
                "UNC_EXT" => Some(r"\\?\UNC\attacker\share".to_string()),
                _ => None,
            }
        };

        for post_unc in [
            r"%UNC_BACKSLASH%\uninst.exe /S",
            r#""%UNC_BACKSLASH%\App\uninst.exe" /S"#,
            "%UNC_SLASH%/uninst.exe /S",
            r#""%UNC_SLASH%/uninst.exe" /S"#,
            r"%UNC_EXT%\uninst.exe /S",
            r#""%UNC_EXT%\uninst.exe" /S"#,
        ] {
            assert!(
                parse_uninstall_command_with(post_unc, sys32, unc_env).is_err(),
                "expected post-expansion UNC rejection for {post_unc:?}"
            );
        }
    }

    #[test]
    fn uninstall_command_parser_revalidates_post_env_expansion_executable_path() {
        let sys32 = Path::new(r"C:\Windows\System32");
        let poison_env = |name: &str| -> Option<String> {
            match name {
                "WITH_QUOTE" => Some(r#"C:\Program Files\App" \calc.exe"#.to_string()),
                "WITH_NUL" => Some("C:\\Program Files\\App\\uninst\0.exe".to_string()),
                "WITH_CR" => Some("C:\\Program Files\\App\\uninst\r.exe".to_string()),
                "WITH_LF" => Some("C:\\Program Files\\App\\uninst\n.exe".to_string()),
                _ => None,
            }
        };

        for raw in [
            r#""%WITH_QUOTE%" /S"#,
            r"%WITH_QUOTE% /S",
            r#""%WITH_NUL%" /S"#,
            r#""%WITH_CR%" /S"#,
            r#""%WITH_LF%" /S"#,
        ] {
            assert!(
                parse_uninstall_command_with(raw, sys32, poison_env).is_err(),
                "expected post-expansion character rejection for {raw:?}"
            );
        }
    }
}
