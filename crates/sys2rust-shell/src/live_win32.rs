use std::ffi::c_void;
use std::mem::size_of;
use std::path::{Path, PathBuf};

use chrono::Utc;
use sys2rust_core::{AlignedBuf, Sys2RustConfig, Sys2RustError, Sys2RustResult};
use winreg::RegKey;
use winreg::enums::{HKEY_CLASSES_ROOT, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE};

use windows::Management::Deployment::PackageManager;
use windows::Win32::Foundation::{
    CloseHandle, ERROR_SUCCESS, ERROR_TIMEOUT, GetLastError, HANDLE, HWND, LPARAM, MAX_PATH, POINT, SetLastError,
    WPARAM,
};
use windows::Win32::Security::WinTrust::{
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CHOICE_FILE,
    WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE, WinVerifyTrust,
};
use windows::Win32::Storage::FileSystem::{GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW};
use windows::Win32::System::ApplicationInstallationAndServicing::{
    MSIINSTALLCONTEXT, MSIINSTALLCONTEXT_ALL, MsiEnumProductsExW, MsiGetProductInfoExW,
};
use windows::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows::Win32::System::Environment::ExpandEnvironmentStringsW;
use windows::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAllocEx, VirtualFreeEx,
};
use windows::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows::Win32::System::Threading::{
    CREATE_NO_WINDOW, CreateProcessW, OpenProcess, PROCESS_CREATION_FLAGS, PROCESS_INFORMATION, PROCESS_VM_OPERATION,
    PROCESS_VM_READ, STARTUPINFOW,
};
use windows::Win32::UI::Controls::{LVM_GETITEMCOUNT, LVM_GETITEMPOSITION, LVM_SETITEMPOSITION};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, FindWindowExW, FindWindowW, GetClassNameW, GetWindowThreadProcessId, SMTO_ABORTIFHUNG,
    SendMessageTimeoutW,
};
use windows::core::{BOOL, HSTRING, PCWSTR, PWSTR};

use crate::backend::{
    AppCompatItem, AppxPkgItem, ComRegItem, DesktopIconItem, DesktopIconPosition, EnvVarItem, ExplorerExtItem,
    FileTypeItem, LegacyUninstallItem, MsiPackageItem, MuiVerItem, OpenWithItem, PrivacyAuditItem, ShellBackend,
    ShellExtItem, ShellMenuItem, ShellNewItem, StartupItem, TrayIconItem, UninstallItem, UrlProtoItem,
};
use crate::parsers::{
    StartupHive, decode_startup_approved, encode_startup_approved, extract_exe_from_cmdline, parse_desktop_icons_ini,
    parse_tray_notify_stream, parse_uninstall_command, resolve_desktop_profile_path, resolve_startup_run_location,
    validate_clsid_braced, validate_file_extension, validate_menu_key_targets, validate_openwith_app,
    validate_privacy_categories, validate_prog_id, validate_registry_segment, validate_url_protocol,
};

pub struct LiveWin32ShellBackend {
    _cfg: Sys2RustConfig,
}

impl LiveWin32ShellBackend {
    pub fn new(cfg: Sys2RustConfig) -> Self {
        Self { _cfg: cfg }
    }
}

struct OwnedHandleGuard(HANDLE);

impl Drop for OwnedHandleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `self.0` is an owned non-invalid Win32 handle closed once on drop.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

struct OwnedRemoteAlloc {
    process: HANDLE,
    addr: *mut c_void,
}

impl OwnedRemoteAlloc {
    /// Disarms automatic `VirtualFreeEx` on drop.
    ///
    /// Called when `SendMessageTimeoutW` times out (`ERROR_TIMEOUT`) so a hung
    /// target Explorer thread cannot later dereference freed remote memory.
    fn disarm(&mut self) {
        self.addr = std::ptr::null_mut();
    }
}

impl Drop for OwnedRemoteAlloc {
    fn drop(&mut self) {
        if !self.addr.is_null() {
            // SAFETY: `self.addr` was allocated in `self.process` via `VirtualAllocEx` and has not been disarmed.
            unsafe {
                let _ = VirtualFreeEx(self.process, self.addr, 0, MEM_RELEASE);
            }
        }
    }
}

const DESKTOP_SEND_TIMEOUT_MS: u32 = 2000;

fn send_desktop_message_timeout(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> Result<usize, bool> {
    // SAFETY: Clears thread-local Win32 error code before `SendMessageTimeoutW` so timeout is distinguished reliably.
    unsafe { SetLastError(ERROR_SUCCESS) };
    let mut msg_res = 0usize;
    // SAFETY: `hwnd` is a target desktop `SysListView32` handle and `msg_res` points to a local `usize`.
    let ok = unsafe {
        SendMessageTimeoutW(
            hwnd,
            msg,
            wparam,
            lparam,
            SMTO_ABORTIFHUNG,
            DESKTOP_SEND_TIMEOUT_MS,
            Some(&raw mut msg_res),
        )
    };
    if ok.0 != 0 {
        Ok(msg_res)
    } else {
        // SAFETY: Reads thread-local Win32 error immediately after `SendMessageTimeoutW` returned 0.
        let err = unsafe { GetLastError() };
        Err(err == ERROR_TIMEOUT || err == ERROR_SUCCESS)
    }
}

fn wchar_z_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

fn wide_z(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn system32_directory() -> PathBuf {
    let mut buf = [0u16; MAX_PATH as usize];
    // SAFETY: `buf` is a writable stack UTF-16 slice passed to `GetSystemDirectoryW`.
    let copied = unsafe { GetSystemDirectoryW(Some(&mut buf)) } as usize;
    if copied > 0 && copied < buf.len() {
        PathBuf::from(String::from_utf16_lossy(&buf[..copied]))
    } else {
        let windir = std::env::var("SystemRoot")
            .or_else(|_| std::env::var("WINDIR"))
            .unwrap_or_else(|_| r"C:\Windows".to_string());
        PathBuf::from(windir).join("System32")
    }
}

fn expand_env_strings(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('"');
    if !trimmed.contains('%') {
        return trimmed.to_string();
    }
    let wide = wide_z(trimmed);
    // SAFETY: `wide` is NUL-terminated UTF-16; passing `None` queries the required buffer size in UTF-16 code units.
    let needed = unsafe { ExpandEnvironmentStringsW(PCWSTR(wide.as_ptr()), None) } as usize;
    if needed == 0 || needed > 32 * 1024 {
        return trimmed.to_string();
    }
    let mut buf = vec![0u16; needed];
    // SAFETY: `buf` has length `needed` as returned by the preceding `ExpandEnvironmentStringsW` call.
    let copied = unsafe { ExpandEnvironmentStringsW(PCWSTR(wide.as_ptr()), Some(&mut buf)) } as usize;
    if copied == 0 || copied > buf.len() {
        return trimmed.to_string();
    }
    wchar_z_to_string(&buf[..copied])
}

fn has_unexpanded_env_var(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && let Some(end_rel) = bytes[i + 1..].iter().position(|&b| b == b'%')
            && end_rel > 0
        {
            return true;
        }
        i += 1;
    }
    false
}

fn is_under_system_root(path: &str) -> bool {
    let norm = path.trim().trim_matches('"').replace('/', "\\").to_ascii_lowercase();
    let sys_root = expand_env_strings("%SystemRoot%")
        .replace('/', "\\")
        .to_ascii_lowercase();
    let candidates = [sys_root, r"c:\windows".to_string()];
    candidates.iter().any(|root| {
        !root.is_empty() && !root.contains('%') && (norm == *root || norm.starts_with(&format!("{root}\\")))
    })
}

fn resolve_com_dll_path(raw: &str) -> (String, bool) {
    let expanded = expand_env_strings(raw);
    if has_unexpanded_env_var(&expanded) {
        return (expanded, true);
    }
    if expanded.contains('\\') || expanded.contains('/') {
        let p = Path::new(&expanded);
        return (expanded.clone(), p.exists());
    }
    let sys32 = system32_directory();
    if sys32.join(&expanded).exists() {
        return (expanded, true);
    }
    if let Some(win_dir) = sys32.parent()
        && win_dir.join("SysWOW64").join(&expanded).exists()
    {
        return (expanded, true);
    }
    // Conservatively treat bare DLL names as existing so system/PATH-resolved COM servers are never purged as orphans.
    (expanded, true)
}

fn snapshot_reg_key_json(key: &RegKey, depth: usize) -> Sys2RustResult<serde_json::Value> {
    if depth > 16 {
        return Err(Sys2RustError::InvalidArgument(
            "COM CLSID registry tree exceeded maximum backup depth".to_string(),
        ));
    }
    let mut values = serde_json::Map::new();
    for item in key.enum_values() {
        let (name, val) = item.map_err(|e| map_reg_err("RegEnumValue(COM backup)", e))?;
        let hex_bytes = val.bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        values.insert(
            name,
            serde_json::json!({
                "type": format!("{:?}", val.vtype),
                "bytes_hex": hex_bytes,
            }),
        );
    }
    let mut subkeys = serde_json::Map::new();
    for sub in key.enum_keys() {
        let sub_name = sub.map_err(|e| map_reg_err("RegEnumKey(COM backup)", e))?;
        let sub_key = key
            .open_subkey(&sub_name)
            .map_err(|e| map_reg_err("RegOpenKey(COM backup)", e))?;
        subkeys.insert(sub_name, snapshot_reg_key_json(&sub_key, depth + 1)?);
    }
    Ok(serde_json::json!({
        "values": values,
        "subkeys": subkeys,
    }))
}

fn export_com_orphan_backup(clsids: &RegKey, matched_clsids: &[String]) -> Sys2RustResult<PathBuf> {
    let mut entries = serde_json::Map::new();
    for clsid in matched_clsids {
        let key = clsids
            .open_subkey(clsid)
            .map_err(|e| map_reg_err("RegOpenKey(HKCR\\CLSID backup)", e))?;
        entries.insert(clsid.clone(), snapshot_reg_key_json(&key, 0)?);
    }
    let payload = serde_json::to_vec_pretty(&serde_json::json!({
        "hive": "HKEY_CLASSES_ROOT\\CLSID",
        "exported_utc": Utc::now().to_rfc3339(),
        "entries": entries,
    }))
    .map_err(|e| Sys2RustError::InvalidArgument(format!("failed to serialize COM backup: {e}")))?;

    let base_dir = std::env::temp_dir();
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    for attempt in 0u32..64 {
        let candidate = base_dir.join(format!("sys2rust-com-backup-{pid}-{nanos}-{attempt}.json"));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(mut file) => {
                std::io::Write::write_all(&mut file, &payload).map_err(Sys2RustError::Io)?;
                file.sync_all().map_err(Sys2RustError::Io)?;
                return Ok(candidate);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(Sys2RustError::Io(e)),
        }
    }
    Err(Sys2RustError::InvalidArgument(
        "failed to create unique COM backup export file".to_string(),
    ))
}

fn query_file_ver(path: &str) -> (String, String, String, String, String, String) {
    if path.is_empty() || !Path::new(path).exists() {
        return (
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
        );
    }
    let wide = wide_z(path);
    let mut h = 0u32;
    // SAFETY: `wide` is NUL-terminated UTF-16 and `h` is writable stack storage.
    let sz = unsafe { GetFileVersionInfoSizeW(PCWSTR(wide.as_ptr()), Some(&raw mut h)) };
    if sz == 0 {
        return Default::default();
    }
    let mut buf = AlignedBuf::zeroed(sz as usize);
    // SAFETY: `wide` is NUL-terminated UTF-16 and `buf` has `sz` writable bytes.
    if unsafe { GetFileVersionInfoW(PCWSTR(wide.as_ptr()), Some(0), sz, buf.as_mut_ptr().cast()) }.is_err() {
        return Default::default();
    }
    let fetch = |key: &str| -> String {
        let sub = wide_z(&format!(r"\StringFileInfo\040904b0\{key}"));
        let mut ptr: *mut c_void = std::ptr::null_mut();
        let mut len = 0u32;
        // SAFETY: `buf` holds a valid version resource block, `sub` is NUL-terminated, and `ptr`/`len` are stack out-vars.
        let ok =
            unsafe { VerQueryValueW(buf.as_ptr().cast(), PCWSTR(sub.as_ptr()), &raw mut ptr, &raw mut len) }.as_bool();
        if ok
            && len > 0
            && let Some(units) = buf.read_u16_from_ptr(ptr, len as usize)
        {
            wchar_z_to_string(&units)
        } else {
            String::new()
        }
    };
    (
        fetch("FileDescription"),
        fetch("ProductName"),
        fetch("FileVersion"),
        fetch("CompanyName"),
        fetch("OriginalFilename"),
        fetch("InternalName"),
    )
}

fn map_reg_err(operation: &'static str, err: std::io::Error) -> Sys2RustError {
    if err.kind() == std::io::ErrorKind::PermissionDenied || err.raw_os_error() == Some(5) {
        Sys2RustError::PermissionDenied {
            operation,
            detail: err.to_string(),
            hint: "Run elevated as Administrator".to_string(),
        }
    } else if err.kind() == std::io::ErrorKind::NotFound {
        Sys2RustError::NotFound(format!("{operation}: {err}"))
    } else {
        Sys2RustError::Io(err)
    }
}

fn verify_authenticode_status(path: &str, company_hint: &str) -> String {
    if path.is_empty() || !Path::new(path).exists() {
        return String::new();
    }
    let wide = wide_z(path);
    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: u32::try_from(size_of::<WINTRUST_FILE_INFO>()).expect("struct size fits u32"),
        pcwszFilePath: PCWSTR(wide.as_ptr()),
        hFile: Default::default(),
        pgKnownSubject: std::ptr::null_mut(),
    };
    // SAFETY: `WINTRUST_DATA` is a Win32 C union/struct valid when zero-initialized.
    let mut wt_data: WINTRUST_DATA = unsafe { std::mem::zeroed() };
    wt_data.cbStruct = u32::try_from(size_of::<WINTRUST_DATA>()).expect("struct size fits u32");
    wt_data.dwUIChoice = WTD_UI_NONE;
    wt_data.fdwRevocationChecks = WTD_REVOKE_NONE;
    wt_data.dwUnionChoice = WTD_CHOICE_FILE;
    wt_data.Anonymous = WINTRUST_DATA_0 {
        pFile: &raw mut file_info,
    };
    wt_data.dwStateAction = WTD_STATEACTION_VERIFY;
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // SAFETY: `file_info`, `wt_data`, and `action` are initialized on this stack frame and `wide` outlives the call.
    let status = unsafe { WinVerifyTrust(HWND::default(), &raw mut action, (&raw mut wt_data).cast()) };
    wt_data.dwStateAction = WTD_STATEACTION_CLOSE;
    // SAFETY: Closes the WinTrust state opened above.
    let _ = unsafe { WinVerifyTrust(HWND::default(), &raw mut action, (&raw mut wt_data).cast()) };

    if status == 0 {
        if !company_hint.is_empty() {
            format!("Verified ({company_hint})")
        } else {
            "Verified (Authenticode)".to_string()
        }
    } else if status.cast_unsigned() == 0x800B_0100 {
        "Unsigned".to_string()
    } else {
        format!("Untrusted ({:#010x})", status.cast_unsigned())
    }
}

fn find_desktop_listview() -> Option<HWND> {
    let progman_w = wide_z("Progman");
    let defview_w = wide_z("SHELLDLL_DefView");
    let listview_w = wide_z("SysListView32");

    // SAFETY: `progman_w` is NUL-terminated UTF-16.
    if let Ok(progman) = unsafe { FindWindowW(PCWSTR(progman_w.as_ptr()), None) } {
        // SAFETY: `progman` is a valid HWND and `defview_w` is NUL-terminated UTF-16.
        if let Ok(defview) = unsafe { FindWindowExW(Some(progman), None, PCWSTR(defview_w.as_ptr()), None) } {
            // SAFETY: `defview` is a valid HWND and `listview_w` is NUL-terminated UTF-16.
            if let Ok(listview) = unsafe { FindWindowExW(Some(defview), None, PCWSTR(listview_w.as_ptr()), None) } {
                return Some(listview);
            }
        }
    }

    struct WorkerSearch {
        found: Option<HWND>,
        defview_w: Vec<u16>,
        listview_w: Vec<u16>,
    }

    // SAFETY: Win32 `WNDENUMPROC` callback invoked synchronously by `EnumWindows` with `lparam` pointing to stack `WorkerSearch`.
    unsafe extern "system" fn enum_workerw_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
        // SAFETY: `lparam.0` points to `search` on `find_desktop_listview`'s stack frame.
        let state = unsafe { &mut *(lparam.0 as *mut WorkerSearch) };
        let mut cls = [0u16; 64];
        // SAFETY: `hwnd` is a valid window handle and `cls` is a writable 64-`u16` stack buffer.
        let len = unsafe { GetClassNameW(hwnd, &mut cls) };
        let cls_name = String::from_utf16_lossy(&cls[..usize::try_from(len.max(0)).unwrap_or(0)]);
        if cls_name == "WorkerW" {
            // SAFETY: `hwnd` is a valid HWND and `state.defview_w` is NUL-terminated UTF-16.
            if let Ok(defview) = unsafe { FindWindowExW(Some(hwnd), None, PCWSTR(state.defview_w.as_ptr()), None) } {
                // SAFETY: `defview` is a valid HWND and `state.listview_w` is NUL-terminated UTF-16.
                let maybe_listview =
                    unsafe { FindWindowExW(Some(defview), None, PCWSTR(state.listview_w.as_ptr()), None) };
                if let Ok(listview) = maybe_listview {
                    state.found = Some(listview);
                    return BOOL(0);
                }
            }
        }
        BOOL(1)
    }

    let mut search = WorkerSearch {
        found: None,
        defview_w,
        listview_w,
    };
    // SAFETY: `enum_workerw_cb` runs synchronously within `EnumWindows` while `search` lives on this stack frame.
    let _ = unsafe { EnumWindows(Some(enum_workerw_cb), LPARAM((&raw mut search) as isize)) };
    search.found
}

impl ShellBackend for LiveWin32ShellBackend {
    fn list_startup(&self) -> Sys2RustResult<Vec<StartupItem>> {
        let mut out = Vec::new();
        let sources = [
            (
                HKEY_CURRENT_USER,
                "HKCU",
                r"Software\Microsoft\Windows\CurrentVersion\Run",
                r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
                "Current User",
            ),
            (
                HKEY_LOCAL_MACHINE,
                "HKLM",
                r"Software\Microsoft\Windows\CurrentVersion\Run",
                r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
                "All Users",
            ),
            (
                HKEY_LOCAL_MACHINE,
                "HKLM32",
                r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
                r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32",
                "All Users (WOW64)",
            ),
        ];

        for (hive, hive_label, run_path, app_path, user_label) in sources {
            let root = RegKey::predef(hive);
            let approved_key = root.open_subkey(app_path).ok();
            if let Ok(rk) = root.open_subkey(run_path) {
                for (name, val) in rk.enum_values().flatten() {
                    let cmd = val.to_string();
                    let exe = extract_exe_from_cmdline(&cmd);
                    let (disabled, changed_at) = approved_key
                        .as_ref()
                        .and_then(|ak| ak.get_raw_value(&name).ok())
                        .and_then(|rv| decode_startup_approved(&rv.bytes))
                        .map(|s| (s.disabled, s.changed_at))
                        .unwrap_or((false, None));
                    out.push(StartupItem {
                        entry_name: name,
                        item_type: format!("{hive_label} Run"),
                        command_line: cmd,
                        exe_path: exe,
                        location: format!("{hive_label}\\{run_path}"),
                        disabled,
                        user: user_label.to_string(),
                        product_name: String::new(),
                        signed: false,
                        file_time: changed_at,
                    });
                }
            }
        }
        Ok(out)
    }

    fn list_uninstall(&self) -> Sys2RustResult<Vec<UninstallItem>> {
        let mut out = Vec::new();
        let sources = [
            (
                HKEY_LOCAL_MACHINE,
                "HKLM",
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                "x64",
            ),
            (
                HKEY_LOCAL_MACHINE,
                "HKLM",
                r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
                "x86",
            ),
            (
                HKEY_CURRENT_USER,
                "HKCU",
                r"Software\Microsoft\Windows\CurrentVersion\Uninstall",
                "User",
            ),
        ];
        for (hive, label, path, arch) in sources {
            let root = RegKey::predef(hive);
            if let Ok(uk) = root.open_subkey(path) {
                for sub_name in uk.enum_keys().flatten() {
                    if let Ok(sk) = uk.open_subkey(&sub_name) {
                        let display_name: String = sk.get_value("DisplayName").unwrap_or_default();
                        if display_name.is_empty() {
                            continue;
                        }
                        out.push(UninstallItem {
                            display_name,
                            version: sk.get_value("DisplayVersion").unwrap_or_default(),
                            publisher: sk.get_value("Publisher").unwrap_or_default(),
                            install_date: sk.get_value("InstallDate").unwrap_or_default(),
                            estimated_size_kb: u64::from(sk.get_value::<u32, _>("EstimatedSize").unwrap_or(0)),
                            install_location: sk.get_value("InstallLocation").unwrap_or_default(),
                            uninstall_string: sk.get_value("UninstallString").unwrap_or_default(),
                            quiet_uninstall_string: sk.get_value("QuietUninstallString").unwrap_or_default(),
                            registry_key: format!("{label}\\{path}\\{sub_name}"),
                            arch: arch.to_string(),
                        });
                    }
                }
            }
        }
        Ok(out)
    }

    fn list_msi(&self) -> Sys2RustResult<Vec<MsiPackageItem>> {
        let mut out = Vec::new();
        let mut idx = 0u32;
        loop {
            let mut code_buf = [0u16; 39];
            let mut ctx = MSIINSTALLCONTEXT::default();
            // SAFETY: `code_buf` is a 39-u16 GUID buffer and `ctx` is writable stack storage.
            let rc = unsafe {
                MsiEnumProductsExW(
                    None,
                    None,
                    MSIINSTALLCONTEXT_ALL.0.cast_unsigned(),
                    idx,
                    Some(&mut code_buf),
                    Some(&raw mut ctx),
                    None,
                    None,
                )
            };
            if rc != 0 {
                break;
            }
            idx += 1;
            let prod_code = wchar_z_to_string(&code_buf);
            let get_prop = |prop: &str| -> String {
                let prop_w = wide_z(prop);
                let mut buf = [0u16; 512];
                let mut len = u32::try_from(buf.len()).expect("512 fits u32");
                // SAFETY: `code_buf` and `prop_w` are NUL-terminated UTF-16 buffers, and `buf` has `len` writable `u16`s.
                let r = unsafe {
                    MsiGetProductInfoExW(
                        PCWSTR(code_buf.as_ptr()),
                        None,
                        ctx,
                        PCWSTR(prop_w.as_ptr()),
                        Some(PWSTR(buf.as_mut_ptr())),
                        Some(&raw mut len),
                    )
                };
                if r == 0 {
                    String::from_utf16_lossy(&buf[..len as usize])
                } else {
                    String::new()
                }
            };
            out.push(MsiPackageItem {
                package_name: get_prop("InstalledProductName"),
                product_code: prod_code,
                version: get_prop("VersionString"),
                vendor: get_prop("Publisher"),
                install_date: get_prop("InstallDate"),
                local_package_msi: get_prop("LocalPackage"),
                install_source: get_prop("InstallSource"),
                files_count: 0,
                registry_entries_count: 0,
            });
            if out.len() >= 512 {
                break;
            }
        }
        Ok(out)
    }

    fn list_appx(&self) -> Sys2RustResult<Vec<AppxPkgItem>> {
        let mut out = Vec::new();
        let Ok(pm) = PackageManager::new() else {
            return Ok(out);
        };
        let Ok(iter) = pm.FindPackagesByUserSecurityId(&HSTRING::new()) else {
            return Ok(out);
        };
        for pkg in iter {
            let Ok(id) = pkg.Id() else { continue };
            let name = id.Name().map(|h| h.to_string()).unwrap_or_default();
            let family = id.FamilyName().map(|h| h.to_string()).unwrap_or_default();
            let publisher = id.Publisher().map(|h| h.to_string()).unwrap_or_default();
            let ver = id
                .Version()
                .map(|v| format!("{}.{}.{}.{}", v.Major, v.Minor, v.Build, v.Revision))
                .unwrap_or_default();
            let arch = id.Architecture().map(|a| format!("{a:?}")).unwrap_or_default();
            let loc = pkg
                .InstalledLocation()
                .and_then(|sf| sf.Path())
                .map(|p| p.to_string())
                .unwrap_or_default();
            let is_framework = pkg.IsFramework().unwrap_or(false);
            out.push(AppxPkgItem {
                package_name: name,
                family_name: family.clone(),
                version: ver,
                publisher,
                architecture: arch,
                install_location: loc,
                is_framework,
                non_removable: false,
                app_user_model_id: format!("{family}!App"),
            });
            if out.len() >= 512 {
                break;
            }
        }
        Ok(out)
    }

    fn list_legacy_uninst(&self) -> Sys2RustResult<Vec<LegacyUninstallItem>> {
        Ok(self
            .list_uninstall()?
            .into_iter()
            .map(|u| LegacyUninstallItem {
                program_name: u.display_name,
                version: u.version,
                publisher: u.publisher,
                install_date: u.install_date,
                uninstall_command: u.uninstall_string,
                registry_path: u.registry_key,
            })
            .collect())
    }

    fn list_shellex(&self) -> Sys2RustResult<Vec<ShellExtItem>> {
        let mut out = Vec::new();
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        let hkcr = RegKey::predef(HKEY_CLASSES_ROOT);
        if let Ok(approved) = hklm.open_subkey(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved") {
            let blocked = hklm
                .open_subkey(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Blocked")
                .ok();
            for (clsid, desc) in approved.enum_values().flatten().take(512) {
                let dll = hkcr
                    .open_subkey(format!(r"CLSID\{clsid}\InprocServer32"))
                    .and_then(|k| k.get_value::<String, _>(""))
                    .unwrap_or_default();
                let is_disabled = blocked.as_ref().is_some_and(|b| b.get_raw_value(&clsid).is_ok());
                out.push(ShellExtItem {
                    extension_name: desc.to_string(),
                    disabled: is_disabled,
                    ext_type: "Approved ShellEx".to_string(),
                    clsid,
                    filename: dll,
                    file_extensions: "*".to_string(),
                    company: String::new(),
                    microsoft: false,
                });
            }
        }
        Ok(out)
    }

    fn list_menus(&self) -> Sys2RustResult<Vec<ShellMenuItem>> {
        let mut out = Vec::new();
        let hkcr = RegKey::predef(HKEY_CLASSES_ROOT);
        for ftype in ["*", "Directory", "Folder"] {
            if let Ok(sk) = hkcr.open_subkey(format!(r"{ftype}\shell")) {
                for verb in sk.enum_keys().flatten() {
                    if let Ok(vk) = sk.open_subkey(&verb) {
                        let menu_name: String = vk.get_value("").unwrap_or_else(|_| verb.clone());
                        let icon: String = vk.get_value("Icon").unwrap_or_default();
                        let disabled = vk.get_raw_value("LegacyDisable").is_ok();
                        let cmd = vk
                            .open_subkey("command")
                            .and_then(|ck| ck.get_value::<String, _>(""))
                            .unwrap_or_default();
                        out.push(ShellMenuItem {
                            menu_name,
                            menu_key: verb.clone(),
                            file_type: ftype.to_string(),
                            extension: ftype.to_string(),
                            command_line: cmd,
                            disabled,
                            icon,
                            registry_key: format!(r"HKCR\{ftype}\shell\{verb}"),
                        });
                    }
                }
            }
        }
        Ok(out)
    }

    fn list_menu_new(&self) -> Sys2RustResult<Vec<ShellNewItem>> {
        let mut out = Vec::new();
        let hkcr = RegKey::predef(HKEY_CLASSES_ROOT);
        for ext in hkcr.enum_keys().flatten().filter(|k| k.starts_with('.')) {
            if let Ok(ek) = hkcr.open_subkey(&ext)
                && let Ok(sn) = ek.open_subkey("ShellNew")
            {
                let ftype: String = ek.get_value("").unwrap_or_default();
                let ttype = if sn.get_raw_value("NullFile").is_ok() {
                    "NullFile"
                } else if sn.get_raw_value("FileName").is_ok() {
                    "FileName"
                } else if sn.get_raw_value("Command").is_ok() {
                    "Command"
                } else if sn.get_raw_value("Data").is_ok() {
                    "Data"
                } else {
                    "Other"
                };
                let disabled = sn.get_raw_value("LegacyDisable").is_ok();
                out.push(ShellNewItem {
                    extension: ext.clone(),
                    file_type: ftype.clone(),
                    menu_text: ftype,
                    template_type: ttype.to_string(),
                    disabled,
                    registry_key: format!(r"HKCR\{ext}\ShellNew"),
                });
            }
        }
        Ok(out)
    }

    fn list_filetypes(&self) -> Sys2RustResult<Vec<FileTypeItem>> {
        let mut out = Vec::new();
        let hkcr = RegKey::predef(HKEY_CLASSES_ROOT);
        for ext in hkcr.enum_keys().flatten().filter(|k| k.starts_with('.')) {
            if let Ok(ek) = hkcr.open_subkey(&ext) {
                let type_name: String = ek.get_value("").unwrap_or_default();
                let mime: String = ek.get_value("Content Type").unwrap_or_default();
                let perceived: String = ek.get_value("PerceivedType").unwrap_or_default();
                let (desc, icon, cmd) = if !type_name.is_empty()
                    && let Ok(tk) = hkcr.open_subkey(&type_name)
                {
                    let d = tk.get_value("").unwrap_or_default();
                    let ic = tk
                        .open_subkey("DefaultIcon")
                        .and_then(|k| k.get_value::<String, _>(""))
                        .unwrap_or_default();
                    let oc = tk
                        .open_subkey(r"shell\open\command")
                        .and_then(|k| k.get_value::<String, _>(""))
                        .unwrap_or_default();
                    (d, ic, oc)
                } else {
                    Default::default()
                };
                out.push(FileTypeItem {
                    extension: ext,
                    type_name,
                    description: desc,
                    mime_type: mime,
                    perceived_type: perceived,
                    default_icon: icon,
                    open_command: cmd,
                    flags: 0,
                    modified_time: None,
                });
            }
        }
        Ok(out)
    }

    fn list_openwith(&self) -> Sys2RustResult<Vec<OpenWithItem>> {
        let mut out = Vec::new();
        let hkcr = RegKey::predef(HKEY_CLASSES_ROOT);
        if let Ok(apps) = hkcr.open_subkey("Applications") {
            for app in apps.enum_keys().flatten().take(256) {
                if let Ok(ak) = apps.open_subkey(&app) {
                    let disabled = ak.get_raw_value("NoOpenWith").is_ok();
                    let cmd = ak
                        .open_subkey(r"shell\open\command")
                        .and_then(|k| k.get_value::<String, _>(""))
                        .unwrap_or_default();
                    let exe = extract_exe_from_cmdline(&cmd);
                    out.push(OpenWithItem {
                        application_name: app.clone(),
                        exe_path: exe,
                        disabled,
                        company: String::new(),
                        description: ak.get_value("FriendlyAppName").unwrap_or_default(),
                        registry_key: format!(r"HKCR\Applications\{app}"),
                    });
                }
            }
        }
        Ok(out)
    }

    fn list_com(&self) -> Sys2RustResult<Vec<ComRegItem>> {
        let mut out = Vec::new();
        let hkcr = RegKey::predef(HKEY_CLASSES_ROOT);
        if let Ok(clsids) = hkcr.open_subkey("CLSID") {
            for clsid in clsids.enum_keys().flatten().take(300) {
                if let Ok(ck) = clsids.open_subkey(&clsid)
                    && let Ok(inproc) = ck.open_subkey("InprocServer32")
                {
                    let dll: String = inproc.get_value("").unwrap_or_default();
                    if dll.is_empty() {
                        continue;
                    }
                    let prog_id = ck
                        .open_subkey("ProgID")
                        .and_then(|k| k.get_value::<String, _>(""))
                        .unwrap_or_default();
                    let tlib = ck
                        .open_subkey("TypeLib")
                        .and_then(|k| k.get_value::<String, _>(""))
                        .unwrap_or_default();
                    let (_, exists) = resolve_com_dll_path(&dll);
                    out.push(ComRegItem {
                        dll_path: dll,
                        clsid_count: 1,
                        prog_ids: prog_id,
                        type_lib: tlib,
                        last_registered: None,
                        file_exists: exists,
                        company: String::new(),
                        arch: "x64".to_string(),
                    });
                }
            }
        }
        Ok(out)
    }

    fn list_url_proto(&self) -> Sys2RustResult<Vec<UrlProtoItem>> {
        let mut out = Vec::new();
        let hkcr = RegKey::predef(HKEY_CLASSES_ROOT);
        for key_name in hkcr
            .enum_keys()
            .flatten()
            .filter(|k| !k.starts_with('.') && k != "CLSID")
        {
            if let Ok(pk) = hkcr.open_subkey(&key_name)
                && pk.get_raw_value("URL Protocol").is_ok()
            {
                let desc: String = pk.get_value("").unwrap_or_default();
                let cmd = pk
                    .open_subkey(r"shell\open\command")
                    .and_then(|k| k.get_value::<String, _>(""))
                    .unwrap_or_default();
                let disabled = pk.get_raw_value("LegacyDisable").is_ok();
                out.push(UrlProtoItem {
                    protocol_name: key_name.clone(),
                    description: desc,
                    command_line: cmd,
                    disabled,
                    registry_key: format!(r"HKCR\{key_name}"),
                    modified_time: None,
                });
            }
        }
        Ok(out)
    }

    fn list_appcompat(&self) -> Sys2RustResult<Vec<AppCompatItem>> {
        let mut out = Vec::new();
        let path = r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers";
        for (hive, scope) in [(HKEY_CURRENT_USER, "HKCU"), (HKEY_LOCAL_MACHINE, "HKLM")] {
            if let Ok(lk) = RegKey::predef(hive).open_subkey(path) {
                for (exe, val) in lk.enum_values().flatten() {
                    out.push(AppCompatItem {
                        file_exists: Path::new(&exe).exists(),
                        exe_path: exe,
                        layers: val.to_string(),
                        scope: scope.to_string(),
                        modified_time: None,
                    });
                }
            }
        }
        Ok(out)
    }

    fn list_mui_ver(&self) -> Sys2RustResult<Vec<MuiVerItem>> {
        let mut out = Vec::new();
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let mui_path = r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache";
        if let Ok(mk) = hkcu.open_subkey(mui_path) {
            for (name, val) in mk.enum_values().flatten().take(200) {
                let exe = name.split(".FriendlyAppName").next().unwrap_or(&name).to_string();
                let (desc, prod, ver, comp, orig, internal) = query_file_ver(&exe);
                let signer = verify_authenticode_status(&exe, &comp);
                out.push(MuiVerItem {
                    exe_path: exe,
                    file_description: if desc.is_empty() { val.to_string() } else { desc },
                    product_name: prod,
                    file_version: ver,
                    company: comp,
                    original_filename: orig,
                    internal_name: internal,
                    signer,
                });
            }
        }
        Ok(out)
    }

    fn list_ext_view(&self) -> Sys2RustResult<Vec<ExplorerExtItem>> {
        let mut out = Vec::new();
        let hkcr = RegKey::predef(HKEY_CLASSES_ROOT);
        let blocked = RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Blocked")
            .ok();
        for ext in hkcr.enum_keys().flatten().filter(|k| k.starts_with('.')) {
            if let Ok(shellex) = hkcr.open_subkey(format!(r"{ext}\ShellEx")) {
                for kind in shellex.enum_keys().flatten() {
                    if let Ok(hk) = shellex.open_subkey(&kind) {
                        let clsid: String = hk.get_value("").unwrap_or_default();
                        let dll = if !clsid.is_empty() {
                            hkcr.open_subkey(format!(r"CLSID\{clsid}\InprocServer32"))
                                .and_then(|k| k.get_value::<String, _>(""))
                                .unwrap_or_default()
                        } else {
                            String::new()
                        };
                        let enabled = blocked.as_ref().is_none_or(|b| b.get_raw_value(&clsid).is_err());
                        out.push(ExplorerExtItem {
                            extension: ext.clone(),
                            handler_kind: kind,
                            clsid,
                            target_dll: dll,
                            enabled,
                            description: String::new(),
                        });
                    }
                }
            }
        }
        Ok(out)
    }

    fn list_env_vars(&self) -> Sys2RustResult<Vec<EnvVarItem>> {
        let mut out = Vec::new();
        for (hive, scope, path) in [
            (HKEY_CURRENT_USER, "User", r"Environment"),
            (
                HKEY_LOCAL_MACHINE,
                "System",
                r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
            ),
        ] {
            if let Ok(ek) = RegKey::predef(hive).open_subkey(path) {
                for (name, val) in ek.enum_values().flatten() {
                    let raw = val.to_string();
                    let expanded = std::env::var(&name).unwrap_or_else(|_| raw.clone());
                    out.push(EnvVarItem {
                        scope: scope.to_string(),
                        name,
                        value: raw,
                        expanded_value: expanded,
                        registry_key: format!("{scope}\\{path}"),
                    });
                }
            }
        }
        Ok(out)
    }

    fn list_desktop_icons(&self) -> Sys2RustResult<Vec<DesktopIconItem>> {
        // Strictly NO cross-process memory write: uses VirtualAllocEx + LVM_GETITEMPOSITION + ReadProcessMemory!
        let mut out = Vec::new();
        let Some(listview) = find_desktop_listview() else {
            return Ok(out);
        };

        let count = match send_desktop_message_timeout(listview, LVM_GETITEMCOUNT, WPARAM(0), LPARAM(0)) {
            Ok(n) => usize::try_from(n.cast_signed().max(0)).unwrap_or(0),
            Err(_) => 0,
        };
        let mut pid = 0u32;
        // SAFETY: `listview` is a valid HWND and `pid` is writable stack storage.
        let _ = unsafe { GetWindowThreadProcessId(listview, Some(&raw mut pid)) };
        if pid == 0 || count == 0 {
            return Ok(out);
        }

        // SAFETY: Requests read/VM-op access to `pid` for reading Explorer icon coordinates.
        let Ok(h_proc_raw) = (unsafe { OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_READ, false, pid) }) else {
            return Ok(out);
        };
        let h_proc = OwnedHandleGuard(h_proc_raw);
        // SAFETY: `h_proc.0` is an open handle with `PROCESS_VM_OPERATION` and allocates `size_of::<POINT>()` bytes.
        let remote_pt = unsafe {
            VirtualAllocEx(
                h_proc.0,
                None,
                size_of::<POINT>(),
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        };
        if !remote_pt.is_null() {
            let mut remote_alloc = OwnedRemoteAlloc {
                process: h_proc.0,
                addr: remote_pt,
            };
            let now = Utc::now();
            for idx in 0..count.min(256) {
                match send_desktop_message_timeout(
                    listview,
                    LVM_GETITEMPOSITION,
                    WPARAM(idx),
                    LPARAM(remote_pt as isize),
                ) {
                    Ok(msg_res) if msg_res != 0 => {
                        let mut pt = POINT::default();
                        let mut read_n = 0usize;
                        // SAFETY: `h_proc.0` is open, `remote_pt` is a valid remote `POINT` allocation, and `pt` is writable stack storage.
                        if unsafe {
                            ReadProcessMemory(
                                h_proc.0,
                                remote_pt,
                                (&raw mut pt).cast(),
                                size_of::<POINT>(),
                                Some(&raw mut read_n),
                            )
                        }
                        .is_ok()
                        {
                            out.push(DesktopIconItem {
                                icon_name: format!("DesktopIcon_{idx}"),
                                x: pt.x,
                                y: pt.y,
                                monitor: "Primary".to_string(),
                                profile_name: "LiveExplorer".to_string(),
                                saved_at: now,
                            });
                        }
                    }
                    Ok(_) => {}
                    Err(timed_out) => {
                        if timed_out {
                            remote_alloc.disarm();
                        }
                        break;
                    }
                }
            }
        }
        Ok(out)
    }

    fn list_tray_icons(&self) -> Sys2RustResult<Vec<TrayIconItem>> {
        let mut out = Vec::new();
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        if let Ok(tn) =
            hkcu.open_subkey(r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\TrayNotify")
        {
            for name in ["IconStreams", "PastIconsStream"] {
                if let Ok(rv) = tn.get_raw_value(name) {
                    out.extend(parse_tray_notify_stream(name, &rv.bytes));
                }
            }
        }
        if let Ok(nis) = hkcu.open_subkey(r"Control Panel\NotifyIconSettings") {
            for sub in nis.enum_keys().flatten() {
                if let Ok(sk) = nis.open_subkey(&sub) {
                    let exe: String = sk.get_value("ExecutablePath").unwrap_or_default();
                    if exe.is_empty() {
                        continue;
                    }
                    let tip: String = sk.get_value("InitialTooltip").unwrap_or_default();
                    let promoted: u32 = sk.get_value("IsPromoted").unwrap_or(0);
                    out.push(TrayIconItem {
                        executable: exe,
                        tip_text: tip,
                        guid: sk.get_value("UID").unwrap_or_default(),
                        visibility: if promoted == 1 { "Show" } else { "OnlyNotifications" }.to_string(),
                        registry_key: format!(r"HKCU\Control Panel\NotifyIconSettings\{sub}"),
                    });
                }
            }
        }
        Ok(out)
    }

    fn audit_privacy(&self) -> Sys2RustResult<Vec<PrivacyAuditItem>> {
        let mut out = Vec::new();
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        for (cat, path) in [
            ("RunMRU", r"Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU"),
            (
                "TypedPaths",
                r"Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths",
            ),
            (
                "WordWheelQuery",
                r"Software\Microsoft\Windows\CurrentVersion\Explorer\WordWheelQuery",
            ),
        ] {
            if let Ok(k) = hkcu.open_subkey(path) {
                let vals: Vec<(String, String)> = k
                    .enum_values()
                    .flatten()
                    .filter(|(n, _)| n != "MRUList" && n != "MRUListEx")
                    .map(|(n, v)| (n, v.to_string()))
                    .collect();
                out.push(PrivacyAuditItem {
                    category: cat.to_string(),
                    location: format!("HKCU\\{path}"),
                    item_count: vals.len() as u64,
                    total_bytes: vals.iter().map(|(_, v)| v.len() as u64).sum(),
                    sample_entry: vals.first().map(|(_, v)| v.clone()).unwrap_or_default(),
                });
            }
        }

        let temp_dir = std::env::temp_dir();
        let mut count = 0u64;
        let mut total_bytes = 0u64;
        let mut sample = String::new();
        for dent in std::fs::read_dir(&temp_dir).into_iter().flatten().flatten().take(500) {
            if let Ok(m) = dent.metadata()
                && m.is_file()
            {
                count += 1;
                total_bytes += m.len();
                if sample.is_empty() {
                    sample = dent.file_name().to_string_lossy().to_string();
                }
            }
        }
        out.push(PrivacyAuditItem {
            category: "Temp".to_string(),
            location: temp_dir.display().to_string(),
            item_count: count,
            total_bytes,
            sample_entry: sample,
        });
        Ok(out)
    }

    fn toggle_startup(&self, entry_name: &str, enable: bool, dry_run: bool) -> Sys2RustResult<String> {
        if dry_run {
            return Ok(format!(
                "[dry-run] would set StartupApproved '{entry_name}' enabled={enable}"
            ));
        }
        let sources = [
            (
                HKEY_CURRENT_USER,
                "HKCU",
                r"Software\Microsoft\Windows\CurrentVersion\Run",
                r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
            ),
            (
                HKEY_LOCAL_MACHINE,
                "HKLM",
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
            ),
            (
                HKEY_LOCAL_MACHINE,
                "HKLM32",
                r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32",
            ),
        ];

        for (hive, label, run_path, app_path) in sources {
            let root = RegKey::predef(hive);
            let in_run = root
                .open_subkey(run_path)
                .is_ok_and(|k| k.get_raw_value(entry_name).is_ok());
            let in_app = root
                .open_subkey(app_path)
                .is_ok_and(|k| k.get_raw_value(entry_name).is_ok());
            if in_run || in_app {
                let (key, _) = root
                    .create_subkey_with_flags(app_path, KEY_READ | KEY_WRITE)
                    .map_err(|e| map_reg_err("RegOpenKey(StartupApproved)", e))?;
                let blob = encode_startup_approved(!enable, Some(Utc::now()));
                key.set_raw_value(
                    entry_name,
                    &winreg::RegValue {
                        vtype: winreg::enums::REG_BINARY,
                        bytes: blob.to_vec().into(),
                    },
                )
                .map_err(|e| map_reg_err("RegSetValue(StartupApproved)", e))?;
                return Ok(format!("set {label} StartupApproved '{entry_name}' enabled={enable}"));
            }
        }
        Err(Sys2RustError::NotFound(format!("startup entry '{entry_name}'")))
    }

    fn delete_startup(&self, entry_name: &str, dry_run: bool) -> Sys2RustResult<String> {
        if dry_run {
            return Ok(format!("[dry-run] would delete startup Run '{entry_name}'"));
        }
        let sources = [
            (
                HKEY_CURRENT_USER,
                "HKCU",
                r"Software\Microsoft\Windows\CurrentVersion\Run",
                r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
            ),
            (
                HKEY_LOCAL_MACHINE,
                "HKLM",
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
            ),
            (
                HKEY_LOCAL_MACHINE,
                "HKLM32",
                r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32",
            ),
        ];

        for (hive, label, run_path, app_path) in sources {
            let root = RegKey::predef(hive);
            if root
                .open_subkey(run_path)
                .is_ok_and(|k| k.get_raw_value(entry_name).is_ok())
            {
                let key = root
                    .open_subkey_with_flags(run_path, KEY_READ | KEY_WRITE)
                    .map_err(|e| map_reg_err("RegOpenKey(Run)", e))?;
                key.delete_value(entry_name)
                    .map_err(|e| map_reg_err("RegDeleteValue(Run)", e))?;
                if let Ok(ak) = root.open_subkey_with_flags(app_path, KEY_READ | KEY_WRITE) {
                    let _ = ak.delete_value(entry_name);
                }
                return Ok(format!("deleted {label} Run value '{entry_name}'"));
            }
        }
        Err(Sys2RustError::NotFound(format!("startup entry '{entry_name}'")))
    }

    fn restore_startup_run(
        &self,
        entry_name: &str,
        location: &str,
        command_line: &str,
        disabled: bool,
        dry_run: bool,
    ) -> Sys2RustResult<String> {
        let entry_name = validate_registry_segment(entry_name, "startup entry name")?;
        let loc = resolve_startup_run_location(location)?;
        if dry_run {
            return Ok(format!(
                "[dry-run] would recreate {} Run value '{entry_name}' = '{command_line}' (disabled={disabled})",
                loc.hive_label
            ));
        }
        let hive = match loc.hive {
            StartupHive::Hkcu => HKEY_CURRENT_USER,
            StartupHive::Hklm | StartupHive::Hklm32 => HKEY_LOCAL_MACHINE,
        };
        let root = RegKey::predef(hive);
        let (run_key, _) = root
            .create_subkey_with_flags(loc.run_path, KEY_READ | KEY_WRITE)
            .map_err(|e| map_reg_err("RegCreateKey(Run)", e))?;
        run_key
            .set_value(entry_name, &command_line)
            .map_err(|e| map_reg_err("RegSetValue(Run)", e))?;

        if disabled {
            let (app_key, _) = root
                .create_subkey_with_flags(loc.approved_path, KEY_READ | KEY_WRITE)
                .map_err(|e| map_reg_err("RegCreateKey(StartupApproved)", e))?;
            let blob = encode_startup_approved(true, Some(Utc::now()));
            app_key
                .set_raw_value(
                    entry_name,
                    &winreg::RegValue {
                        vtype: winreg::enums::REG_BINARY,
                        bytes: blob.to_vec().into(),
                    },
                )
                .map_err(|e| map_reg_err("RegSetValue(StartupApproved)", e))?;
        } else if let Ok(app_key) = root.open_subkey_with_flags(loc.approved_path, KEY_READ | KEY_WRITE) {
            let _ = app_key.delete_value(entry_name);
        }

        Ok(format!(
            "recreated {} Run value '{entry_name}' (disabled={disabled})",
            loc.hive_label
        ))
    }

    fn run_uninstall(&self, display_name: &str, quiet: bool, dry_run: bool) -> Sys2RustResult<String> {
        let items = self.list_uninstall()?;
        let Some(target) = items
            .into_iter()
            .find(|u| u.display_name.eq_ignore_ascii_case(display_name))
        else {
            return Err(Sys2RustError::NotFound(format!("installed program '{display_name}'")));
        };
        let cmd = if quiet && !target.quiet_uninstall_string.is_empty() {
            target.quiet_uninstall_string
        } else {
            target.uninstall_string
        };
        if cmd.trim().is_empty() {
            return Err(Sys2RustError::InvalidArgument(format!(
                "installed program '{display_name}' has empty uninstall command"
            )));
        }
        let parsed = parse_uninstall_command(&cmd, &system32_directory())?;
        if dry_run {
            return Ok(format!("[dry-run] would execute uninstaller: {}", parsed.command_line));
        }

        let app_w = wide_z(&parsed.application);
        let mut cmd_w = wide_z(&parsed.command_line);
        // SAFETY: `STARTUPINFOW` is a POD C struct valid when zero-initialized.
        let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
        si.cb = u32::try_from(size_of::<STARTUPINFOW>()).expect("struct size fits u32");
        // SAFETY: `PROCESS_INFORMATION` is a POD C struct valid when zero-initialized.
        let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        let flags = if quiet {
            CREATE_NO_WINDOW
        } else {
            PROCESS_CREATION_FLAGS(0)
        };
        // SAFETY: Passes explicit NUL-terminated `app_w` (`lpApplicationName`), mutable `cmd_w`, and stack `si`/`pi`.
        let create_res = unsafe {
            CreateProcessW(
                PCWSTR(app_w.as_ptr()),
                Some(PWSTR(cmd_w.as_mut_ptr())),
                None,
                None,
                false,
                flags,
                None,
                None,
                &raw const si,
                &raw mut pi,
            )
        };
        if let Err(e) = create_res {
            let code = e.code().0.cast_unsigned();
            if code == 5 || code == 0x8007_0005 || code == 740 || code == 0x8007_02E4 {
                return Err(Sys2RustError::PermissionDenied {
                    operation: "CreateProcessW(RunUninstall)",
                    detail: e.message(),
                    hint: "Run elevated as Administrator".to_string(),
                });
            }
            return Err(Sys2RustError::OsError {
                api: "CreateProcessW(RunUninstall)",
                code,
                message: e.message(),
            });
        }
        let _h_process = OwnedHandleGuard(pi.hProcess);
        let _h_thread = OwnedHandleGuard(pi.hThread);
        let pid = pi.dwProcessId;
        Ok(format!("launched uninstaller for '{display_name}' (pid={pid})"))
    }

    fn toggle_shellex(&self, clsid: &str, enable: bool, dry_run: bool) -> Sys2RustResult<String> {
        let clsid = validate_clsid_braced(clsid)?;
        if dry_run {
            return Ok(format!("[dry-run] would set ShellEx '{clsid}' enabled={enable}"));
        }
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        let blocked_path = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Blocked";
        let (key, _) = hklm
            .create_subkey_with_flags(blocked_path, KEY_READ | KEY_WRITE)
            .map_err(|e| map_reg_err("RegCreateKey(Shell Extensions\\Blocked)", e))?;
        if enable {
            match key.delete_value(clsid) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(map_reg_err("RegDeleteValue(Shell Extensions\\Blocked)", e)),
            }
        } else {
            key.set_value(clsid, &"Blocked by sys2rust")
                .map_err(|e| map_reg_err("RegSetValue(Shell Extensions\\Blocked)", e))?;
        }
        Ok(format!("set ShellEx '{clsid}' enabled={enable}"))
    }

    fn toggle_menu(&self, menu_key: &str, enable: bool, dry_run: bool) -> Sys2RustResult<String> {
        let candidates = validate_menu_key_targets(menu_key)?;
        if dry_run {
            return Ok(format!("[dry-run] would set shell menu '{menu_key}' enabled={enable}"));
        }
        let hkcr = RegKey::predef(HKEY_CLASSES_ROOT);

        let target_path = candidates
            .into_iter()
            .find(|p| hkcr.open_subkey(p).is_ok())
            .ok_or_else(|| Sys2RustError::NotFound(format!("shell menu '{menu_key}'")))?;

        let key = hkcr
            .open_subkey_with_flags(&target_path, KEY_READ | KEY_WRITE)
            .map_err(|e| map_reg_err("RegOpenKey(HKCR\\...\\shell)", e))?;
        if enable {
            match key.delete_value("LegacyDisable") {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(map_reg_err("RegDeleteValue(LegacyDisable)", e)),
            }
        } else {
            key.set_value("LegacyDisable", &"")
                .map_err(|e| map_reg_err("RegSetValue(LegacyDisable)", e))?;
        }
        Ok(format!("set shell menu '{target_path}' enabled={enable}"))
    }

    fn toggle_menu_new(&self, extension: &str, enable: bool, dry_run: bool) -> Sys2RustResult<String> {
        let extension = validate_file_extension(extension)?;
        if dry_run {
            return Ok(format!("[dry-run] would set ShellNew '{extension}' enabled={enable}"));
        }
        let hkcr = RegKey::predef(HKEY_CLASSES_ROOT);
        let path = format!(r"{extension}\ShellNew");
        let key = hkcr
            .open_subkey_with_flags(&path, KEY_READ | KEY_WRITE)
            .map_err(|e| map_reg_err("RegOpenKey(ShellNew)", e))?;
        if enable {
            match key.delete_value("LegacyDisable") {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(map_reg_err("RegDeleteValue(ShellNew\\LegacyDisable)", e)),
            }
        } else {
            key.set_value("LegacyDisable", &"")
                .map_err(|e| map_reg_err("RegSetValue(ShellNew\\LegacyDisable)", e))?;
        }
        Ok(format!("set ShellNew '{extension}' enabled={enable}"))
    }

    fn edit_filetype(&self, extension: &str, description: &str, dry_run: bool) -> Sys2RustResult<String> {
        let extension = validate_file_extension(extension)?;
        if dry_run {
            return Ok(format!("[dry-run] would set '{extension}' description='{description}'"));
        }
        let hkcr = RegKey::predef(HKEY_CLASSES_ROOT);
        let ext_key = hkcr
            .open_subkey_with_flags(extension, KEY_READ | KEY_WRITE)
            .map_err(|e| map_reg_err("RegOpenKey(HKCR\\ext)", e))?;
        let type_name: String = ext_key.get_value("").unwrap_or_default();
        if !type_name.is_empty() {
            let safe_prog_id = validate_prog_id(&type_name)?;
            if let Ok(tk) = hkcr.open_subkey_with_flags(safe_prog_id, KEY_READ | KEY_WRITE) {
                tk.set_value("", &description)
                    .map_err(|e| map_reg_err("RegSetValue(ProgID)", e))?;
                return Ok(format!("updated '{safe_prog_id}' ({extension}) description"));
            }
        }
        ext_key
            .set_value("", &description)
            .map_err(|e| map_reg_err("RegSetValue(HKCR\\ext)", e))?;
        Ok(format!("updated '{extension}' description"))
    }

    fn toggle_openwith(&self, app_name: &str, enable: bool, dry_run: bool) -> Sys2RustResult<String> {
        let app_name = validate_openwith_app(app_name)?;
        if dry_run {
            return Ok(format!("[dry-run] would set OpenWith '{app_name}' enabled={enable}"));
        }
        let hkcr = RegKey::predef(HKEY_CLASSES_ROOT);
        let path = format!(r"Applications\{app_name}");
        let key = hkcr
            .open_subkey_with_flags(&path, KEY_READ | KEY_WRITE)
            .map_err(|e| map_reg_err("RegOpenKey(HKCR\\Applications)", e))?;
        if enable {
            match key.delete_value("NoOpenWith") {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(map_reg_err("RegDeleteValue(NoOpenWith)", e)),
            }
        } else {
            key.set_value("NoOpenWith", &"")
                .map_err(|e| map_reg_err("RegSetValue(NoOpenWith)", e))?;
        }
        Ok(format!("set OpenWith '{app_name}' enabled={enable}"))
    }

    fn clean_com_orphan(&self, dll_path: &str, dry_run: bool) -> Sys2RustResult<String> {
        if dry_run {
            return Ok(format!("[dry-run] would clean orphan COM registration '{dll_path}'"));
        }
        let hkcr = RegKey::predef(HKEY_CLASSES_ROOT);
        let clsids = hkcr
            .open_subkey("CLSID")
            .map_err(|e| map_reg_err("RegOpenKey(HKCR\\CLSID)", e))?;

        let mut matched_clsids = Vec::new();
        for clsid in clsids.enum_keys().flatten() {
            if let Ok(ck) = clsids.open_subkey(&clsid)
                && let Ok(inproc) = ck.open_subkey("InprocServer32")
            {
                let dll: String = inproc.get_value("").unwrap_or_default();
                let (expanded, exists) = resolve_com_dll_path(&dll);
                if dll.eq_ignore_ascii_case(dll_path) || expanded.eq_ignore_ascii_case(dll_path) {
                    if has_unexpanded_env_var(&expanded) {
                        return Err(Sys2RustError::InvalidArgument(format!(
                            "COM target '{dll}' contains unexpanded environment variables and cannot be auto-cleaned"
                        )));
                    }
                    if is_under_system_root(&expanded) {
                        return Err(Sys2RustError::InvalidArgument(format!(
                            "COM target '{expanded}' resides under SystemRoot and cannot be auto-cleaned"
                        )));
                    }
                    if exists || (!expanded.contains('\\') && !expanded.contains('/')) {
                        return Err(Sys2RustError::InvalidArgument(format!(
                            "COM target '{expanded}' exists or is not an orphaned path"
                        )));
                    }
                    matched_clsids.push(clsid);
                }
            }
        }
        if matched_clsids.is_empty() {
            return Err(Sys2RustError::NotFound(format!(
                "orphaned COM registration for '{dll_path}'"
            )));
        }
        let backup_path = export_com_orphan_backup(&clsids, &matched_clsids)?;
        let clsids_rw = hkcr
            .open_subkey_with_flags("CLSID", KEY_READ | KEY_WRITE)
            .map_err(|e| map_reg_err("RegOpenKey(HKCR\\CLSID write)", e))?;
        for clsid in &matched_clsids {
            clsids_rw
                .delete_subkey_all(clsid)
                .map_err(|e| map_reg_err("RegDeleteTree(HKCR\\CLSID)", e))?;
        }
        Ok(format!(
            "cleaned {} orphaned COM registration(s) for '{dll_path}' (backup: {})",
            matched_clsids.len(),
            backup_path.display()
        ))
    }

    fn toggle_url_proto(&self, protocol: &str, enable: bool, dry_run: bool) -> Sys2RustResult<String> {
        let protocol = validate_url_protocol(protocol)?;
        if dry_run {
            return Ok(format!(
                "[dry-run] would set URL protocol '{protocol}' enabled={enable}"
            ));
        }
        let hkcr = RegKey::predef(HKEY_CLASSES_ROOT);
        let key = hkcr
            .open_subkey_with_flags(protocol, KEY_READ | KEY_WRITE)
            .map_err(|e| map_reg_err("RegOpenKey(HKCR\\protocol)", e))?;
        if key.get_raw_value("URL Protocol").is_err() && key.get_raw_value("LegacyDisable").is_err() {
            return Err(Sys2RustError::NotFound(format!("URL protocol '{protocol}'")));
        }
        if enable {
            match key.delete_value("LegacyDisable") {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(map_reg_err("RegDeleteValue(LegacyDisable)", e)),
            }
        } else {
            key.set_value("LegacyDisable", &"")
                .map_err(|e| map_reg_err("RegSetValue(LegacyDisable)", e))?;
        }
        Ok(format!("set URL protocol '{protocol}' enabled={enable}"))
    }

    fn set_appcompat(&self, exe_path: &str, layers: &str, scope: &str, dry_run: bool) -> Sys2RustResult<String> {
        let hive = if scope.eq_ignore_ascii_case("HKLM") {
            HKEY_LOCAL_MACHINE
        } else if scope.eq_ignore_ascii_case("HKCU") {
            HKEY_CURRENT_USER
        } else {
            return Err(Sys2RustError::InvalidArgument(format!(
                "unknown AppCompat scope '{scope}'; expected HKCU or HKLM"
            )));
        };
        if dry_run {
            return Ok(format!(
                "[dry-run] would set AppCompat '{layers}' on '{exe_path}' ({scope})"
            ));
        }
        let root = RegKey::predef(hive);
        let (key, _) = root
            .create_subkey_with_flags(
                r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers",
                KEY_READ | KEY_WRITE,
            )
            .map_err(|e| map_reg_err("RegCreateKey(AppCompatFlags)", e))?;
        key.set_value(exe_path, &layers)
            .map_err(|e| map_reg_err("RegSetValue(AppCompatFlags)", e))?;
        Ok(format!("set AppCompat '{layers}' on '{exe_path}' ({scope})"))
    }

    fn delete_appcompat(&self, exe_path: &str, scope: &str, dry_run: bool) -> Sys2RustResult<String> {
        let hive = if scope.eq_ignore_ascii_case("HKLM") {
            HKEY_LOCAL_MACHINE
        } else if scope.eq_ignore_ascii_case("HKCU") {
            HKEY_CURRENT_USER
        } else {
            return Err(Sys2RustError::InvalidArgument(format!(
                "unknown AppCompat scope '{scope}'; expected HKCU or HKLM"
            )));
        };
        if dry_run {
            return Ok(format!("[dry-run] would delete AppCompat '{exe_path}' ({scope})"));
        }
        let root = RegKey::predef(hive);
        match root.open_subkey_with_flags(
            r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers",
            KEY_READ | KEY_WRITE,
        ) {
            Ok(key) => match key.delete_value(exe_path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(map_reg_err("RegDeleteValue(AppCompatFlags)", e)),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(map_reg_err("RegOpenKey(AppCompatFlags)", e)),
        }
        Ok(format!("deleted AppCompat '{exe_path}' ({scope})"))
    }

    fn set_env_var(&self, scope: &str, name: &str, value: &str, dry_run: bool) -> Sys2RustResult<String> {
        let name = validate_registry_segment(name, "environment variable name")?;
        if name.contains('=') {
            return Err(Sys2RustError::InvalidArgument(
                "invalid environment variable name: '=' is forbidden".to_string(),
            ));
        }
        let (hive, path) = if scope.eq_ignore_ascii_case("User") {
            (HKEY_CURRENT_USER, "Environment")
        } else if scope.eq_ignore_ascii_case("System") {
            (
                HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
            )
        } else {
            return Err(Sys2RustError::InvalidArgument(format!(
                "unknown env scope '{scope}'; expected User or System"
            )));
        };
        if dry_run {
            return Ok(format!("[dry-run] would set {scope} env var {name}={value}"));
        }
        let key = RegKey::predef(hive)
            .open_subkey_with_flags(path, KEY_READ | KEY_WRITE)
            .map_err(|e| map_reg_err("RegOpenKey(Environment)", e))?;
        key.set_value(name, &value)
            .map_err(|e| map_reg_err("RegSetValue(Environment)", e))?;
        Ok(format!("set {scope} env var '{name}'"))
    }

    fn delete_env_var(&self, scope: &str, name: &str, dry_run: bool) -> Sys2RustResult<String> {
        let name = validate_registry_segment(name, "environment variable name")?;
        let (hive, path) = if scope.eq_ignore_ascii_case("User") {
            (HKEY_CURRENT_USER, "Environment")
        } else if scope.eq_ignore_ascii_case("System") {
            (
                HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
            )
        } else {
            return Err(Sys2RustError::InvalidArgument(format!(
                "unknown env scope '{scope}'; expected User or System"
            )));
        };
        if dry_run {
            return Ok(format!("[dry-run] would delete {scope} env var '{name}'"));
        }
        match RegKey::predef(hive).open_subkey_with_flags(path, KEY_READ | KEY_WRITE) {
            Ok(key) => match key.delete_value(name) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(map_reg_err("RegDeleteValue(Environment)", e)),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(map_reg_err("RegOpenKey(Environment)", e)),
        }
        Ok(format!("deleted {scope} env var '{name}'"))
    }

    fn restore_desktop_icons(&self, profile: &str, dry_run: bool) -> Sys2RustResult<String> {
        const MAX_DESKTOP_PROFILE_BYTES: u64 = 1024 * 1024;
        let profile_path = resolve_desktop_profile_path(profile)?;
        if dry_run {
            return Ok(format!(
                "[dry-run] would restore desktop icons for profile '{}' ({}) via LVM_SETITEMPOSITION (MAKELPARAM)",
                profile,
                profile_path.display()
            ));
        }
        let ini_text = sys2rust_core::read_regular_text_bounded(&profile_path, MAX_DESKTOP_PROFILE_BYTES)?;
        let icons = parse_desktop_icons_ini(&ini_text);
        if icons.is_empty() {
            return Err(Sys2RustError::Parse {
                format: "Desktop Icons INI",
                detail: format!("no icon coordinates found in '{}'", profile_path.display()),
            });
        }
        let Some(listview) = find_desktop_listview() else {
            return Err(Sys2RustError::SourceUnavailable {
                source_name: "Desktop SysListView32",
                detail: "Could not locate desktop SysListView32 under Progman or WorkerW".to_string(),
            });
        };

        // Zero cross-process memory write — LVM_SETITEMPOSITION packs (x, y) directly into LPARAM!
        let item_count = match send_desktop_message_timeout(listview, LVM_GETITEMCOUNT, WPARAM(0), LPARAM(0)) {
            Ok(n) => (n as isize).max(0) as usize,
            Err(true) => {
                return Err(Sys2RustError::SourceUnavailable {
                    source_name: "Desktop SysListView32",
                    detail: "SendMessageTimeoutW(LVM_GETITEMCOUNT) timed out (Explorer hung)".to_string(),
                });
            }
            Err(false) => 0,
        };
        let limit = if item_count > 0 {
            icons.len().min(item_count)
        } else {
            icons.len()
        };
        let mut applied = 0usize;
        for (idx, icon) in icons.iter().take(limit).enumerate() {
            let x = i16::try_from(icon.x.clamp(i32::from(i16::MIN), i32::from(i16::MAX)))
                .expect("clamped fits i16")
                .cast_unsigned() as isize;
            let y = i16::try_from(icon.y.clamp(i32::from(i16::MIN), i32::from(i16::MAX)))
                .expect("clamped fits i16")
                .cast_unsigned() as isize;
            let lparam = (y << 16) | (x & 0xFFFF);
            match send_desktop_message_timeout(listview, LVM_SETITEMPOSITION, WPARAM(idx), LPARAM(lparam)) {
                Ok(msg_res) if msg_res != 0 => applied += 1,
                Ok(_) => {}
                Err(true) => {
                    return Err(Sys2RustError::SourceUnavailable {
                        source_name: "Desktop SysListView32",
                        detail: "SendMessageTimeoutW(LVM_SETITEMPOSITION) timed out (Explorer hung)".to_string(),
                    });
                }
                Err(false) => break,
            }
        }
        Ok(format!(
            "restored {applied} of {} desktop icon(s) for profile '{}' from '{}'",
            icons.len(),
            profile,
            profile_path.display()
        ))
    }

    fn apply_desktop_icons(&self, icons: &[DesktopIconPosition], dry_run: bool) -> Sys2RustResult<String> {
        if dry_run {
            return Ok(format!(
                "[dry-run] would apply {} desktop icon position(s) via LVM_SETITEMPOSITION (MAKELPARAM)",
                icons.len()
            ));
        }
        if icons.is_empty() {
            return Ok("no desktop icon positions to apply".to_string());
        }
        let Some(listview) = find_desktop_listview() else {
            return Err(Sys2RustError::SourceUnavailable {
                source_name: "Desktop SysListView32",
                detail: "Could not locate desktop SysListView32 under Progman or WorkerW".to_string(),
            });
        };

        // Zero cross-process memory write — LVM_SETITEMPOSITION packs (x, y) directly into LPARAM!
        let item_count = match send_desktop_message_timeout(listview, LVM_GETITEMCOUNT, WPARAM(0), LPARAM(0)) {
            Ok(n) => (n as isize).max(0) as usize,
            Err(true) => {
                return Err(Sys2RustError::SourceUnavailable {
                    source_name: "Desktop SysListView32",
                    detail: "SendMessageTimeoutW(LVM_GETITEMCOUNT) timed out (Explorer hung)".to_string(),
                });
            }
            Err(false) => 0,
        };
        let limit = if item_count > 0 {
            icons.len().min(item_count)
        } else {
            icons.len()
        };
        let mut applied = 0usize;
        for (idx, icon) in icons.iter().take(limit).enumerate() {
            let x = i16::try_from(icon.x.clamp(i32::from(i16::MIN), i32::from(i16::MAX)))
                .expect("clamped fits i16")
                .cast_unsigned() as isize;
            let y = i16::try_from(icon.y.clamp(i32::from(i16::MIN), i32::from(i16::MAX)))
                .expect("clamped fits i16")
                .cast_unsigned() as isize;
            let lparam = (y << 16) | (x & 0xFFFF);
            match send_desktop_message_timeout(listview, LVM_SETITEMPOSITION, WPARAM(idx), LPARAM(lparam)) {
                Ok(msg_res) if msg_res != 0 => applied += 1,
                Ok(_) => {}
                Err(true) => {
                    return Err(Sys2RustError::SourceUnavailable {
                        source_name: "Desktop SysListView32",
                        detail: "SendMessageTimeoutW(LVM_SETITEMPOSITION) timed out (Explorer hung)".to_string(),
                    });
                }
                Err(false) => break,
            }
        }
        Ok(format!("applied {applied} of {} desktop icon position(s)", icons.len()))
    }

    fn clean_privacy(&self, categories: &[String], dry_run: bool) -> Sys2RustResult<String> {
        let canonical = validate_privacy_categories(categories)?;
        if dry_run {
            return Ok(format!(
                "[dry-run] would clean privacy categories: {}",
                canonical.join(", ")
            ));
        }

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let mut deleted = 0usize;
        let mut skipped = 0usize;

        for cat in &canonical {
            match *cat {
                "RunMRU" | "TypedPaths" | "WordWheelQuery" => {
                    let reg_path = format!(r"Software\Microsoft\Windows\CurrentVersion\Explorer\{cat}");
                    match hkcu.open_subkey_with_flags(&reg_path, KEY_READ | KEY_WRITE) {
                        Ok(k) => {
                            let names: Vec<String> = k.enum_values().flatten().map(|(n, _)| n).collect();
                            for n in names {
                                match k.delete_value(&n) {
                                    Ok(()) => deleted += 1,
                                    Err(_) => skipped += 1,
                                }
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(e) => return Err(map_reg_err("RegOpenKey(Privacy)", e)),
                    }
                }
                "Temp" => {
                    use std::os::windows::fs::MetadataExt;
                    use std::time::{Duration, SystemTime};
                    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
                    let cutoff = SystemTime::now().checked_sub(Duration::from_secs(24 * 60 * 60));
                    let temp_dir = std::env::temp_dir();
                    for entry in std::fs::read_dir(&temp_dir)? {
                        let dent = match entry {
                            Ok(d) => d,
                            Err(e) => {
                                tracing::warn!(error = %e, "temp directory entry enumeration error");
                                skipped += 1;
                                continue;
                            }
                        };
                        let p = dent.path();
                        let meta = match std::fs::symlink_metadata(&p) {
                            Ok(m) => m,
                            Err(_) => {
                                skipped += 1;
                                continue;
                            }
                        };
                        if meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                        {
                            skipped += 1;
                            continue;
                        }
                        let is_marker = p
                            .extension()
                            .and_then(|e| e.to_str())
                            .is_some_and(|e| e.eq_ignore_ascii_case("lock") || e.eq_ignore_ascii_case("pid"));
                        let is_old = match (cutoff, meta.modified()) {
                            (Some(limit), Ok(mtime)) => mtime <= limit,
                            _ => false,
                        };
                        if is_marker || !is_old {
                            skipped += 1;
                            continue;
                        }
                        if meta.is_file() {
                            match std::fs::remove_file(&p) {
                                Ok(()) => deleted += 1,
                                Err(_) => skipped += 1,
                            }
                        } else if meta.is_dir() {
                            match std::fs::remove_dir(&p) {
                                Ok(()) => deleted += 1,
                                Err(_) => skipped += 1,
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        Ok(format!(
            "cleaned categories [{}]: deleted={deleted}, skipped={skipped} (Temp age-gated >24h, non-restorable)",
            canonical.join(", ")
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn com_orphan_env_and_system_root_guards() {
        assert!(has_unexpanded_env_var(r"%SystemRoot%\System32\shell32.dll"));
        assert!(has_unexpanded_env_var(r"%CUSTOM_MISSING%\foo.dll"));
        assert!(!has_unexpanded_env_var(r"C:\Apps\missing.dll"));
        assert!(!has_unexpanded_env_var(r"C:\Apps\100%.dll"));

        let expanded = expand_env_strings(r"%SystemRoot%\System32\kernel32.dll");
        assert!(
            !has_unexpanded_env_var(&expanded),
            "expected SystemRoot expanded, got {expanded}"
        );
        assert!(is_under_system_root(&expanded));
        assert!(is_under_system_root(r"C:\Windows\System32\shell32.dll"));
        assert!(!is_under_system_root(r"C:\Program Files\Example\app.dll"));

        let (_, exists) = resolve_com_dll_path(r"%SystemRoot%\System32\kernel32.dll");
        assert!(exists, "live SystemRoot DLL must never be flagged as orphaned");

        let (_, bare_exists) = resolve_com_dll_path("nonexistent_bare_name_12345.dll");
        assert!(bare_exists, "bare DLL name must conservatively be treated as existing");
    }
}
