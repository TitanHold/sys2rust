use std::collections::BTreeMap;
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use sys2rust_core::binary::{
    decode_utf16le_nul, encode_hex_lower, filetime_to_datetime, read_i32_le, read_u32_le, read_u64_le,
};
use sys2rust_core::{AlignedBuf, Sys2RustConfig, Sys2RustError, Sys2RustResult};
use sys2rust_os::{AlignedBufFfiExt, enable_se_debug_privilege};
use windows::Wdk::Foundation::{NtQueryObject, OBJECT_INFORMATION_CLASS, ObjectTypeInformation};
use windows::Wdk::System::SystemInformation::{NtQuerySystemInformation, SYSTEM_INFORMATION_CLASS};
use windows::Wdk::System::Threading::{
    NtQueryInformationProcess, NtQueryInformationThread, ProcessBasicInformation, ProcessCommandLineInformation,
    THREADINFOCLASS,
};
use windows::Win32::Foundation::{
    CloseHandle, DBG_CONTINUE, DBG_EXCEPTION_NOT_HANDLED, DUPLICATE_CLOSE_SOURCE, DUPLICATE_SAME_ACCESS,
    DuplicateHandle, ERROR_ACCESS_DENIED, EXCEPTION_BREAKPOINT, FILETIME, HANDLE, HWND, LPARAM, MAX_PATH, NTSTATUS,
    WIN32_ERROR,
};
use windows::Win32::Security::{
    GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, LookupAccountSidW, SID_NAME_USE, TOKEN_QUERY,
    TOKEN_USER, TokenIntegrityLevel, TokenUser,
};
use windows::Win32::Storage::FileSystem::{
    FILE_TYPE_PIPE, GetFileType, GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
};
use windows::Win32::System::Diagnostics::Debug::{
    CREATE_PROCESS_DEBUG_EVENT, CloseThreadWaitChainSession, ContinueDebugEvent, DEBUG_EVENT, DebugActiveProcess,
    DebugActiveProcessStop, DebugSetProcessKillOnExit, EXCEPTION_DEBUG_EVENT, GetThreadWaitChain, LOAD_DLL_DEBUG_EVENT,
    OpenThreadWaitChainSession, ReadProcessMemory, SymCleanup, SymInitialize, WAIT_CHAIN_THREAD_OPTIONS,
    WAITCHAIN_NODE_INFO, WCT_OBJECT_TYPE, WaitForDebugEventEx,
};
use windows::Win32::System::Diagnostics::Etw::{
    CONTROLTRACE_HANDLE, CloseTrace, ControlTraceW, ENABLE_TRACE_PARAMETERS, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
    EVENT_PROPERTY_INFO, EVENT_RECORD, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES,
    EVENT_TRACE_REAL_TIME_MODE, EnableTraceEx2, OpenTraceW, PROCESS_TRACE_MODE_EVENT_RECORD,
    PROCESS_TRACE_MODE_REAL_TIME, PROPERTY_DATA_DESCRIPTOR, ProcessTrace, PropertyStruct, StartTraceW,
    TDH_INTYPE_ANSISTRING, TDH_INTYPE_FILETIME, TDH_INTYPE_HEXINT32, TDH_INTYPE_HEXINT64, TDH_INTYPE_INT8,
    TDH_INTYPE_INT16, TDH_INTYPE_INT32, TDH_INTYPE_INT64, TDH_INTYPE_POINTER, TDH_INTYPE_SIZET, TDH_INTYPE_UINT8,
    TDH_INTYPE_UINT16, TDH_INTYPE_UINT32, TDH_INTYPE_UINT64, TDH_INTYPE_UNICODESTRING, TRACE_EVENT_INFO,
    TdhGetEventInformation, TdhGetProperty, TdhGetPropertySize,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, HEAPENTRY32, HEAPLIST32, Heap32First, Heap32ListFirst, Heap32ListNext, Heap32Next,
    MODULEENTRY32W, Module32FirstW, Module32NextW, PROCESSENTRY32W, Process32FirstW, Process32NextW,
    TH32CS_SNAPHEAPLIST, TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32, TH32CS_SNAPPROCESS, TH32CS_SNAPTHREAD, THREADENTRY32,
    Thread32First, Thread32Next,
};
use windows::Win32::System::Memory::{
    MEM_COMMIT, MEM_IMAGE, MEM_MAPPED, MEM_PRIVATE, MEMORY_BASIC_INFORMATION, VirtualQueryEx,
};
use windows::Win32::System::ProcessStatus::{GetMappedFileNameW, GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows::Win32::System::Threading::{
    GR_GDIOBJECTS, GR_USEROBJECTS, GetCurrentProcess, GetCurrentThreadId, GetGuiResources, GetProcessTimes,
    OpenProcess, OpenProcessToken, OpenThread, PROCESS_NAME_FORMAT, PROCESS_QUERY_INFORMATION,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE, PROCESS_VM_READ, QueryFullProcessImageNameW, ResumeThread,
    SuspendThread, THREAD_GET_CONTEXT, THREAD_QUERY_INFORMATION, THREAD_QUERY_LIMITED_INFORMATION,
    THREAD_SUSPEND_RESUME, TerminateProcess,
};
use windows::Win32::UI::WindowsAndMessaging::{EnumWindows, GetWindowTextW, GetWindowThreadProcessId, IsHungAppWindow};
use windows::core::{BOOL, GUID, PWSTR};

use crate::backend::{
    DebugEventEntry, EtwLifecycleEntry, FileActivityEntry, GdiProcessEntry, HandleEntry, HeapBlockEntry,
    HungWindowEntry, LoadedDllEntry, MAX_STALLED_WORKERS, MemoryRegionEntry, OpenFileEntry, ProcBackend, ProcessEntry,
    ProcessEnvEntry, RawEtwEvent, ThreadEntry, decode_kernel_file_events, decode_kernel_process_events,
    parse_peb_environment_block, query_with_timeout,
};

#[repr(C)]
struct SystemHandleInformationExHeader {
    number_of_handles: usize,
    _reserved: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SystemHandleTableEntryInfoEx {
    object: usize,
    unique_process_id: usize,
    handle_value: usize,
    granted_access: u32,
    creator_back_trace_index: u16,
    object_type_index: u16,
    handle_attributes: u32,
    reserved: u32,
}

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: usize,
}

#[repr(C)]
struct ProcessBasicInfoRaw {
    exit_status: i32,
    peb_base_address: usize,
    affinity_mask: usize,
    base_priority: i32,
    unique_process_id: usize,
    inherited_from_unique_process_id: usize,
}

pub struct LiveProcBackend {
    cfg: Sys2RustConfig,
    stalled_handle_workers: Arc<AtomicUsize>,
}

impl LiveProcBackend {
    pub fn new(cfg: Sys2RustConfig) -> Self {
        let _ = enable_se_debug_privilege();
        Self {
            cfg,
            stalled_handle_workers: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn effective_pid(&self, pid_filter: Option<u32>) -> Option<u32> {
        pid_filter.or(self.cfg.pid_filter)
    }
}

fn wchar_slice_to_string(slice: &[u16]) -> String {
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    String::from_utf16_lossy(&slice[..end])
}

fn filetime_to_u64(ft: FILETIME) -> u64 {
    (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime)
}

fn query_process_image_path(handle: HANDLE) -> String {
    let mut buf = [0u16; 1024];
    let mut len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
    // SAFETY: `handle` is an open process handle and `buf` is a writable 1024-`u16` stack array matching `len`.
    let ok =
        unsafe { QueryFullProcessImageNameW(handle, PROCESS_NAME_FORMAT(0), PWSTR(buf.as_mut_ptr()), &raw mut len) }
            .is_ok();
    if ok {
        String::from_utf16_lossy(&buf[..len as usize])
    } else {
        String::new()
    }
}

fn query_process_cmdline(handle: HANDLE) -> String {
    let mut needed = 0u32;
    // SAFETY: Sizing query passes null buffer for `ProcessCommandLineInformation`.
    let _ = unsafe {
        NtQueryInformationProcess(
            handle,
            ProcessCommandLineInformation,
            std::ptr::null_mut(),
            0,
            &raw mut needed,
        )
    };
    if needed == 0 || needed > 65_536 {
        return String::new();
    }
    let mut buf = AlignedBuf::zeroed(needed as usize);
    let mut returned = 0u32;
    // SAFETY: `handle` is an open process handle and `buf` is 8-byte aligned with `needed` bytes.
    let status = unsafe {
        NtQueryInformationProcess(
            handle,
            ProcessCommandLineInformation,
            buf.as_mut_ptr().cast(),
            needed,
            &raw mut returned,
        )
    };
    if status.0 < 0 {
        return String::new();
    }
    let valid_len = if returned > 0 {
        (returned as usize).min(buf.byte_len())
    } else {
        buf.byte_len()
    };
    // SAFETY: `NtQueryInformationProcess` initialized `UnicodeString` at offset 0 within `valid_len`.
    let Some(us) = (unsafe { buf.as_ref_with_len::<UnicodeString>(valid_len) }) else {
        return String::new();
    };
    let byte_len = usize::from(us.length);
    if us.buffer == 0 || byte_len == 0 {
        return String::new();
    }
    if let Some(off) = buf.offset_of_ptr_within(us.buffer, byte_len, valid_len) {
        decode_utf16le_nul(&buf.as_bytes()[off..off + byte_len])
    } else {
        String::new()
    }
}

fn query_process_user_and_il(handle: HANDLE) -> (String, String) {
    let mut tok_raw = HANDLE::default();
    // SAFETY: `handle` is an open process handle and `tok_raw` receives an owned token handle.
    if unsafe { OpenProcessToken(handle, TOKEN_QUERY, &raw mut tok_raw) }.is_err() {
        return ("<access denied>".to_string(), "Unknown".to_string());
    }
    let tok = OwnedHandleGuard(tok_raw);

    let mut user_str = String::new();
    let mut len = 0u32;
    // SAFETY: `tok.0` is an open token handle; sizing call passes `None`.
    let _ = unsafe { GetTokenInformation(tok.0, TokenUser, None, 0, &raw mut len) };
    if len as usize >= size_of::<TOKEN_USER>() {
        let mut buf = AlignedBuf::zeroed(len as usize);
        let mut ret_len = 0u32;
        // SAFETY: `tok.0` is open and `buf` is 8-byte aligned with `len` writable bytes.
        let tok_ok =
            unsafe { GetTokenInformation(tok.0, TokenUser, Some(buf.as_mut_ptr().cast()), len, &raw mut ret_len) }
                .is_ok();
        if tok_ok {
            let valid_len = (ret_len as usize).min(buf.byte_len());
            // SAFETY: `GetTokenInformation` initialized `TOKEN_USER` within `valid_len`.
            if let Some(tu) = unsafe { buf.as_ref_with_len::<TOKEN_USER>(valid_len) } {
                let mut name = [0u16; 128];
                let mut name_len = u32::try_from(name.len()).unwrap_or(u32::MAX);
                let mut domain = [0u16; 128];
                let mut dom_len = u32::try_from(domain.len()).unwrap_or(u32::MAX);
                let mut use_kind = SID_NAME_USE::default();
                // SAFETY: `tu.User.Sid` points into `buf` and `name`/`domain` match `name_len`/`dom_len`.
                let lookup_ok = unsafe {
                    LookupAccountSidW(
                        None,
                        tu.User.Sid,
                        Some(PWSTR(name.as_mut_ptr())),
                        &raw mut name_len,
                        Some(PWSTR(domain.as_mut_ptr())),
                        &raw mut dom_len,
                        &raw mut use_kind,
                    )
                }
                .is_ok();
                if lookup_ok {
                    let d = String::from_utf16_lossy(&domain[..(dom_len as usize).min(domain.len())]);
                    let n = String::from_utf16_lossy(&name[..(name_len as usize).min(name.len())]);
                    user_str = if d.is_empty() { n } else { format!("{d}\\{n}") };
                }
            }
        }
    }

    let mut il_str = "Unknown".to_string();
    let mut il_len = 0u32;
    // SAFETY: `tok.0` is an open token handle; sizing call passes `None`.
    let _ = unsafe { GetTokenInformation(tok.0, TokenIntegrityLevel, None, 0, &raw mut il_len) };
    if il_len as usize >= size_of::<windows::Win32::Security::SID_AND_ATTRIBUTES>() {
        let mut buf = AlignedBuf::zeroed(il_len as usize);
        let mut ret_il_len = 0u32;
        // SAFETY: `tok.0` is open and `buf` is 8-byte aligned with `il_len` writable bytes.
        let il_ok = unsafe {
            GetTokenInformation(
                tok.0,
                TokenIntegrityLevel,
                Some(buf.as_mut_ptr().cast()),
                il_len,
                &raw mut ret_il_len,
            )
        }
        .is_ok();
        if il_ok {
            let valid_len = (ret_il_len as usize).min(buf.byte_len());
            // SAFETY: `GetTokenInformation` initialized `SID_AND_ATTRIBUTES` within `valid_len`.
            let maybe_sa = unsafe { buf.as_ref_with_len::<windows::Win32::Security::SID_AND_ATTRIBUTES>(valid_len) };
            if let Some(sa) = maybe_sa
                && !sa.Sid.0.is_null()
            {
                // SAFETY: `sa.Sid` is a non-null Windows SID returned in `buf`.
                let cnt_ptr = unsafe { GetSidSubAuthorityCount(sa.Sid) };
                // SAFETY: `cnt_ptr` is non-null and points to the SID sub-authority count byte.
                let cnt = if cnt_ptr.is_null() { 0 } else { unsafe { *cnt_ptr } };
                if cnt > 0 {
                    // SAFETY: `sa.Sid` is valid and `cnt - 1` is a valid sub-authority index.
                    let rid_ptr = unsafe { GetSidSubAuthority(sa.Sid, u32::from(cnt - 1)) };
                    // SAFETY: `rid_ptr` points to the sub-authority `u32` inside `sa.Sid`.
                    let rid = unsafe { *rid_ptr };
                    il_str = match rid {
                        0x0000 => "Untrusted",
                        0x1000 => "Low",
                        0x2000 => "Medium",
                        0x3000 => "High",
                        0x4000 => "System",
                        _ => "Protected",
                    }
                    .to_string();
                }
            }
        }
    }

    (user_str, il_str)
}

fn process_name_map() -> BTreeMap<u32, (String, u32, u32)> {
    let mut map = BTreeMap::new();
    // SAFETY: Enumerates Toolhelp32 process snapshot; closed by `OwnedHandleGuard`.
    let Ok(snap_raw) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
        return map;
    };
    let snap = OwnedHandleGuard(snap_raw);
    // SAFETY: `PROCESSENTRY32W` is a plain-old-data C struct valid when zeroed with `dwSize` set.
    let mut pe: PROCESSENTRY32W = unsafe { zeroed() };
    pe.dwSize = u32::try_from(size_of::<PROCESSENTRY32W>()).unwrap_or(u32::MAX);
    // SAFETY: `snap.0` is an open snapshot handle and `pe.dwSize` is initialized.
    if unsafe { Process32FirstW(snap.0, &raw mut pe) }.is_ok() {
        loop {
            let name = wchar_slice_to_string(&pe.szExeFile);
            map.insert(pe.th32ProcessID, (name, pe.th32ParentProcessID, pe.cntThreads));
            // SAFETY: `snap.0` and `pe` continue the active Toolhelp32 enumeration.
            if unsafe { Process32NextW(snap.0, &raw mut pe) }.is_err() {
                break;
            }
        }
    }
    map
}

fn query_file_version_strings(path: &str) -> (String, String, String) {
    if path.is_empty() {
        return (String::new(), String::new(), String::new());
    }
    let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
    let mut handle = 0u32;
    // SAFETY: `wide` is NUL-terminated UTF-16 and `handle` receives the dummy handle parameter.
    let sz = unsafe { GetFileVersionInfoSizeW(windows::core::PCWSTR(wide.as_ptr()), Some(&raw mut handle)) };
    if sz == 0 {
        return (String::new(), String::new(), String::new());
    }
    let mut buf = AlignedBuf::zeroed(sz as usize);
    // SAFETY: `buf` is sized to `sz` bytes as returned by `GetFileVersionInfoSizeW`.
    let info_ok = unsafe {
        GetFileVersionInfoW(
            windows::core::PCWSTR(wide.as_ptr()),
            Some(0),
            sz,
            buf.as_mut_ptr().cast(),
        )
    }
    .is_ok();
    if !info_ok {
        return (String::new(), String::new(), String::new());
    }

    let mut trans_ptr: *mut c_void = std::ptr::null_mut();
    let mut trans_len = 0u32;
    let trans_q: Vec<u16> = "\\VarFileInfo\\Translation\0".encode_utf16().collect();
    // SAFETY: `buf` holds the version resource block and `trans_q` is NUL-terminated UTF-16.
    let trans_ok = unsafe {
        VerQueryValueW(
            buf.as_ptr().cast(),
            windows::core::PCWSTR(trans_q.as_ptr()),
            &raw mut trans_ptr,
            &raw mut trans_len,
        )
    }
    .as_bool();
    let (lang, cp) = if trans_ok
        && trans_len >= 4
        && let Some(pair) = buf.read_u16_from_ptr(trans_ptr, 2)
    {
        (pair[0], pair[1])
    } else {
        (0x0409, 0x04B0)
    };

    let fetch = |key: &str| -> String {
        let sub: Vec<u16> = format!("\\StringFileInfo\\{lang:04x}{cp:04x}\\{key}\0")
            .encode_utf16()
            .collect();
        let mut val_ptr: *mut c_void = std::ptr::null_mut();
        let mut val_len = 0u32;
        // SAFETY: `buf` holds the version resource block and `sub` is NUL-terminated UTF-16.
        let ok = unsafe {
            VerQueryValueW(
                buf.as_ptr().cast(),
                windows::core::PCWSTR(sub.as_ptr()),
                &raw mut val_ptr,
                &raw mut val_len,
            )
        }
        .as_bool();
        if ok
            && val_len > 0
            && let Some(units) = buf.read_u16_from_ptr(val_ptr, val_len as usize)
        {
            wchar_slice_to_string(&units)
        } else {
            String::new()
        }
    };

    (fetch("ProductName"), fetch("FileVersion"), fetch("CompanyName"))
}

fn query_object_type_name(dup: HANDLE) -> String {
    let mut buf = AlignedBuf::zeroed(512);
    let mut ret = 0u32;
    let buf_len_u32 = u32::try_from(buf.byte_len()).unwrap_or(u32::MAX);
    // SAFETY: `dup` is an open duplicated handle and `buf` is 8-byte aligned with `buf_len_u32` bytes.
    let status = unsafe {
        NtQueryObject(
            Some(dup),
            ObjectTypeInformation,
            Some(buf.as_mut_ptr().cast()),
            buf_len_u32,
            Some(&raw mut ret),
        )
    };
    if status.0 < 0 {
        return String::new();
    }
    let valid_len = if ret > 0 {
        (ret as usize).min(buf.byte_len())
    } else {
        buf.byte_len()
    };
    // SAFETY: `NtQueryObject` initialized `UnicodeString` at offset 0 within `valid_len`.
    let Some(us) = (unsafe { buf.as_ref_with_len::<UnicodeString>(valid_len) }) else {
        return String::new();
    };
    let byte_len = usize::from(us.length);
    if let Some(off) = buf.offset_of_ptr_within(us.buffer, byte_len, valid_len) {
        decode_utf16le_nul(&buf.as_bytes()[off..off + byte_len])
    } else {
        String::new()
    }
}

struct OwnedHandleGuard(HANDLE);

// SAFETY: Win32 kernel `HANDLE`s are process-wide kernel object references safe to move and close from another thread.
unsafe impl Send for OwnedHandleGuard {}

impl Drop for OwnedHandleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `self.0` is an owned Win32 handle closed once on drop.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

// Win32 WCT session handle (`HWCT`) is `*mut c_void` in `windows` 0.62.
#[allow(clippy::upper_case_acronyms)]
type HWCT = *mut c_void;

struct WctSessionGuard(HWCT);

impl Drop for WctSessionGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is an owned non-null WCT session handle opened by `OpenThreadWaitChainSession`.
            unsafe {
                CloseThreadWaitChainSession(self.0);
            }
        }
    }
}

struct SymCleanupGuard(HANDLE);

impl SymCleanupGuard {
    fn init(hp: HANDLE) -> Option<Self> {
        // SAFETY: `hp` is an open process handle passed to `SymInitialize`.
        unsafe { SymInitialize(hp, None, true) }.ok().map(|()| Self(hp))
    }
}

impl Drop for SymCleanupGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `SymInitialize(self.0, None, true)` succeeded in `SymCleanupGuard::init` and `self.0` outlives this guard.
            unsafe {
                let _ = SymCleanup(self.0);
            }
        }
    }
}

struct ThreadSuspendGuard(HANDLE);

impl ThreadSuspendGuard {
    fn suspend(ht: HANDLE) -> Option<Self> {
        // SAFETY: `ht` is an open thread handle with `THREAD_SUSPEND_RESUME`; `SuspendThread` returns `u32::MAX` (`-1`) on failure.
        let prev = unsafe { SuspendThread(ht) };
        if prev == u32::MAX { None } else { Some(Self(ht)) }
    }
}

impl Drop for ThreadSuspendGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `SuspendThread` succeeded on `self.0` and `self.0` outlives this guard.
            unsafe {
                let _ = ResumeThread(self.0);
            }
        }
    }
}

fn query_object_name_sync(dup: OwnedHandleGuard) -> Option<String> {
    let _guard = dup;
    let dup = _guard.0;
    let mut buf = AlignedBuf::zeroed(2048);
    let mut ret = 0u32;
    let buf_len_u32 = u32::try_from(buf.byte_len()).unwrap_or(u32::MAX);
    // SAFETY: `dup` is an open duplicated handle and `buf` is 8-byte aligned with `buf_len_u32` bytes.
    let status = unsafe {
        NtQueryObject(
            Some(dup),
            OBJECT_INFORMATION_CLASS(1), // ObjectNameInformation
            Some(buf.as_mut_ptr().cast()),
            buf_len_u32,
            Some(&raw mut ret),
        )
    };
    if status.0 < 0 {
        return None;
    }
    let valid_len = if ret > 0 {
        (ret as usize).min(buf.byte_len())
    } else {
        buf.byte_len()
    };
    // SAFETY: `NtQueryObject` initialized `UnicodeString` at offset 0 within `valid_len`.
    let us = unsafe { buf.as_ref_with_len::<UnicodeString>(valid_len) }?;
    let byte_len = usize::from(us.length);
    let off = buf.offset_of_ptr_within(us.buffer, byte_len, valid_len)?;
    Some(decode_utf16le_nul(&buf.as_bytes()[off..off + byte_len]))
}

#[derive(Debug, Clone)]
enum TdhPropValue {
    Text(String),
    U64(u64),
    I64(i64),
}

impl TdhPropValue {
    fn as_str(&self) -> String {
        match self {
            Self::Text(s) => s.clone(),
            Self::U64(v) => v.to_string(),
            Self::I64(v) => v.to_string(),
        }
    }

    fn as_u64(&self) -> Option<u64> {
        match self {
            Self::U64(v) => Some(*v),
            Self::I64(v) => u64::try_from(*v).ok(),
            Self::Text(s) => s.parse().ok(),
        }
    }

    fn as_i64(&self) -> Option<i64> {
        match self {
            Self::I64(v) => Some(*v),
            Self::U64(v) => i64::try_from(*v).ok(),
            Self::Text(s) => s.parse().ok(),
        }
    }
}

#[derive(Debug, Clone)]
struct TdhDecodedEvent {
    event_id: u16,
    pid: u32,
    timestamp: DateTime<Utc>,
    task_name: String,
    opcode_name: String,
    props: BTreeMap<String, TdhPropValue>,
}

#[derive(Default)]
struct EtwSessionSink {
    raw_events: Mutex<Vec<RawEtwEvent>>,
    tdh_events: Mutex<Vec<TdhDecodedEvent>>,
}

fn read_tdh_string_at(buf: &AlignedBuf, offset: u32, valid_len: usize) -> String {
    if offset == 0 {
        return String::new();
    }
    let Some(wide) = buf.read_utf16_nul_within(offset as usize, valid_len) else {
        return String::new();
    };
    wchar_slice_to_string(&wide)
}

// SAFETY: Caller must pass a valid `EVENT_RECORD` reference provided synchronously by ETW `ProcessTrace`.
unsafe fn extract_tdh_event(
    rec: &EVENT_RECORD,
    event_id: u16,
    pid: u32,
    timestamp: DateTime<Utc>,
) -> Option<TdhDecodedEvent> {
    let mut info_sz = 0u32;
    // SAFETY: `rec` is a live `EVENT_RECORD` reference supplied by ETW; sizing query passes `None`.
    let st = unsafe { TdhGetEventInformation(rec, None, None, &raw mut info_sz) };
    if info_sz == 0 || (st != 0 && st != 122) {
        return None;
    }
    let mut buf = AlignedBuf::zeroed(info_sz as usize);
    let mut out_sz = info_sz;
    let info_ptr = buf.as_mut_ptr().cast::<TRACE_EVENT_INFO>();
    // SAFETY: `buf` is 8-byte aligned and allocated for `info_sz` bytes.
    let info_res = unsafe { TdhGetEventInformation(rec, None, Some(info_ptr), &raw mut out_sz) };
    if info_res != 0 {
        return None;
    }
    let valid_len = (out_sz as usize).min(buf.byte_len());
    // SAFETY: `TdhGetEventInformation` initialized `TRACE_EVENT_INFO` at offset 0 within `valid_len`.
    let info = unsafe { buf.as_ref_with_len::<TRACE_EVENT_INFO>(valid_len) }?;
    let task_name = read_tdh_string_at(&buf, info.TaskNameOffset, valid_len);
    let opcode_name = read_tdh_string_at(&buf, info.OpcodeNameOffset, valid_len);
    let arr_off = std::mem::offset_of!(TRACE_EVENT_INFO, EventPropertyInfoArray);
    let max_fit = valid_len.saturating_sub(arr_off) / size_of::<EVENT_PROPERTY_INFO>();
    let count = (info.TopLevelPropertyCount as usize).min(64).min(max_fit);
    // SAFETY: `TdhGetEventInformation` initialized `count` `EVENT_PROPERTY_INFO` items at `arr_off`.
    let prop_slice =
        unsafe { buf.as_slice_at_with_len::<EVENT_PROPERTY_INFO>(arr_off, count, valid_len) }.unwrap_or(&[]);
    let mut props = BTreeMap::new();

    for epi in prop_slice {
        if (epi.Flags.0 & PropertyStruct.0) != 0 {
            continue;
        }
        let Some(name_wide) = buf.read_utf16_nul_within(epi.NameOffset as usize, valid_len) else {
            continue;
        };
        let name = wchar_slice_to_string(&name_wide);
        if name.is_empty() {
            continue;
        }
        let desc = PROPERTY_DATA_DESCRIPTOR {
            PropertyName: name_wide.as_ptr() as u64,
            ArrayIndex: u32::MAX,
            Reserved: 0,
        };
        let mut prop_sz = 0u32;
        // SAFETY: `rec` is valid and `name_wide` is NUL-terminated UTF-16 for `desc.PropertyName`.
        let sz_rc = unsafe { TdhGetPropertySize(rec, None, &[desc], &raw mut prop_sz) };
        if sz_rc != 0 || prop_sz == 0 || prop_sz > 65_536 {
            continue;
        }
        let mut pbuf = vec![0u8; prop_sz as usize];
        // SAFETY: `pbuf` is allocated for `prop_sz` bytes matching `TdhGetPropertySize`.
        if unsafe { TdhGetProperty(rec, None, &[desc], &mut pbuf) } != 0 {
            continue;
        }
        // SAFETY: Non-struct properties (`PropertyStruct` flag was checked false above) use `nonStructType`.
        let in_type = i32::from(unsafe { epi.Anonymous1.nonStructType.InType });
        let val = if in_type == TDH_INTYPE_UNICODESTRING.0 {
            TdhPropValue::Text(decode_utf16le_nul(&pbuf))
        } else if in_type == TDH_INTYPE_ANSISTRING.0 {
            let end = pbuf.iter().position(|&b| b == 0).unwrap_or(pbuf.len());
            TdhPropValue::Text(String::from_utf8_lossy(&pbuf[..end]).to_string())
        } else if in_type == TDH_INTYPE_UINT8.0 {
            TdhPropValue::U64(u64::from(*pbuf.first().unwrap_or(&0)))
        } else if in_type == TDH_INTYPE_INT8.0 {
            TdhPropValue::I64(i64::from((*pbuf.first().unwrap_or(&0)).cast_signed()))
        } else if in_type == TDH_INTYPE_UINT16.0 && pbuf.len() >= 2 {
            TdhPropValue::U64(u64::from(u16::from_le_bytes([pbuf[0], pbuf[1]])))
        } else if in_type == TDH_INTYPE_INT16.0 && pbuf.len() >= 2 {
            TdhPropValue::I64(i64::from(i16::from_le_bytes([pbuf[0], pbuf[1]])))
        } else if (in_type == TDH_INTYPE_UINT32.0 || in_type == TDH_INTYPE_HEXINT32.0) && pbuf.len() >= 4 {
            TdhPropValue::U64(u64::from(read_u32_le(&pbuf, 0).unwrap_or(0)))
        } else if in_type == TDH_INTYPE_INT32.0 && pbuf.len() >= 4 {
            TdhPropValue::I64(i64::from(read_i32_le(&pbuf, 0).unwrap_or(0)))
        } else if (in_type == TDH_INTYPE_UINT64.0
            || in_type == TDH_INTYPE_HEXINT64.0
            || in_type == TDH_INTYPE_FILETIME.0)
            && pbuf.len() >= 8
        {
            TdhPropValue::U64(read_u64_le(&pbuf, 0).unwrap_or(0))
        } else if in_type == TDH_INTYPE_INT64.0 && pbuf.len() >= 8 {
            TdhPropValue::I64(read_u64_le(&pbuf, 0).unwrap_or(0).cast_signed())
        } else if in_type == TDH_INTYPE_POINTER.0 || in_type == TDH_INTYPE_SIZET.0 {
            if pbuf.len() >= 8 {
                TdhPropValue::U64(read_u64_le(&pbuf, 0).unwrap_or(0))
            } else if pbuf.len() >= 4 {
                TdhPropValue::U64(u64::from(read_u32_le(&pbuf, 0).unwrap_or(0)))
            } else {
                continue;
            }
        } else {
            continue;
        };
        props.insert(name, val);
    }

    Some(TdhDecodedEvent {
        event_id,
        pid,
        timestamp,
        task_name,
        opcode_name,
        props,
    })
}

// SAFETY: ETW `PEVENT_RECORD_CALLBACK` invoked synchronously during `ProcessTrace` while `EtwSessionSink` is alive.
unsafe extern "system" fn etw_record_callback(record: *mut EVENT_RECORD) {
    if record.is_null() {
        return;
    }
    // SAFETY: `record` was checked non-null and is valid for the duration of the ETW callback.
    let rec = unsafe { &*record };
    if rec.UserContext.is_null() {
        return;
    }
    // SAFETY: `rec.UserContext` was set to `sink_ptr` (`*mut EtwSessionSink`) which outlives `ProcessTrace` and `worker.join()`.
    let sink = unsafe { &*(rec.UserContext.cast::<EtwSessionSink>()) };
    let pid = rec.EventHeader.ProcessId;
    let event_id = rec.EventHeader.EventDescriptor.Id;
    let ts_ticks = rec.EventHeader.TimeStamp;
    let timestamp = if ts_ticks > 0 {
        filetime_to_datetime(ts_ticks.cast_unsigned()).unwrap_or_else(Utc::now)
    } else {
        Utc::now()
    };
    let data = if !rec.UserData.is_null() && rec.UserDataLength > 0 {
        // SAFETY: `rec.UserData` is non-null and valid for `rec.UserDataLength` bytes during this callback.
        unsafe { std::slice::from_raw_parts(rec.UserData.cast::<u8>(), usize::from(rec.UserDataLength)) }.to_vec()
    } else {
        Vec::new()
    };
    let g = rec.EventHeader.ProviderId;
    let guid_str = format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        g.data1,
        g.data2,
        g.data3,
        g.data4[0],
        g.data4[1],
        g.data4[2],
        g.data4[3],
        g.data4[4],
        g.data4[5],
        g.data4[6],
        g.data4[7]
    );
    if let Ok(mut guard) = sink.raw_events.lock()
        && guard.len() < 8192
    {
        guard.push(RawEtwEvent {
            provider_guid: guid_str,
            event_id,
            pid,
            timestamp,
            user_data: data,
        });
    }
    // SAFETY: `rec` is a live `EVENT_RECORD` reference supplied by ETW.
    let maybe_decoded = unsafe { extract_tdh_event(rec, event_id, pid, timestamp) };
    if let Some(decoded) = maybe_decoded
        && let Ok(mut guard) = sink.tdh_events.lock()
        && guard.len() < 8192
    {
        guard.push(decoded);
    }
}

fn init_etw_properties(buf: &mut AlignedBuf) -> Option<*mut EVENT_TRACE_PROPERTIES> {
    buf.zero_fill();
    let total_bytes = u32::try_from(buf.capacity_bytes()).unwrap_or(u32::MAX);
    // SAFETY: `EVENT_TRACE_PROPERTIES` is a plain-old-data C struct valid when all-zero initialized inside `AlignedBuf`.
    let props = unsafe { buf.as_mut::<EVENT_TRACE_PROPERTIES>()? };
    props.Wnode.BufferSize = total_bytes;
    props.Wnode.Flags = 0x0002_0000; // WNODE_FLAG_TRACED_GUID
    props.Wnode.ClientContext = 1; // QPC
    props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    props.LoggerNameOffset = u32::try_from(size_of::<EVENT_TRACE_PROPERTIES>()).unwrap_or(u32::MAX);
    Some(&raw mut *props)
}

fn run_etw_capture(
    session_name: &str,
    provider_guid: GUID,
    capture_ms: u64,
) -> Sys2RustResult<(Vec<RawEtwEvent>, Vec<TdhDecodedEvent>)> {
    let sink_ptr = Box::into_raw(Box::new(EtwSessionSink::default()));
    let name_w: Vec<u16> = session_name.encode_utf16().chain(std::iter::once(0)).collect();
    let prop_size = size_of::<EVENT_TRACE_PROPERTIES>() + name_w.len() * 2 + 128;
    let mut stop_buf = AlignedBuf::zeroed(prop_size);
    let mut prop_buf = AlignedBuf::zeroed(prop_size);

    // Ensure stale session with same name is stopped first using a separate buffer so
    // ControlTraceW(STOP) never corrupts the properties passed to StartTraceW.
    if let Some(stop_props) = init_etw_properties(&mut stop_buf) {
        // SAFETY: `stop_props` points into `stop_buf` and `name_w` is NUL-terminated UTF-16.
        let _ = unsafe {
            ControlTraceW(
                CONTROLTRACE_HANDLE::default(),
                windows::core::PCWSTR(name_w.as_ptr()),
                stop_props,
                EVENT_TRACE_CONTROL_STOP,
            )
        };
    }

    let Some(start_props) = init_etw_properties(&mut prop_buf) else {
        // SAFETY: `sink_ptr` came from `Box::into_raw` and has not been shared with any consumer.
        unsafe { drop(Box::from_raw(sink_ptr)) };
        return Err(Sys2RustError::SourceUnavailable {
            source_name: "ETW Real-Time Session",
            detail: "Failed to initialize aligned EVENT_TRACE_PROPERTIES buffer".to_string(),
        });
    };

    let mut trace_handle = CONTROLTRACE_HANDLE::default();
    // SAFETY: `start_props` points into `prop_buf` and `name_w` is NUL-terminated UTF-16.
    let err = unsafe {
        StartTraceW(
            &raw mut trace_handle,
            windows::core::PCWSTR(name_w.as_ptr()),
            start_props,
        )
    };
    if err == ERROR_ACCESS_DENIED {
        // SAFETY: `sink_ptr` came from `Box::into_raw` and no trace session started.
        unsafe { drop(Box::from_raw(sink_ptr)) };
        return Err(Sys2RustError::PermissionDenied {
            operation: "StartTraceW",
            detail: format!("Access denied starting ETW session '{session_name}'"),
            hint: "Run elevated as Administrator or add the user to 'Performance Log Users'".to_string(),
        });
    }
    if err != WIN32_ERROR(0) {
        // SAFETY: `sink_ptr` came from `Box::into_raw` and no trace session started.
        unsafe { drop(Box::from_raw(sink_ptr)) };
        return Err(Sys2RustError::SourceUnavailable {
            source_name: "ETW Real-Time Session",
            detail: format!("StartTraceW('{session_name}') returned code {}", err.0),
        });
    }

    // SAFETY: `trace_handle` is an active ETW session handle and `provider_guid` is valid.
    let enable_err = unsafe {
        EnableTraceEx2(
            trace_handle,
            &raw const provider_guid,
            EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
            4,
            u64::MAX,
            0,
            0,
            None::<*const ENABLE_TRACE_PARAMETERS>,
        )
    };
    if enable_err != WIN32_ERROR(0) {
        if let Some(stop_props) = init_etw_properties(&mut stop_buf) {
            // SAFETY: `trace_handle` is active; stop it before returning error.
            let _ = unsafe {
                ControlTraceW(
                    trace_handle,
                    windows::core::PCWSTR(name_w.as_ptr()),
                    stop_props,
                    EVENT_TRACE_CONTROL_STOP,
                )
            };
        }
        // SAFETY: `sink_ptr` came from `Box::into_raw` and consumer was never opened.
        unsafe { drop(Box::from_raw(sink_ptr)) };
        return Err(Sys2RustError::SourceUnavailable {
            source_name: "ETW EnableTraceEx2",
            detail: format!("EnableTraceEx2 failed with code {}", enable_err.0),
        });
    }

    let mut log_name_w = name_w.clone();
    // SAFETY: `EVENT_TRACE_LOGFILEW` is a plain-old-data C struct valid when zeroed before populating fields.
    let mut logfile: EVENT_TRACE_LOGFILEW = unsafe { zeroed() };
    logfile.LoggerName = PWSTR(log_name_w.as_mut_ptr());
    logfile.Anonymous1.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    logfile.Anonymous2.EventRecordCallback = Some(etw_record_callback);
    logfile.Context = sink_ptr.cast();

    // SAFETY: `logfile` references live `log_name_w` and `sink_ptr` for the trace session.
    let consumer = unsafe { OpenTraceW(&raw mut logfile) };
    if consumer.Value == u64::MAX {
        if let Some(stop_props) = init_etw_properties(&mut stop_buf) {
            // SAFETY: `trace_handle` is active; stop it before returning error.
            let _ = unsafe {
                ControlTraceW(
                    trace_handle,
                    windows::core::PCWSTR(name_w.as_ptr()),
                    stop_props,
                    EVENT_TRACE_CONTROL_STOP,
                )
            };
        }
        // SAFETY: `sink_ptr` came from `Box::into_raw` and `OpenTraceW` failed.
        unsafe { drop(Box::from_raw(sink_ptr)) };
        return Err(Sys2RustError::SourceUnavailable {
            source_name: "ETW OpenTraceW",
            detail: format!("OpenTraceW('{session_name}') returned INVALID_PROCESSTRACE_HANDLE"),
        });
    }

    let worker = std::thread::spawn(move || {
        let handles = [consumer];
        // SAFETY: `consumer` is a valid opened ETW consumer handle and `sink_ptr` outlives `worker.join()`.
        let _ = unsafe { ProcessTrace(&handles, None, None) };
    });

    std::thread::sleep(std::time::Duration::from_millis(capture_ms.clamp(50, 2000)));
    if let Some(stop_props) = init_etw_properties(&mut stop_buf) {
        // SAFETY: `trace_handle` is active; stop trace so `ProcessTrace` terminates cleanly.
        let _ = unsafe {
            ControlTraceW(
                trace_handle,
                windows::core::PCWSTR(name_w.as_ptr()),
                stop_props,
                EVENT_TRACE_CONTROL_STOP,
            )
        };
    }
    // SAFETY: `consumer` is an opened ETW trace handle.
    let _ = unsafe { CloseTrace(consumer) };
    let _ = worker.join();

    // SAFETY: `worker` has joined, so `etw_record_callback` can no longer access `sink_ptr`.
    let sink = unsafe { Box::from_raw(sink_ptr) };
    let raw = sink.raw_events.into_inner().unwrap_or_default();
    let tdh = sink.tdh_events.into_inner().unwrap_or_default();
    Ok((raw, tdh))
}

fn map_tdh_file_events(events: &[TdhDecodedEvent]) -> Vec<FileActivityEntry> {
    let mut key_to_path: BTreeMap<(u32, u64), String> = BTreeMap::new();
    let mut stats: BTreeMap<(u32, String), FileActivityEntry> = BTreeMap::new();

    for ev in events {
        let file_key = ev
            .props
            .get("FileKey")
            .or_else(|| ev.props.get("FileObject"))
            .and_then(TdhPropValue::as_u64)
            .unwrap_or(0);
        let inline_path = ev
            .props
            .get("OpenPath")
            .or_else(|| ev.props.get("FileName"))
            .map(TdhPropValue::as_str)
            .unwrap_or_default();
        let io_size = ev
            .props
            .get("IoSize")
            .or_else(|| ev.props.get("TransferSize"))
            .and_then(TdhPropValue::as_u64)
            .unwrap_or(0);

        let resolved_path = if !inline_path.is_empty() {
            if file_key != 0 {
                key_to_path.insert((ev.pid, file_key), inline_path.clone());
            }
            inline_path
        } else if let Some(known) = key_to_path.get(&(ev.pid, file_key)) {
            known.clone()
        } else {
            format!("<FileKey:{file_key:#x}>")
        };

        let entry = stats
            .entry((ev.pid, resolved_path.clone()))
            .or_insert_with(|| FileActivityEntry {
                file_path: resolved_path,
                open_count: 0,
                close_count: 0,
                read_count: 0,
                write_count: 0,
                read_bytes: 0,
                write_bytes: 0,
                last_activity_time: ev.timestamp,
                pid: ev.pid,
            });
        if ev.timestamp > entry.last_activity_time {
            entry.last_activity_time = ev.timestamp;
        }

        let op_lower = ev.opcode_name.to_ascii_lowercase();
        let task_lower = ev.task_name.to_ascii_lowercase();
        if ev.event_id == 10
            || ev.event_id == 12
            || ev.event_id == 30
            || op_lower.contains("create")
            || task_lower.contains("create")
        {
            entry.open_count += 1;
        } else if ev.event_id == 14 || op_lower.contains("close") {
            entry.close_count += 1;
        } else if ev.event_id == 15 || op_lower.contains("read") || task_lower.contains("read") {
            entry.read_count += 1;
            entry.read_bytes = entry.read_bytes.saturating_add(io_size);
        } else if ev.event_id == 16 || op_lower.contains("write") || task_lower.contains("write") {
            entry.write_count += 1;
            entry.write_bytes = entry.write_bytes.saturating_add(io_size);
        }
    }
    stats.into_values().collect()
}

fn map_tdh_process_events(events: &[TdhDecodedEvent]) -> Vec<EtwLifecycleEntry> {
    events
        .iter()
        .map(|ev| {
            let pid = ev
                .props
                .get("ProcessID")
                .or_else(|| ev.props.get("ProcessId"))
                .and_then(TdhPropValue::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(ev.pid);
            let parent_pid = ev
                .props
                .get("ParentProcessID")
                .or_else(|| ev.props.get("ParentProcessId"))
                .and_then(TdhPropValue::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(0);
            let image_path = ev
                .props
                .get("ImageName")
                .or_else(|| ev.props.get("FileName"))
                .map(TdhPropValue::as_str)
                .unwrap_or_default();
            let command_line = ev
                .props
                .get("CommandLine")
                .map(TdhPropValue::as_str)
                .unwrap_or_default();
            let exit_code = ev
                .props
                .get("ExitCode")
                .and_then(TdhPropValue::as_i64)
                .and_then(|v| i32::try_from(v).ok())
                .unwrap_or(0);
            let event_type = match ev.event_id {
                1 => "ProcessStart".to_string(),
                2 => "ProcessStop".to_string(),
                5 => "ImageLoad".to_string(),
                other => {
                    if !ev.task_name.is_empty() {
                        ev.task_name.clone()
                    } else {
                        format!("Event_{other}")
                    }
                }
            };
            EtwLifecycleEntry {
                timestamp: ev.timestamp,
                event_type,
                pid,
                parent_pid,
                image_path,
                exit_code,
                command_line,
            }
        })
        .collect()
}

impl ProcBackend for LiveProcBackend {
    fn list_processes(&self) -> Sys2RustResult<Vec<ProcessEntry>> {
        let mut out = Vec::new();
        let proc_map = process_name_map();
        for (pid, (name, ppid, _threads)) in proc_map {
            if let Some(filter) = self.cfg.pid_filter
                && pid != filter
            {
                continue;
            }
            if !self.cfg.include_system && pid <= 4 {
                continue;
            }

            let mut image_path = String::new();
            let mut cmdline = String::new();
            let mut session_id = 0u32;
            let mut user = "<access denied>".to_string();
            let mut il = "Unknown".to_string();
            let mut ws_bytes = 0u64;
            let mut priv_bytes = 0u64;
            let mut cpu_ms = 0u64;

            // SAFETY: `pid` is a process identifier and `session_id` receives its session ID.
            let _ = unsafe { windows::Win32::System::RemoteDesktop::ProcessIdToSessionId(pid, &raw mut session_id) };
            // SAFETY: Opens `pid` read-only (`PROCESS_QUERY_LIMITED_INFORMATION`), managed by `OwnedHandleGuard`.
            let opened = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, false, pid) }
                // SAFETY: Fallback open with `PROCESS_QUERY_LIMITED_INFORMATION` only.
                .or_else(|_| unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) });
            if let Ok(h_raw) = opened {
                let h = OwnedHandleGuard(h_raw);
                image_path = query_process_image_path(h.0);
                cmdline = query_process_cmdline(h.0);
                (user, il) = query_process_user_and_il(h.0);

                // SAFETY: `PROCESS_MEMORY_COUNTERS` is a plain-old-data C struct valid when zeroed with `cb` set.
                let mut pmc: PROCESS_MEMORY_COUNTERS = unsafe { zeroed() };
                pmc.cb = u32::try_from(size_of::<PROCESS_MEMORY_COUNTERS>()).unwrap_or(u32::MAX);
                // SAFETY: `h.0` is open and `pmc.cb` matches `PROCESS_MEMORY_COUNTERS`.
                if unsafe { GetProcessMemoryInfo(h.0, &raw mut pmc, pmc.cb) }.is_ok() {
                    ws_bytes = pmc.WorkingSetSize as u64;
                    priv_bytes = pmc.PagefileUsage as u64;
                }

                let (mut create_ft, mut exit_ft, mut kern_ft, mut user_ft) = (
                    FILETIME::default(),
                    FILETIME::default(),
                    FILETIME::default(),
                    FILETIME::default(),
                );
                // SAFETY: `h.0` is open and all four `FILETIME` pointers are writable stack locals.
                let times_ok = unsafe {
                    GetProcessTimes(
                        h.0,
                        &raw mut create_ft,
                        &raw mut exit_ft,
                        &raw mut kern_ft,
                        &raw mut user_ft,
                    )
                }
                .is_ok();
                if times_ok {
                    let ticks = filetime_to_u64(kern_ft).saturating_add(filetime_to_u64(user_ft));
                    cpu_ms = ticks / 10_000;
                }
            }

            out.push(ProcessEntry {
                pid,
                parent_pid: ppid,
                process_name: name,
                command_line: cmdline,
                image_path,
                session_id,
                user,
                working_set_bytes: ws_bytes,
                private_bytes: priv_bytes,
                cpu_time_ms: cpu_ms,
                integrity_level: il,
            });
        }
        Ok(out)
    }

    fn list_threads(&self, pid_filter: Option<u32>) -> Sys2RustResult<Vec<ThreadEntry>> {
        let filter = self.effective_pid(pid_filter);
        let pmap = process_name_map();
        let mut out = Vec::new();
        // SAFETY: Enumerates Toolhelp32 thread snapshot; closed by `OwnedHandleGuard`.
        let Ok(snap_raw) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) }) else {
            return Err(Sys2RustError::SourceUnavailable {
                source_name: "CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD)",
                detail: "Failed to snapshot system threads".to_string(),
            });
        };
        let snap = OwnedHandleGuard(snap_raw);
        // SAFETY: `THREADENTRY32` is a plain-old-data C struct valid when zeroed with `dwSize` set.
        let mut te: THREADENTRY32 = unsafe { zeroed() };
        te.dwSize = u32::try_from(size_of::<THREADENTRY32>()).unwrap_or(u32::MAX);
        // SAFETY: `snap.0` is an open snapshot handle and `te.dwSize` is initialized.
        if unsafe { Thread32First(snap.0, &raw mut te) }.is_ok() {
            loop {
                if filter.is_none_or(|p| p == te.th32OwnerProcessID) {
                    let proc_name = pmap
                        .get(&te.th32OwnerProcessID)
                        .map(|v| v.0.clone())
                        .unwrap_or_else(|| format!("PID {}", te.th32OwnerProcessID));

                    let mut start_addr = 0u64;
                    let mut created_time: Option<DateTime<Utc>> = None;
                    let mut user_ms = 0u64;
                    let mut kernel_ms = 0u64;

                    // SAFETY: Opens `te.th32ThreadID` read-only; closed by `OwnedHandleGuard`.
                    let thread_res = unsafe { OpenThread(THREAD_QUERY_INFORMATION, false, te.th32ThreadID) }
                        // SAFETY: Fallback open with `THREAD_QUERY_LIMITED_INFORMATION`.
                        .or_else(|_| unsafe { OpenThread(THREAD_QUERY_LIMITED_INFORMATION, false, te.th32ThreadID) });
                    if let Ok(ht_raw) = thread_res {
                        let ht = OwnedHandleGuard(ht_raw);
                        let mut ret = 0u32;
                        let mut sa: usize = 0;
                        // SAFETY: `ht.0` is open and `sa` matches `size_of::<usize>()`.
                        let sa_st = unsafe {
                            NtQueryInformationThread(
                                ht.0,
                                THREADINFOCLASS(9), // ThreadQuerySetWin32StartAddress
                                (&raw mut sa).cast(),
                                u32::try_from(size_of::<usize>()).unwrap_or(u32::MAX),
                                &raw mut ret,
                            )
                        };
                        if sa_st.0 >= 0 {
                            start_addr = sa as u64;
                        }
                        let mut times = [0u64; 4]; // Create, Exit, Kernel, User
                        // SAFETY: `ht.0` is open and `times` matches `size_of::<[u64; 4]>()`.
                        let times_st = unsafe {
                            NtQueryInformationThread(
                                ht.0,
                                THREADINFOCLASS(1), // ThreadTimes
                                times.as_mut_ptr().cast(),
                                u32::try_from(size_of::<[u64; 4]>()).unwrap_or(u32::MAX),
                                &raw mut ret,
                            )
                        };
                        if times_st.0 >= 0 {
                            created_time = filetime_to_datetime(times[0]);
                            kernel_ms = times[2] / 10_000;
                            user_ms = times[3] / 10_000;
                        }
                    }

                    out.push(ThreadEntry {
                        tid: te.th32ThreadID,
                        pid: te.th32OwnerProcessID,
                        process_name: proc_name,
                        start_address: start_addr,
                        context_switches: 0,
                        priority: te.tpBasePri,
                        base_priority: te.tpBasePri,
                        state: "Active".to_string(),
                        wait_reason: "None".to_string(),
                        user_time_ms: user_ms,
                        kernel_time_ms: kernel_ms,
                        created_time,
                        suspended: false,
                    });
                }
                // SAFETY: `snap.0` and `te` continue the active Toolhelp32 thread enumeration.
                if unsafe { Thread32Next(snap.0, &raw mut te) }.is_err() {
                    break;
                }
            }
        }
        Ok(out)
    }

    fn list_loaded_dlls(&self, pid_filter: Option<u32>) -> Sys2RustResult<Vec<LoadedDllEntry>> {
        let filter = self.effective_pid(pid_filter);
        let pmap = process_name_map();
        let mut by_path: BTreeMap<String, (LoadedDllEntry, Vec<String>)> = BTreeMap::new();

        for (pid, (proc_name, _, _)) in pmap {
            if filter.is_some_and(|f| f != pid) {
                continue;
            }
            // SAFETY: Enumerates Toolhelp32 module snapshot for `pid`; closed by `OwnedHandleGuard`.
            let Ok(snap_raw) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid) })
            else {
                continue;
            };
            let snap = OwnedHandleGuard(snap_raw);
            // SAFETY: `MODULEENTRY32W` is a plain-old-data C struct valid when zeroed with `dwSize` set.
            let mut me: MODULEENTRY32W = unsafe { zeroed() };
            me.dwSize = u32::try_from(size_of::<MODULEENTRY32W>()).unwrap_or(u32::MAX);
            // SAFETY: `snap.0` is an open snapshot handle and `me.dwSize` is initialized.
            if unsafe { Module32FirstW(snap.0, &raw mut me) }.is_ok() {
                loop {
                    let dll_path = wchar_slice_to_string(&me.szExePath);
                    let dll_name = wchar_slice_to_string(&me.szModule);
                    let key = dll_path.to_ascii_lowercase();
                    let entry = by_path.entry(key).or_insert_with(|| {
                        let (product_name, file_version, company) = query_file_version_strings(&dll_path);
                        (
                            LoadedDllEntry {
                                dll_path: dll_path.clone(),
                                dll_name,
                                process_count: 0,
                                processes: String::new(),
                                base_address: me.modBaseAddr as u64,
                                size_bytes: u64::from(me.modBaseSize),
                                product_name,
                                file_version,
                                company,
                                signed: false,
                            },
                            Vec::new(),
                        )
                    });
                    if !entry.1.contains(&proc_name) {
                        entry.1.push(proc_name.clone());
                    }
                    // SAFETY: `snap.0` and `me` continue the active Toolhelp32 module enumeration.
                    if unsafe { Module32NextW(snap.0, &raw mut me) }.is_err() {
                        break;
                    }
                }
            }
        }

        let mut out: Vec<LoadedDllEntry> = by_path
            .into_values()
            .map(|(mut item, procs)| {
                item.process_count = u32::try_from(procs.len()).unwrap_or(u32::MAX);
                item.processes = procs.join(", ");
                item
            })
            .collect();
        out.sort_by(|a, b| b.process_count.cmp(&a.process_count).then(a.dll_name.cmp(&b.dll_name)));
        Ok(out)
    }

    fn list_handles(&self, pid_filter: Option<u32>) -> Sys2RustResult<Vec<HandleEntry>> {
        let filter = self.effective_pid(pid_filter).unwrap_or_else(std::process::id);
        let pmap = process_name_map();
        let proc_name = pmap
            .get(&filter)
            .map(|v| v.0.clone())
            .unwrap_or_else(|| format!("PID {filter}"));

        let mut out = Vec::new();
        let mut cap = 128 * 1024usize;
        let mut buf = AlignedBuf::zeroed(cap);
        let mut ret;
        loop {
            ret = 0u32;
            let buf_len_u32 = u32::try_from(buf.byte_len()).unwrap_or(u32::MAX);
            // SAFETY: Queries `SystemExtendedHandleInformation` into 8-byte aligned `buf` of `buf_len_u32` bytes.
            let st = unsafe {
                NtQuerySystemInformation(
                    SYSTEM_INFORMATION_CLASS(64), // SystemExtendedHandleInformation
                    buf.as_mut_ptr().cast(),
                    buf_len_u32,
                    &raw mut ret,
                )
            };
            if st == NTSTATUS(0xC000_0004u32.cast_signed()) && cap < 32 * 1024 * 1024 {
                cap *= 2;
                buf.resize_zeroed(cap);
                continue;
            }
            if st.0 < 0 {
                return Err(Sys2RustError::SourceUnavailable {
                    source_name: "NtQuerySystemInformation(SystemExtendedHandleInformation)",
                    detail: format!("NTSTATUS {:#010x}", st.0.cast_unsigned()),
                });
            }
            break;
        }

        let valid_len = if ret > 0 {
            (ret as usize).min(buf.byte_len())
        } else {
            buf.byte_len()
        };
        let header_size = size_of::<SystemHandleInformationExHeader>();
        // SAFETY: `NtQuerySystemInformation` initialized `SystemHandleInformationExHeader` within `valid_len`.
        let Some(hdr) = (unsafe { buf.as_ref_with_len::<SystemHandleInformationExHeader>(valid_len) }) else {
            return Ok(out);
        };
        let max_entries = valid_len.saturating_sub(header_size) / size_of::<SystemHandleTableEntryInfoEx>();
        let count = hdr.number_of_handles.min(max_entries);
        // SAFETY: `NtQuerySystemInformation` initialized `count` `SystemHandleTableEntryInfoEx` items at `header_size`.
        let entries =
            unsafe { buf.as_slice_at_with_len::<SystemHandleTableEntryInfoEx>(header_size, count, valid_len) }
                .unwrap_or(&[]);

        // SAFETY: Opens `filter` with `PROCESS_DUP_HANDLE`; closed by `OwnedHandleGuard`.
        let Ok(h_proc_raw) =
            (unsafe { OpenProcess(windows::Win32::System::Threading::PROCESS_DUP_HANDLE, false, filter) })
        else {
            return Err(Sys2RustError::PermissionDenied {
                operation: "OpenProcess(PROCESS_DUP_HANDLE)",
                detail: format!("Cannot inspect handles of PID {filter}"),
                hint: "Run elevated or target a user-owned process".to_string(),
            });
        };
        let h_proc = OwnedHandleGuard(h_proc_raw);
        // SAFETY: Pseudo-handle to current process.
        let me = unsafe { GetCurrentProcess() };

        for entry in entries
            .iter()
            .filter(|e| e.unique_process_id == filter as usize)
            .take(512)
        {
            if self.stalled_handle_workers.load(Ordering::Relaxed) >= MAX_STALLED_WORKERS {
                out.push(HandleEntry {
                    pid: filter,
                    process_name: proc_name.clone(),
                    handle_value: entry.handle_value as u64,
                    object_type: format!("TypeIndex({})", entry.object_type_index),
                    object_name: "<pipe guard active: stalled worker cap reached>".to_string(),
                    access_mask: entry.granted_access,
                    handle_count: 1,
                });
                continue;
            }
            let mut dup_raw = HANDLE::default();
            // SAFETY: `h_proc.0` and `me` are valid process handles and `dup_raw` receives a duplicated local handle.
            let dup_ok = unsafe {
                DuplicateHandle(
                    h_proc.0,
                    HANDLE(entry.handle_value as *mut c_void),
                    me,
                    &raw mut dup_raw,
                    0,
                    false,
                    DUPLICATE_SAME_ACCESS,
                )
            }
            .is_ok();
            if !dup_ok {
                continue;
            }
            let dup = OwnedHandleGuard(dup_raw);
            let obj_type = query_object_type_name(dup.0);
            // SAFETY: `dup.0` is an open duplicated kernel handle.
            let obj_name = if obj_type == "File" && unsafe { GetFileType(dup.0) } == FILE_TYPE_PIPE {
                drop(dup);
                r"\Device\NamedPipe\<pipe skipped by deadlock guard>".to_string()
            } else {
                query_with_timeout(
                    self.cfg.handle_query_timeout_ms,
                    &self.stalled_handle_workers,
                    move || query_object_name_sync(dup),
                )
            };
            out.push(HandleEntry {
                pid: filter,
                process_name: proc_name.clone(),
                handle_value: entry.handle_value as u64,
                object_type: obj_type,
                object_name: obj_name,
                access_mask: entry.granted_access,
                handle_count: 1,
            });
        }

        Ok(out)
    }

    fn list_open_files(&self, pid_filter: Option<u32>) -> Sys2RustResult<Vec<OpenFileEntry>> {
        let handles = self.list_handles(pid_filter)?;
        let out = handles
            .into_iter()
            .filter(|h| h.object_type == "File" && !h.object_name.is_empty())
            .map(|h| {
                let filename = h
                    .object_name
                    .rsplit(['\\', '/'])
                    .next()
                    .unwrap_or(&h.object_name)
                    .to_string();
                OpenFileEntry {
                    filename,
                    full_path: h.object_name,
                    handle: h.handle_value,
                    pid: h.pid,
                    process_name: h.process_name,
                    user_name: String::new(),
                    access_mask: h.access_mask,
                    sharing_mode: "Shared".to_string(),
                    file_offset: 0,
                    process_path: String::new(),
                }
            })
            .collect();
        Ok(out)
    }

    fn collect_file_activity(&self) -> Sys2RustResult<Vec<FileActivityEntry>> {
        let guid = GUID::from_u128(0xEDD08927_9CC4_4E65_B970_C2560FB5C289);
        let session = format!("sys2rust_kernel_file_{}", std::process::id());
        let (raw, tdh) = run_etw_capture(&session, guid, self.cfg.etw_capture_ms)?;
        if !tdh.is_empty() {
            Ok(map_tdh_file_events(&tdh))
        } else {
            Ok(decode_kernel_file_events(&raw))
        }
    }

    fn list_heap_blocks(&self, pid_filter: Option<u32>) -> Sys2RustResult<Vec<HeapBlockEntry>> {
        let pid = self.effective_pid(pid_filter).unwrap_or_else(std::process::id);
        let mut out = Vec::new();
        // SAFETY: Enumerates Toolhelp32 heap snapshot for `pid`; closed by `OwnedHandleGuard`.
        let Ok(snap_raw) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPHEAPLIST, pid) }) else {
            return Err(Sys2RustError::PermissionDenied {
                operation: "CreateToolhelp32Snapshot(TH32CS_SNAPHEAPLIST)",
                detail: format!("Cannot snapshot heaps for PID {pid}"),
                hint: "Target an accessible process or run elevated".to_string(),
            });
        };
        let snap = OwnedHandleGuard(snap_raw);
        // SAFETY: Opens `pid` read-only for memory preview; closed by `OwnedHandleGuard`.
        let h_proc = unsafe { OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
            .ok()
            .map(OwnedHandleGuard);
        // SAFETY: `HEAPLIST32` is a plain-old-data C struct valid when zeroed with `dwSize` set.
        let mut hl: HEAPLIST32 = unsafe { zeroed() };
        hl.dwSize = size_of::<HEAPLIST32>();
        // SAFETY: `snap.0` is open and `hl.dwSize` is initialized.
        if unsafe { Heap32ListFirst(snap.0, &raw mut hl) }.is_ok() {
            loop {
                // SAFETY: `HEAPENTRY32` is a plain-old-data C struct valid when zeroed with `dwSize` set.
                let mut he: HEAPENTRY32 = unsafe { zeroed() };
                he.dwSize = size_of::<HEAPENTRY32>();
                // SAFETY: `hl` identifies a valid heap list and `he.dwSize` is initialized.
                if unsafe { Heap32First(&raw mut he, hl.th32ProcessID, hl.th32HeapID) }.is_ok() {
                    loop {
                        if out.len() >= self.cfg.max_heap_blocks {
                            break;
                        }
                        let mut preview = [0u8; 32];
                        let mut read_len = 0usize;
                        if let Some(ref hp) = h_proc {
                            let to_read = he.dwBlockSize.min(preview.len());
                            // SAFETY: `hp.0` is open with `PROCESS_VM_READ` and `preview` holds `to_read` writable bytes.
                            let read_ok = unsafe {
                                ReadProcessMemory(
                                    hp.0,
                                    he.dwAddress as *const c_void,
                                    preview.as_mut_ptr().cast(),
                                    to_read,
                                    Some(&raw mut read_len),
                                )
                            }
                            .is_ok();
                            if !read_ok {
                                read_len = 0;
                            }
                        }
                        let slice = &preview[..read_len];
                        let ascii_preview: String = slice
                            .iter()
                            .map(|&b| {
                                if b.is_ascii_graphic() || b == b' ' {
                                    b as char
                                } else {
                                    '.'
                                }
                            })
                            .collect();
                        out.push(HeapBlockEntry {
                            pid,
                            heap_id: hl.th32HeapID as u64,
                            block_address: he.dwAddress as u64,
                            size_bytes: he.dwBlockSize as u64,
                            flags: format!("{:#x}", he.dwFlags.0),
                            ascii_preview,
                            hex_preview: encode_hex_lower(slice),
                        });
                        // SAFETY: `he` continues the active Toolhelp32 heap block enumeration.
                        if unsafe { Heap32Next(&raw mut he) }.is_err() {
                            break;
                        }
                    }
                }
                // SAFETY: `snap.0` and `hl` continue the active Toolhelp32 heap list enumeration.
                if out.len() >= self.cfg.max_heap_blocks || unsafe { Heap32ListNext(snap.0, &raw mut hl) }.is_err() {
                    break;
                }
            }
        }
        Ok(out)
    }

    fn list_gdi_counts(&self, pid_filter: Option<u32>) -> Sys2RustResult<Vec<GdiProcessEntry>> {
        let filter = self.effective_pid(pid_filter);
        let pmap = process_name_map();
        let mut out = Vec::new();
        for (pid, (name, _, _)) in pmap {
            if filter.is_some_and(|f| f != pid) || pid == 0 {
                continue;
            }
            // SAFETY: Opens `pid` with `PROCESS_QUERY_LIMITED_INFORMATION`; closed by `OwnedHandleGuard`.
            let Ok(h_raw) = (unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }) else {
                continue;
            };
            let h = OwnedHandleGuard(h_raw);
            // SAFETY: `h.0` is an open process handle.
            let all_gdi = unsafe { GetGuiResources(h.0, GR_GDIOBJECTS) };
            // SAFETY: `h.0` is an open process handle.
            let user_objects = unsafe { GetGuiResources(h.0, GR_USEROBJECTS) };
            if all_gdi > 0 || user_objects > 0 || filter == Some(pid) {
                out.push(GdiProcessEntry {
                    pid,
                    process_name: name,
                    pen: 0,
                    brush: 0,
                    font: 0,
                    bitmap: 0,
                    region: 0,
                    dc: 0,
                    metafile: 0,
                    other_gdi: all_gdi,
                    all_gdi,
                    user_objects,
                });
            }
        }
        Ok(out)
    }

    fn detect_hung_windows(&self) -> Sys2RustResult<Vec<HungWindowEntry>> {
        struct EnumCtx {
            hung: Vec<(HWND, u32, u32, String)>,
        }
        // SAFETY: Win32 `WNDENUMPROC` callback invoked synchronously by `EnumWindows` with `lparam` pointing to `ctx`.
        unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
            // SAFETY: `hwnd` is a top-level window handle passed by `EnumWindows`.
            if unsafe { IsHungAppWindow(hwnd) }.as_bool() {
                let mut pid = 0u32;
                // SAFETY: `hwnd` is valid and `pid` receives the owning process ID.
                let tid = unsafe { GetWindowThreadProcessId(hwnd, Some(&raw mut pid)) };
                let mut title = [0u16; 256];
                // SAFETY: `hwnd` is valid and `title` is a 256-`u16` stack buffer.
                let len = unsafe { GetWindowTextW(hwnd, &mut title) };
                let len_usize = usize::try_from(len).unwrap_or(0).min(title.len());
                let title_str = String::from_utf16_lossy(&title[..len_usize]);
                // SAFETY: `lparam.0` points to `EnumCtx` on `detect_hung_windows`'s stack frame.
                let ctx = unsafe { &mut *(lparam.0 as *mut EnumCtx) };
                ctx.hung.push((hwnd, pid, tid, title_str));
            }
            BOOL(1)
        }

        let mut ctx = EnumCtx { hung: Vec::new() };
        // SAFETY: `ctx` outlives the synchronous `EnumWindows` enumeration.
        unsafe {
            let _ = EnumWindows(Some(enum_cb), LPARAM((&raw mut ctx) as isize));
        }
        let pmap = process_name_map();
        let mut out = Vec::new();

        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "x86"))]
        fn capture_hung_thread_stack(hp: HANDLE, ht: HANDLE) -> Vec<String> {
            use windows::Win32::System::Diagnostics::Debug::{
                AddrModeFlat, CONTEXT, GetThreadContext, STACKFRAME64, StackWalk64, SymFunctionTableAccess64,
                SymGetModuleBase64,
            };

            // SAFETY: DbgHelp `PFUNCTION_TABLE_ACCESS_ROUTINE64` trampoline forwarding to `SymFunctionTableAccess64`.
            unsafe extern "system" fn sym_table_access(h: HANDLE, addr: u64) -> *mut c_void {
                // SAFETY: `h` and `addr` are supplied by `StackWalk64` after `SymInitialize`.
                unsafe { SymFunctionTableAccess64(h, addr) }
            }
            // SAFETY: DbgHelp `PGET_MODULE_BASE_ROUTINE64` trampoline forwarding to `SymGetModuleBase64`.
            unsafe extern "system" fn sym_module_base(h: HANDLE, addr: u64) -> u64 {
                // SAFETY: `h` and `addr` are supplied by `StackWalk64` after `SymInitialize`.
                unsafe { SymGetModuleBase64(h, addr) }
            }

            let mut stack_frames = Vec::new();
            // SAFETY: `CONTEXT` is a plain-old-data C struct valid when zeroed before setting `ContextFlags`.
            let mut ctx_rec: CONTEXT = unsafe { zeroed() };
            // SAFETY: `STACKFRAME64` is a plain-old-data C struct valid when zeroed before setting fields.
            let mut frame: STACKFRAME64 = unsafe { zeroed() };

            #[cfg(target_arch = "x86_64")]
            let machine_type: u32 = {
                ctx_rec.ContextFlags = windows::Win32::System::Diagnostics::Debug::CONTEXT_FULL_AMD64;
                0x8664
            };
            #[cfg(target_arch = "aarch64")]
            let machine_type: u32 = {
                ctx_rec.ContextFlags = windows::Win32::System::Diagnostics::Debug::CONTEXT_FULL_ARM64;
                0xAA64
            };
            #[cfg(target_arch = "x86")]
            let machine_type: u32 = {
                ctx_rec.ContextFlags = windows::Win32::System::Diagnostics::Debug::CONTEXT_FULL_X86;
                0x014c
            };

            // SAFETY: `ht` is an open suspended thread handle and `ctx_rec` has `ContextFlags` set.
            if unsafe { GetThreadContext(ht, &raw mut ctx_rec) }.is_ok() {
                #[cfg(target_arch = "x86_64")]
                {
                    frame.AddrPC.Offset = ctx_rec.Rip;
                    frame.AddrFrame.Offset = ctx_rec.Rbp;
                    frame.AddrStack.Offset = ctx_rec.Rsp;
                }
                #[cfg(target_arch = "aarch64")]
                {
                    frame.AddrPC.Offset = ctx_rec.Pc;
                    // SAFETY: `aarch64` `CONTEXT` stores integer frame pointer in `Anonymous.Anonymous.Fp`.
                    frame.AddrFrame.Offset = unsafe { ctx_rec.Anonymous.Anonymous.Fp };
                    frame.AddrStack.Offset = ctx_rec.Sp;
                }
                #[cfg(target_arch = "x86")]
                {
                    frame.AddrPC.Offset = u64::from(ctx_rec.Eip);
                    frame.AddrFrame.Offset = u64::from(ctx_rec.Ebp);
                    frame.AddrStack.Offset = u64::from(ctx_rec.Esp);
                }
                frame.AddrPC.Mode = AddrModeFlat;
                frame.AddrFrame.Mode = AddrModeFlat;
                frame.AddrStack.Mode = AddrModeFlat;
                for _ in 0..8 {
                    // SAFETY: `hp` and `ht` are valid handles and `frame`/`ctx_rec` are initialized for `machine_type`.
                    let stepped = unsafe {
                        StackWalk64(
                            machine_type,
                            hp,
                            ht,
                            &raw mut frame,
                            (&raw mut ctx_rec).cast(),
                            None,
                            Some(sym_table_access),
                            Some(sym_module_base),
                            None,
                        )
                    }
                    .as_bool();
                    if !stepped {
                        break;
                    }
                    stack_frames.push(format!("{:#x}", frame.AddrPC.Offset));
                }
            }
            stack_frames
        }

        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "x86")))]
        fn capture_hung_thread_stack(_hp: HANDLE, _ht: HANDLE) -> Vec<String> {
            Vec::new()
        }

        // SAFETY: Opens WCT session and queries hung thread wait chains and suspended thread stack traces via RAII guards.
        let wct = WctSessionGuard(unsafe {
            OpenThreadWaitChainSession(
                windows::Win32::System::Diagnostics::Debug::OPEN_THREAD_WAIT_CHAIN_SESSION_FLAGS(0),
                None,
            )
        });
        // SAFETY: Queries the current Win32 thread ID to prevent suspending ourselves.
        let current_tid = unsafe { GetCurrentThreadId() };

        for (_hwnd, pid, tid, title) in ctx.hung {
            let proc_name = pmap
                .get(&pid)
                .map(|v| v.0.clone())
                .unwrap_or_else(|| format!("PID {pid}"));
            let mut wait_reason = "Window message pump unresponsive".to_string();
            if !wct.0.is_null() {
                let mut nodes = [WAITCHAIN_NODE_INFO::default(); 16];
                let mut node_count = 16u32;
                let mut is_cycle = BOOL(0);
                // SAFETY: `wct.0` is a valid non-null WCT session handle and `nodes` is a 16-element output array matching `node_count`.
                let wct_ok = unsafe {
                    GetThreadWaitChain(
                        wct.0,
                        None,
                        WAIT_CHAIN_THREAD_OPTIONS(0),
                        tid,
                        &raw mut node_count,
                        nodes.as_mut_ptr(),
                        &raw mut is_cycle,
                    )
                }
                .is_ok();
                if wct_ok && node_count > 0 {
                    let ty: WCT_OBJECT_TYPE = nodes[0].ObjectType;
                    wait_reason = format!("WCT ObjectType={} (cycle={})", ty.0, is_cycle.as_bool());
                }
            }

            let mut stack_frames = Vec::new();
            if tid != current_tid {
                // SAFETY: Opens target process read-only; `hp` closes automatically via `OwnedHandleGuard` even if opening `ht` fails.
                if let Ok(hp_raw) = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid) } {
                    let hp = OwnedHandleGuard(hp_raw);
                    // SAFETY: Opens target thread with context/query/suspend rights; `ht` closes automatically via `OwnedHandleGuard`.
                    if let Ok(ht_raw) = unsafe {
                        OpenThread(
                            THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION | THREAD_SUSPEND_RESUME,
                            false,
                            tid,
                        )
                    } {
                        let ht = OwnedHandleGuard(ht_raw);
                        let _sym = SymCleanupGuard::init(hp.0);
                        if let Some(_suspend) = ThreadSuspendGuard::suspend(ht.0) {
                            stack_frames = capture_hung_thread_stack(hp.0, ht.0);
                        }
                    }
                }
            }

            out.push(HungWindowEntry {
                pid,
                process_name: proc_name,
                window_title: title,
                hang_duration_ms: 5000,
                blocked_thread_id: tid,
                wait_reason,
                call_stack: stack_frames.join(" -> "),
                loaded_modules: String::new(),
                environment_strings: String::new(),
            });
        }
        Ok(out)
    }

    fn list_debug_events(&self, pid_filter: Option<u32>) -> Sys2RustResult<Vec<DebugEventEntry>> {
        let filter = self.effective_pid(pid_filter);
        let lifecycle = self.collect_etw_lifecycle()?;
        Ok(lifecycle
            .into_iter()
            .filter(|e| filter.is_none_or(|p| p == e.pid))
            .map(|e| DebugEventEntry {
                event_time: e.timestamp,
                event_type: e.event_type,
                pid: e.pid,
                tid: 0,
                address: 0,
                detail: format!(
                    "ppid={} exit={} image={} cmd={}",
                    e.parent_pid, e.exit_code, e.image_path, e.command_line
                ),
            })
            .collect())
    }

    fn list_memory_regions(&self, pid_filter: Option<u32>) -> Sys2RustResult<Vec<MemoryRegionEntry>> {
        let pid = self.effective_pid(pid_filter).unwrap_or_else(std::process::id);
        let mut out = Vec::new();
        // SAFETY: Opens `pid` read-only; closed by `OwnedHandleGuard`.
        let Ok(h_raw) = (unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid) }) else {
            return Err(Sys2RustError::PermissionDenied {
                operation: "OpenProcess(PROCESS_VM_READ)",
                detail: format!("Cannot read virtual memory map for PID {pid}"),
                hint: "Run elevated or target a user-owned process".to_string(),
            });
        };
        let h = OwnedHandleGuard(h_raw);
        let mut addr = 0usize;
        // SAFETY: `MEMORY_BASIC_INFORMATION` is a plain-old-data C struct valid when zeroed.
        let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { zeroed() };
        // SAFETY: `h.0` is open and `mbi` matches `size_of::<MEMORY_BASIC_INFORMATION>()`.
        while unsafe {
            VirtualQueryEx(
                h.0,
                Some(addr as *const c_void),
                &raw mut mbi,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        } != 0
        {
            let state = if mbi.State == MEM_COMMIT {
                "MEM_COMMIT"
            } else if mbi.State.0 == 0x2000 {
                "MEM_RESERVE"
            } else {
                "MEM_FREE"
            }
            .to_string();
            let mem_type = if mbi.Type == MEM_IMAGE {
                "MEM_IMAGE"
            } else if mbi.Type == MEM_MAPPED {
                "MEM_MAPPED"
            } else if mbi.Type == MEM_PRIVATE {
                "MEM_PRIVATE"
            } else {
                "NONE"
            }
            .to_string();

            let mut mapped = String::new();
            if mbi.State == MEM_COMMIT && (mbi.Type == MEM_IMAGE || mbi.Type == MEM_MAPPED) {
                let mut buf = [0u16; MAX_PATH as usize];
                // SAFETY: `h.0` is open, `mbi.BaseAddress` is a mapped region base, and `buf` is writable.
                let len = unsafe { GetMappedFileNameW(h.0, mbi.BaseAddress, &mut buf) };
                if len > 0 {
                    mapped = String::from_utf16_lossy(&buf[..len as usize]);
                }
            }

            if mbi.State == MEM_COMMIT {
                out.push(MemoryRegionEntry {
                    pid,
                    base_address: mbi.BaseAddress as u64,
                    region_size: mbi.RegionSize as u64,
                    state,
                    protect: format!("{:#x}", mbi.Protect.0),
                    mem_type,
                    mapped_file: mapped,
                });
            }
            let next = (mbi.BaseAddress as usize).saturating_add(mbi.RegionSize);
            if next <= addr || out.len() >= 2048 {
                break;
            }
            addr = next;
        }
        Ok(out)
    }

    fn list_process_env(&self, pid_filter: Option<u32>) -> Sys2RustResult<Vec<ProcessEnvEntry>> {
        let pid = self.effective_pid(pid_filter).unwrap_or_else(std::process::id);
        let pmap = process_name_map();
        let proc_name = pmap
            .get(&pid)
            .map(|v| v.0.clone())
            .unwrap_or_else(|| format!("PID {pid}"));

        // SAFETY: Opens `pid` read-only; closed by `OwnedHandleGuard`.
        let Ok(h_raw) = (unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid) }) else {
            return Err(Sys2RustError::PermissionDenied {
                operation: "OpenProcess(PROCESS_VM_READ)",
                detail: format!("Cannot inspect PEB environment for PID {pid}"),
                hint: "Run elevated or target a user-owned process".to_string(),
            });
        };
        let h = OwnedHandleGuard(h_raw);
        // SAFETY: `ProcessBasicInfoRaw` is a plain-old-data C struct valid when zeroed.
        let mut pbi: ProcessBasicInfoRaw = unsafe { zeroed() };
        let mut ret = 0u32;
        // SAFETY: `h.0` is open and `pbi` matches `size_of::<ProcessBasicInfoRaw>()`.
        let st = unsafe {
            NtQueryInformationProcess(
                h.0,
                ProcessBasicInformation,
                (&raw mut pbi).cast(),
                u32::try_from(size_of::<ProcessBasicInfoRaw>()).unwrap_or(u32::MAX),
                &raw mut ret,
            )
        };
        if st.0 < 0 || pbi.peb_base_address == 0 {
            return Err(Sys2RustError::SourceUnavailable {
                source_name: "NtQueryInformationProcess(ProcessBasicInformation)",
                detail: format!("NTSTATUS {:#010x}", st.0.cast_unsigned()),
            });
        }

        // PEB.ProcessParameters pointer is at offset 0x20 on x64
        let mut proc_params_ptr: usize = 0;
        let mut read_n = 0usize;
        // SAFETY: `h.0` is open with `PROCESS_VM_READ` and `proc_params_ptr` holds `size_of::<usize>()` writable bytes.
        let pp_ok = unsafe {
            ReadProcessMemory(
                h.0,
                (pbi.peb_base_address + 0x20) as *const c_void,
                (&raw mut proc_params_ptr).cast(),
                size_of::<usize>(),
                Some(&raw mut read_n),
            )
        }
        .is_ok();
        if !pp_ok || proc_params_ptr == 0 {
            return Ok(Vec::new());
        }

        // RTL_USER_PROCESS_PARAMETERS on x64: CurrentDirectory.DosPath at 0x38 (UNICODE_STRING), Environment at 0x80 (PWSTR)
        let mut cur_dir_us = UnicodeString {
            length: 0,
            maximum_length: 0,
            buffer: 0,
        };
        // SAFETY: `h.0` is open with `PROCESS_VM_READ` and `cur_dir_us` matches `size_of::<UnicodeString>()`.
        let _ = unsafe {
            ReadProcessMemory(
                h.0,
                (proc_params_ptr + 0x38) as *const c_void,
                (&raw mut cur_dir_us).cast(),
                size_of::<UnicodeString>(),
                Some(&raw mut read_n),
            )
        };
        let mut current_dir = String::new();
        if cur_dir_us.buffer != 0 && cur_dir_us.length > 0 && cur_dir_us.length <= 4096 {
            let mut cd_buf = vec![0u8; usize::from(cur_dir_us.length)];
            // SAFETY: `h.0` is open and `cd_buf` matches `cd_buf.len()` bytes.
            let cd_ok = unsafe {
                ReadProcessMemory(
                    h.0,
                    cur_dir_us.buffer as *const c_void,
                    cd_buf.as_mut_ptr().cast(),
                    cd_buf.len(),
                    Some(&raw mut read_n),
                )
            }
            .is_ok();
            if cd_ok {
                current_dir = decode_utf16le_nul(&cd_buf[..read_n.min(cd_buf.len())]);
            }
        }

        let mut env_ptr: usize = 0;
        // SAFETY: `h.0` is open and `env_ptr` matches `size_of::<usize>()`.
        let _ = unsafe {
            ReadProcessMemory(
                h.0,
                (proc_params_ptr + 0x80) as *const c_void,
                (&raw mut env_ptr).cast(),
                size_of::<usize>(),
                Some(&raw mut read_n),
            )
        };
        let mut out = Vec::new();
        if env_ptr != 0 {
            let mut env_buf = vec![0u8; 32 * 1024];
            // SAFETY: `h.0` is open and `env_buf` matches `env_buf.len()` bytes.
            let env_ok = unsafe {
                ReadProcessMemory(
                    h.0,
                    env_ptr as *const c_void,
                    env_buf.as_mut_ptr().cast(),
                    env_buf.len(),
                    Some(&raw mut read_n),
                )
            }
            .is_ok();
            if env_ok {
                env_buf.truncate(read_n);
                for (k, v) in parse_peb_environment_block(&env_buf) {
                    out.push(ProcessEnvEntry {
                        pid,
                        process_name: proc_name.clone(),
                        current_dir: current_dir.clone(),
                        env_var_name: k,
                        env_var_value: v,
                    });
                }
            }
        }
        Ok(out)
    }

    fn collect_etw_lifecycle(&self) -> Sys2RustResult<Vec<EtwLifecycleEntry>> {
        let guid = GUID::from_u128(0x22FB2CD6_0E7B_422B_A0C7_2FAD1FD0E716);
        let session = format!("sys2rust_kernel_process_{}", std::process::id());
        let (raw, tdh) = run_etw_capture(&session, guid, self.cfg.etw_capture_ms)?;
        if !tdh.is_empty() {
            Ok(map_tdh_process_events(&tdh))
        } else {
            Ok(decode_kernel_process_events(&raw))
        }
    }

    fn terminate_process(&self, pid: u32, exit_code: u32, dry_run: bool) -> Sys2RustResult<String> {
        if dry_run {
            return Ok(format!(
                "[dry-run] would call TerminateProcess on PID {pid} (exit_code={exit_code})"
            ));
        }
        // SAFETY: Opens `pid` with `PROCESS_TERMINATE`; closed by `OwnedHandleGuard`.
        let h = OwnedHandleGuard(unsafe { OpenProcess(PROCESS_TERMINATE, false, pid) }.map_err(|_| {
            Sys2RustError::PermissionDenied {
                operation: "OpenProcess(PROCESS_TERMINATE)",
                detail: format!("Cannot open PID {pid} for termination"),
                hint: "Run elevated as Administrator".to_string(),
            }
        })?);
        // SAFETY: `h.0` is an open handle with `PROCESS_TERMINATE`.
        unsafe { TerminateProcess(h.0, exit_code) }.map_err(|e| Sys2RustError::OsError {
            api: "TerminateProcess",
            code: e.code().0.cast_unsigned(),
            message: e.message(),
        })?;
        Ok(format!("terminated PID {pid} with exit_code={exit_code}"))
    }

    fn control_thread(&self, tid: u32, suspend: bool, dry_run: bool) -> Sys2RustResult<String> {
        let op = if suspend { "SuspendThread" } else { "ResumeThread" };
        if dry_run {
            return Ok(format!("[dry-run] would call {op} on TID {tid}"));
        }
        // SAFETY: Opens `tid` with `THREAD_SUSPEND_RESUME`; closed by `OwnedHandleGuard`.
        let ht = OwnedHandleGuard(unsafe { OpenThread(THREAD_SUSPEND_RESUME, false, tid) }.map_err(|_| {
            Sys2RustError::PermissionDenied {
                operation: "OpenThread(THREAD_SUSPEND_RESUME)",
                detail: format!("Cannot open TID {tid}"),
                hint: "Run elevated or verify thread ID".to_string(),
            }
        })?);
        let prev = if suspend {
            // SAFETY: `ht.0` is an open thread handle with `THREAD_SUSPEND_RESUME`.
            unsafe { SuspendThread(ht.0) }
        } else {
            // SAFETY: `ht.0` is an open thread handle with `THREAD_SUSPEND_RESUME`.
            unsafe { ResumeThread(ht.0) }
        };
        if prev == u32::MAX {
            return Err(Sys2RustError::OsError {
                api: op,
                code: 0,
                message: format!("{op} returned -1 for TID {tid}"),
            });
        }
        Ok(format!("{op} succeeded on TID {tid} (prev_suspend_count={prev})"))
    }

    fn close_remote_handle(&self, pid: u32, handle: u64, dry_run: bool) -> Sys2RustResult<String> {
        if dry_run {
            return Ok(format!(
                "[dry-run] would close handle {handle:#x} in PID {pid} via DUPLICATE_CLOSE_SOURCE"
            ));
        }
        // SAFETY: Opens `pid` with `PROCESS_DUP_HANDLE`; closed by `OwnedHandleGuard`.
        let h_proc = OwnedHandleGuard(
            unsafe { OpenProcess(windows::Win32::System::Threading::PROCESS_DUP_HANDLE, false, pid) }.map_err(
                |_| Sys2RustError::PermissionDenied {
                    operation: "OpenProcess(PROCESS_DUP_HANDLE)",
                    detail: format!("Cannot duplicate/close handle in PID {pid}"),
                    hint: "Run elevated as Administrator".to_string(),
                },
            )?,
        );
        // SAFETY: Pseudo-handle to current process.
        let me = unsafe { GetCurrentProcess() };
        let mut dup_raw = HANDLE::default();
        // SAFETY: `h_proc.0` and `me` are open process handles and `dup_raw` receives the duplicated handle.
        let res = unsafe {
            DuplicateHandle(
                h_proc.0,
                HANDLE(handle as *mut c_void),
                me,
                &raw mut dup_raw,
                0,
                false,
                DUPLICATE_CLOSE_SOURCE,
            )
        };
        let _dup = OwnedHandleGuard(dup_raw);
        res.map_err(|e| Sys2RustError::OsError {
            api: "DuplicateHandle(DUPLICATE_CLOSE_SOURCE)",
            code: e.code().0.cast_unsigned(),
            message: e.message(),
        })?;
        Ok(format!("closed handle {handle:#x} in PID {pid}"))
    }

    fn attach_debugger_probe(&self, pid: u32, timeout_ms: u64, dry_run: bool) -> Sys2RustResult<Vec<DebugEventEntry>> {
        if pid == 0 || pid == 4 || pid == std::process::id() {
            return Err(Sys2RustError::InvalidArgument(format!(
                "refusing to attach debugger to protected or self PID {pid}"
            )));
        }
        if dry_run {
            return Ok(vec![DebugEventEntry {
                event_time: Utc::now(),
                event_type: "DRY_RUN_ATTACH".to_string(),
                pid,
                tid: 0,
                address: 0,
                detail: format!("[dry-run] would attach DebugActiveProcess to PID {pid} for {timeout_ms}ms"),
            }]);
        }

        struct DebugAttachGuard(u32);
        impl Drop for DebugAttachGuard {
            fn drop(&mut self) {
                // SAFETY: Detaches the active debugger session attached by `DebugActiveProcess(self.0)` on this thread.
                unsafe {
                    let _ = DebugActiveProcessStop(self.0);
                }
            }
        }

        // SAFETY: `pid` is validated non-self/non-system and `DebugAttachGuard` detaches on drop.
        unsafe { DebugActiveProcess(pid) }.map_err(|_| Sys2RustError::PermissionDenied {
            operation: "DebugActiveProcess",
            detail: format!("Cannot attach debugger to PID {pid}"),
            hint: "Run elevated or target a non-protected child process".to_string(),
        })?;
        let _detach_guard = DebugAttachGuard(pid);
        // Prevent Windows from terminating the target process if we detach or panic.
        // SAFETY: Debugger is attached on this thread.
        let _ = unsafe { DebugSetProcessKillOnExit(false) };

        let mut events = Vec::new();
        // SAFETY: `DEBUG_EVENT` is a plain-old-data C union/struct valid when zeroed before `WaitForDebugEventEx`.
        let mut ev: DEBUG_EVENT = unsafe { zeroed() };
        let mut saw_initial_breakpoint = false;
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms.clamp(20, 2000));
        while std::time::Instant::now() < deadline && events.len() < 32 {
            // SAFETY: `ev` is writable and receives the next debug event for the attached debugger.
            if unsafe { WaitForDebugEventEx(&raw mut ev, 50) }.is_err() {
                break;
            }
            let continue_status = if ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT {
                // SAFETY: `dwDebugEventCode == EXCEPTION_DEBUG_EVENT` selects `ev.u.Exception`.
                let ex_code = unsafe { ev.u.Exception.ExceptionRecord.ExceptionCode };
                if !saw_initial_breakpoint && ex_code == EXCEPTION_BREAKPOINT {
                    saw_initial_breakpoint = true;
                    DBG_CONTINUE
                } else {
                    DBG_EXCEPTION_NOT_HANDLED
                }
            } else {
                let _h_file = if ev.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT {
                    // SAFETY: `dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT` selects `ev.u.CreateProcessInfo`.
                    Some(OwnedHandleGuard(unsafe { ev.u.CreateProcessInfo.hFile }))
                } else if ev.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT {
                    // SAFETY: `dwDebugEventCode == LOAD_DLL_DEBUG_EVENT` selects `ev.u.LoadDll`.
                    Some(OwnedHandleGuard(unsafe { ev.u.LoadDll.hFile }))
                } else {
                    None
                };
                DBG_CONTINUE
            };
            events.push(DebugEventEntry {
                event_time: Utc::now(),
                event_type: format!("DEBUG_EVENT_{}", ev.dwDebugEventCode.0),
                pid: ev.dwProcessId,
                tid: ev.dwThreadId,
                address: 0,
                detail: "Captured via DebugActiveProcess".to_string(),
            });
            // SAFETY: Continues the debug event identified by `ev.dwProcessId`/`ev.dwThreadId`.
            let _ = unsafe { ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, continue_status) };
        }
        Ok(events)
    }
}
