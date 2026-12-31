use std::collections::{BTreeMap, BTreeSet};
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::path::Path;

use chrono::{DateTime, Utc};
use sys2rust_core::binary::{decode_utf16le_nul, dmtf_to_datetime};
use sys2rust_core::{AlignedBuf, Sys2RustConfig, Sys2RustError, Sys2RustResult};
use sys2rust_os::AlignedBufFfiExt;
use winreg::RegKey;
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE};

use windows::Win32::Devices::DeviceAndDriverInstallation::{
    CM_DEVNODE_STATUS_FLAGS, CM_Get_DevNode_Status, CM_PROB, CR_SUCCESS, DICS_DISABLE, DICS_ENABLE, DICS_FLAG_GLOBAL,
    DIF_PROPERTYCHANGE, DIGCF_ALLCLASSES, DIGCF_DEVICEINTERFACE, DIGCF_PRESENT, HDEVINFO, SP_CLASSINSTALL_HEADER,
    SP_DEVICE_INTERFACE_DATA, SP_DEVICE_INTERFACE_DETAIL_DATA_W, SP_DEVINFO_DATA, SP_PROPCHANGE_PARAMS, SPDRP_CLASS,
    SPDRP_DEVICEDESC, SPDRP_FRIENDLYNAME, SPDRP_HARDWAREID, SPDRP_MFG, SPDRP_SERVICE, SetupDiCallClassInstaller,
    SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInfo, SetupDiEnumDeviceInterfaces, SetupDiGetClassDevsW,
    SetupDiGetDeviceInstanceIdW, SetupDiGetDeviceInterfaceDetailW, SetupDiGetDeviceRegistryPropertyW,
    SetupDiSetClassInstallParamsW,
};
use windows::Win32::Foundation::{CloseHandle, ERROR_NO_MORE_ITEMS, GENERIC_READ, GetLastError, HANDLE};
use windows::Win32::Media::MediaFoundation::{
    IMFActivate, MFT_CATEGORY_AUDIO_DECODER, MFT_CATEGORY_AUDIO_ENCODER, MFT_CATEGORY_VIDEO_DECODER,
    MFT_CATEGORY_VIDEO_ENCODER, MFT_ENUM_FLAG_ALL, MFT_FRIENDLY_NAME_Attribute, MFTEnum2,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileVersionInfoSizeW,
    GetFileVersionInfoW, OPEN_EXISTING, VerQueryValueW,
};
use windows::Win32::System::Com::{
    CLSCTX_ALL, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoSetProxyBlanket, CoTaskMemFree,
    CoUninitialize, EOLE_AUTHENTICATION_CAPABILITIES, RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE,
};
use windows::Win32::System::IO::DeviceIoControl;
use windows::Win32::System::Ole::{SafeArrayDestroy, SafeArrayGetElement, SafeArrayGetLBound, SafeArrayGetUBound};
use windows::Win32::System::Power::{
    BATTERY_INFORMATION, BATTERY_QUERY_INFORMATION, BATTERY_STATUS, BatteryInformation, GUID_DEVICE_BATTERY,
    IOCTL_BATTERY_QUERY_INFORMATION, IOCTL_BATTERY_QUERY_STATUS, IOCTL_BATTERY_QUERY_TAG,
};
use windows::Win32::System::ProcessStatus::{EnumDeviceDrivers, GetDeviceDriverFileNameW};
use windows::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
use windows::Win32::System::Services::{
    ChangeServiceConfigW, CloseServiceHandle, ControlService, ENUM_SERVICE_STATUS_PROCESSW, ENUM_SERVICE_TYPE,
    EnumServicesStatusExW, OpenSCManagerW, OpenServiceW, QUERY_SERVICE_CONFIGW, QueryServiceConfigW,
    SC_ENUM_PROCESS_INFO, SC_HANDLE, SC_MANAGER_CONNECT, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_AUTO_START,
    SERVICE_CHANGE_CONFIG, SERVICE_CONTROL_CONTINUE, SERVICE_CONTROL_PAUSE, SERVICE_CONTROL_STOP, SERVICE_DEMAND_START,
    SERVICE_DISABLED, SERVICE_DRIVER, SERVICE_ERROR, SERVICE_NO_CHANGE, SERVICE_PAUSE_CONTINUE, SERVICE_QUERY_CONFIG,
    SERVICE_START, SERVICE_STATE_ALL, SERVICE_STATUS, SERVICE_STOP, SERVICE_WIN32, StartServiceW,
};
use windows::Win32::System::SystemInformation::{
    EnumSystemFirmwareTables, FIRMWARE_TABLE_PROVIDER, GetSystemFirmwareTable,
};
use windows::Win32::System::TaskScheduler::{ITaskFolder, ITaskService, TaskScheduler};
use windows::Win32::System::Time::{DYNAMIC_TIME_ZONE_INFORMATION, EnumDynamicTimeZoneInformation};
use windows::Win32::System::Variant::{
    VARIANT, VT_ARRAY, VT_BOOL, VT_BSTR, VT_EMPTY, VT_I4, VT_NULL, VT_UI4, VariantClear,
};
use windows::Win32::System::Wmi::{
    IWbemLocator, WBEM_FLAG_FORWARD_ONLY, WBEM_FLAG_RETURN_IMMEDIATELY, WBEM_INFINITE, WbemLocator,
};
use windows::Win32::UI::Shell::{
    FOLDERID_AppDataDesktop, FOLDERID_CommonPrograms, FOLDERID_CommonStartup, FOLDERID_Desktop, FOLDERID_Documents,
    FOLDERID_Downloads, FOLDERID_Favorites, FOLDERID_Fonts, FOLDERID_LocalAppData, FOLDERID_Music, FOLDERID_Pictures,
    FOLDERID_Profile, FOLDERID_ProgramData, FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86, FOLDERID_Programs,
    FOLDERID_Public, FOLDERID_PublicDesktop, FOLDERID_PublicDocuments, FOLDERID_Recent, FOLDERID_RoamingAppData,
    FOLDERID_SendTo, FOLDERID_StartMenu, FOLDERID_Startup, FOLDERID_System, FOLDERID_SystemX86, FOLDERID_Templates,
    FOLDERID_Videos, FOLDERID_Windows, KNOWN_FOLDER_FLAG, SHGetKnownFolderPath,
};
use windows::core::{BSTR, GUID, PCWSTR, PWSTR};

use crate::backend::{
    BatteryEntry, CodecEntry, DeviceEntry, DriverEntry, FirmwareTableEntry, HwBackend, ServiceEntry,
    SpecialFolderEntry, TaskEntry, TimeZoneEntry, WmiRowEntry,
};
use crate::parsers::{
    current_local_from_offset, decode_reg_tzi, filter_non_null_driver_addrs, normalize_driver_path, parse_acpi_table,
    parse_smbios_raw_data, parse_system_ini_drivers32, parse_task_scheduler_xml,
};

pub struct LiveHwBackend {
    cfg: Sys2RustConfig,
}

impl LiveHwBackend {
    pub fn new(cfg: Sys2RustConfig) -> Self {
        Self { cfg }
    }
}

fn wide_z(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn wchar_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

fn pwstr_to_string(ptr: PWSTR) -> String {
    if ptr.0.is_null() {
        return String::new();
    }
    // SAFETY: Non-null `PWSTR` returned by Win32 SCM / Shell / Media Foundation APIs points to NUL-terminated UTF-16.
    unsafe { ptr.to_string().unwrap_or_default() }
}

struct ComGuard {
    should_uninit: bool,
}

impl ComGuard {
    fn init() -> Self {
        // SAFETY: Initializes COM multithreaded apartment on the current thread.
        let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        // Both S_OK and S_FALSE require a matching CoUninitialize; RPC_E_CHANGED_MODE does not.
        Self {
            should_uninit: hr.is_ok(),
        }
    }
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.should_uninit {
            // SAFETY: Balanced with `CoInitializeEx` returning `S_OK` or `S_FALSE` on the same thread.
            unsafe {
                CoUninitialize();
            }
        }
    }
}

struct MftActivateGuard {
    ptr: *mut Option<IMFActivate>,
    count: usize,
}

impl Drop for MftActivateGuard {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            for i in 0..self.count {
                // SAFETY: `MFTEnum2` allocated `self.count` initialized `Option<IMFActivate>` items in a `CoTaskMemAlloc` array.
                let elem = unsafe { self.ptr.add(i) };
                // SAFETY: `elem` points to an initialized element `i < self.count` owned by this guard.
                unsafe {
                    std::ptr::drop_in_place(elem);
                }
            }
            // SAFETY: `self.ptr` was allocated by `MFTEnum2` using `CoTaskMemAlloc` and all elements are dropped.
            unsafe {
                CoTaskMemFree(Some(self.ptr.cast()));
            }
        }
    }
}

struct ScHandleGuard(SC_HANDLE);

impl Drop for ScHandleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `self.0` is an owned non-invalid SCM or service handle closed once on drop.
            unsafe {
                let _ = CloseServiceHandle(self.0);
            }
        }
    }
}

struct DevInfoGuard(HDEVINFO);

impl Drop for DevInfoGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `self.0` is an owned non-invalid device info set handle destroyed once on drop.
            unsafe {
                let _ = SetupDiDestroyDeviceInfoList(self.0);
            }
        }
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

fn query_driver_version_info(path: &str) -> (String, String, String) {
    if path.is_empty() || !Path::new(path).exists() {
        return (String::new(), String::new(), String::new());
    }
    let wide = wide_z(path);
    let mut h = 0u32;
    // SAFETY: `wide` is a NUL-terminated UTF-16 path and `h` receives the dummy handle parameter.
    let sz = unsafe { GetFileVersionInfoSizeW(PCWSTR(wide.as_ptr()), Some(&raw mut h)) };
    if sz == 0 {
        return (String::new(), String::new(), String::new());
    }
    let mut buf = AlignedBuf::zeroed(sz as usize);
    // SAFETY: `buf` is sized to `sz` bytes as returned by `GetFileVersionInfoSizeW`.
    let info_ok = unsafe { GetFileVersionInfoW(PCWSTR(wide.as_ptr()), Some(0), sz, buf.as_mut_ptr().cast()) }.is_ok();
    if !info_ok {
        return (String::new(), String::new(), String::new());
    }

    let mut trans_ptr: *mut c_void = std::ptr::null_mut();
    let mut trans_len = 0u32;
    let trans_q = wide_z(r"\VarFileInfo\Translation");
    // SAFETY: `buf` holds the version resource block and `trans_q` is NUL-terminated UTF-16.
    let trans_ok = unsafe {
        VerQueryValueW(
            buf.as_ptr().cast(),
            PCWSTR(trans_q.as_ptr()),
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
        let sub = wide_z(&format!(r"\StringFileInfo\{lang:04x}{cp:04x}\{key}"));
        let mut ptr: *mut c_void = std::ptr::null_mut();
        let mut len = 0u32;
        // SAFETY: `buf` holds the version resource block and `sub` is NUL-terminated UTF-16.
        let ok =
            unsafe { VerQueryValueW(buf.as_ptr().cast(), PCWSTR(sub.as_ptr()), &raw mut ptr, &raw mut len) }.as_bool();
        if ok
            && len > 0
            && let Some(units) = buf.read_u16_from_ptr(ptr, len as usize)
        {
            wchar_to_string(&units)
        } else {
            String::new()
        }
    };
    (fetch("ProductName"), fetch("FileVersion"), fetch("CompanyName"))
}

pub fn map_win32_error(api: &'static str, err: windows::core::Error) -> Sys2RustError {
    let code = err.code().0.cast_unsigned();
    if code == 5 || code == 0x8007_0005 {
        Sys2RustError::PermissionDenied {
            operation: api,
            detail: err.message(),
            hint: "Run elevated as Administrator".to_string(),
        }
    } else {
        Sys2RustError::OsError {
            api,
            code,
            message: err.message(),
        }
    }
}

fn map_reg_io_error(operation: &'static str, err: std::io::Error) -> Sys2RustError {
    if err.kind() == std::io::ErrorKind::PermissionDenied || err.raw_os_error() == Some(5) {
        Sys2RustError::PermissionDenied {
            operation,
            detail: err.to_string(),
            hint: "Run elevated as Administrator".to_string(),
        }
    } else {
        Sys2RustError::Io(err)
    }
}

fn list_drivers_via_scm(windir: &str) -> Sys2RustResult<Vec<DriverEntry>> {
    // SAFETY: Connects to local SCM read-only for service enumeration.
    let scm = ScHandleGuard(
        unsafe { OpenSCManagerW(None, None, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE) }
            .map_err(|e| map_win32_error("OpenSCManagerW", e))?,
    );

    let mut bytes_needed = 0u32;
    let mut returned = 0u32;
    let mut resume = 0u32;
    // SAFETY: `scm.0` is an open SCM handle; sizing call passes `None` output buffer.
    let _ = unsafe {
        EnumServicesStatusExW(
            scm.0,
            SC_ENUM_PROCESS_INFO,
            SERVICE_DRIVER,
            SERVICE_STATE_ALL,
            None,
            &raw mut bytes_needed,
            &raw mut returned,
            Some(&raw mut resume),
            None,
        )
    };
    let mut buf = AlignedBuf::zeroed(bytes_needed.max(4096) as usize);
    // SAFETY: `scm.0` is open and `buf.as_bytes_mut()` is writable for `buf.byte_len()` bytes.
    let res = unsafe {
        EnumServicesStatusExW(
            scm.0,
            SC_ENUM_PROCESS_INFO,
            SERVICE_DRIVER,
            SERVICE_STATE_ALL,
            Some(buf.as_bytes_mut()),
            &raw mut bytes_needed,
            &raw mut returned,
            Some(&raw mut resume),
            None,
        )
    };
    if res.is_err() {
        return Err(Sys2RustError::SourceUnavailable {
            source_name: "EnumServicesStatusExW(SERVICE_DRIVER)",
            detail: "Driver service enumeration failed".to_string(),
        });
    }

    let max_items = buf.byte_len() / size_of::<ENUM_SERVICE_STATUS_PROCESSW>();
    // SAFETY: `EnumServicesStatusExW` initialized `(returned as usize).min(max_items)` `ENUM_SERVICE_STATUS_PROCESSW` entries in `buf`.
    let slice =
        unsafe { buf.as_slice::<ENUM_SERVICE_STATUS_PROCESSW>((returned as usize).min(max_items)) }.unwrap_or(&[]);
    let mut out = Vec::with_capacity(slice.len());
    let mut seen_names = BTreeSet::new();

    for item in slice {
        let svc_name = pwstr_to_string(item.lpServiceName);
        let mut raw_bin = String::new();
        let svc_w = wide_z(&svc_name);
        // SAFETY: `scm.0` is open and `svc_w` is NUL-terminated UTF-16.
        if let Ok(hs_raw) = unsafe { OpenServiceW(scm.0, PCWSTR(svc_w.as_ptr()), SERVICE_QUERY_CONFIG) } {
            let hs = ScHandleGuard(hs_raw);
            let mut needed = 0u32;
            // SAFETY: `hs.0` is an open service handle; sizing call passes `None`.
            let _ = unsafe { QueryServiceConfigW(hs.0, None, 0, &raw mut needed) };
            if needed as usize >= size_of::<QUERY_SERVICE_CONFIGW>() {
                let mut cbuf = AlignedBuf::zeroed(needed as usize);
                let mut out_needed = 0u32;
                // SAFETY: `cbuf` is allocated for `needed` bytes and 8-byte aligned.
                let q_ok = unsafe {
                    QueryServiceConfigW(
                        hs.0,
                        Some(cbuf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>()),
                        needed,
                        &raw mut out_needed,
                    )
                }
                .is_ok();
                if q_ok
                    // SAFETY: `QueryServiceConfigW` succeeded and initialized `QUERY_SERVICE_CONFIGW` at offset 0.
                    && let Some(qc) = unsafe { cbuf.as_ref::<QUERY_SERVICE_CONFIGW>() }
                {
                    raw_bin = pwstr_to_string(qc.lpBinaryPathName);
                }
            }
        }

        let mut path = normalize_driver_path(&raw_bin, windir);
        if path.is_empty() {
            let candidate = format!("{windir}\\System32\\drivers\\{svc_name}.sys");
            if Path::new(&candidate).exists() {
                path = candidate;
            }
        }
        let driver_name = if !path.is_empty() {
            Path::new(&path)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(&svc_name)
                .to_string()
        } else {
            svc_name.clone()
        };
        if driver_name.is_empty() || !seen_names.insert(driver_name.to_ascii_lowercase()) {
            continue;
        }
        let (file_size, modified_time) = std::fs::metadata(&path)
            .map(|m| (m.len(), m.modified().ok().map(DateTime::<Utc>::from)))
            .unwrap_or((0, None));
        let (product_name, version, company) = query_driver_version_info(&path);
        let is_running = item.ServiceStatusProcess.dwCurrentState.0 == 4;
        let drv_type = if (item.ServiceStatusProcess.dwServiceType.0 & 0x02) != 0 {
            "FileSystem Driver"
        } else {
            "Kernel Driver"
        };
        out.push(DriverEntry {
            driver_name,
            address: 0,
            end_address: 0,
            size_bytes: file_size,
            load_count: if is_running { 1 } else { 0 },
            driver_type: drv_type.to_string(),
            path,
            product_name,
            version,
            company,
            modified_time,
        });
    }

    Ok(out)
}

fn variant_to_string(v: &VARIANT) -> String {
    // SAFETY: `v.Anonymous.Anonymous` is the active `VARIANT` union arm for all standard COM variants.
    let inner = unsafe { &v.Anonymous.Anonymous };
    let vt = inner.vt;
    if vt == VT_EMPTY || vt == VT_NULL {
        return String::new();
    }
    if vt == VT_BSTR {
        // SAFETY: `vt == VT_BSTR` ensures `bstrVal` is the active union arm.
        return unsafe { &inner.Anonymous.bstrVal }.to_string();
    }
    if vt == VT_I4 {
        // SAFETY: `vt == VT_I4` ensures `lVal` is the active union arm.
        return unsafe { inner.Anonymous.lVal }.to_string();
    }
    if vt == VT_UI4 {
        // SAFETY: `vt == VT_UI4` ensures `ulVal` is the active union arm.
        return unsafe { inner.Anonymous.ulVal }.to_string();
    }
    if vt == VT_BOOL {
        // SAFETY: `vt == VT_BOOL` ensures `boolVal` is the active union arm.
        return (unsafe { inner.Anonymous.boolVal }.0 != 0).to_string();
    }
    const VT_TYPEMASK_VAL: u16 = 0x0FFF;
    if (vt.0 & VT_ARRAY.0) != 0 && (vt.0 & VT_TYPEMASK_VAL) == VT_BSTR.0 {
        // SAFETY: `vt` has `VT_ARRAY` set, so `parray` is the active union arm.
        let psa = unsafe { inner.Anonymous.parray };
        if psa.is_null() {
            return String::new();
        }
        // SAFETY: `psa` is a non-null `SAFEARRAY` pointer owned by `v`.
        let lb = unsafe { SafeArrayGetLBound(psa, 1) }.unwrap_or(0);
        // SAFETY: `psa` is a non-null `SAFEARRAY` pointer owned by `v`.
        let ub = unsafe { SafeArrayGetUBound(psa, 1) }.unwrap_or(-1);
        if lb > ub {
            return String::new();
        }
        let mut items = Vec::new();
        for idx in (lb..=ub).take(4096) {
            let mut elem = BSTR::default();
            // SAFETY: `psa` holds `VT_BSTR` elements within `lb..=ub` and `elem` receives a `BSTR`.
            if unsafe { SafeArrayGetElement(psa, &raw const idx, (&raw mut elem).cast()) }.is_ok() {
                items.push(elem.to_string());
            }
        }
        return items.join(", ");
    }
    format!("<vt={}>", vt.0)
}

impl HwBackend for LiveHwBackend {
    fn list_services(&self) -> Sys2RustResult<Vec<ServiceEntry>> {
        // SAFETY: Connects to local SCM read-only for service enumeration.
        let scm = ScHandleGuard(
            unsafe { OpenSCManagerW(None, None, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE) }.map_err(|_| {
                Sys2RustError::PermissionDenied {
                    operation: "OpenSCManagerW",
                    detail: "Failed to open Service Control Manager".to_string(),
                    hint: "Check SCM permissions".to_string(),
                }
            })?,
        );

        let mut bytes_needed = 0u32;
        let mut returned = 0u32;
        let mut resume = 0u32;
        // SAFETY: `scm.0` is open; sizing call passes `None` output buffer.
        let _ = unsafe {
            EnumServicesStatusExW(
                scm.0,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_STATE_ALL,
                None,
                &raw mut bytes_needed,
                &raw mut returned,
                Some(&raw mut resume),
                None,
            )
        };
        let mut buf = AlignedBuf::zeroed(bytes_needed.max(4096) as usize);
        // SAFETY: `scm.0` is open and `buf.as_bytes_mut()` is writable for `buf.byte_len()` bytes.
        let res = unsafe {
            EnumServicesStatusExW(
                scm.0,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_STATE_ALL,
                Some(buf.as_bytes_mut()),
                &raw mut bytes_needed,
                &raw mut returned,
                Some(&raw mut resume),
                None,
            )
        };
        if res.is_err() {
            return Err(Sys2RustError::SourceUnavailable {
                source_name: "EnumServicesStatusExW",
                detail: "Service enumeration failed".to_string(),
            });
        }

        let max_items = buf.byte_len() / size_of::<ENUM_SERVICE_STATUS_PROCESSW>();
        // SAFETY: `EnumServicesStatusExW` initialized `(returned as usize).min(max_items)` entries in `buf`.
        let slice =
            unsafe { buf.as_slice::<ENUM_SERVICE_STATUS_PROCESSW>((returned as usize).min(max_items)) }.unwrap_or(&[]);
        let mut out = Vec::with_capacity(slice.len());

        for item in slice {
            let name = pwstr_to_string(item.lpServiceName);
            let display = pwstr_to_string(item.lpDisplayName);
            let status = match item.ServiceStatusProcess.dwCurrentState.0 {
                1 => "Stopped",
                2 => "StartPending",
                3 => "StopPending",
                4 => "Running",
                5 => "ContinuePending",
                6 => "PausePending",
                7 => "Paused",
                _ => "Unknown",
            }
            .to_string();

            let mut startup_type = "Unknown".to_string();
            let mut binary_path = String::new();
            let mut account = String::new();
            let name_w = wide_z(&name);
            // SAFETY: `scm.0` is open and `name_w` is NUL-terminated UTF-16.
            if let Ok(hs_raw) = unsafe { OpenServiceW(scm.0, PCWSTR(name_w.as_ptr()), SERVICE_QUERY_CONFIG) } {
                let hs = ScHandleGuard(hs_raw);
                let mut needed = 0u32;
                // SAFETY: `hs.0` is open; sizing call passes `None`.
                let _ = unsafe { QueryServiceConfigW(hs.0, None, 0, &raw mut needed) };
                if needed as usize >= size_of::<QUERY_SERVICE_CONFIGW>() {
                    let mut cbuf = AlignedBuf::zeroed(needed as usize);
                    let mut out_needed = 0u32;
                    // SAFETY: `cbuf` is allocated for `needed` bytes and 8-byte aligned.
                    let q_ok = unsafe {
                        QueryServiceConfigW(
                            hs.0,
                            Some(cbuf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>()),
                            needed,
                            &raw mut out_needed,
                        )
                    }
                    .is_ok();
                    if q_ok
                        // SAFETY: `QueryServiceConfigW` succeeded and initialized `QUERY_SERVICE_CONFIGW` at offset 0.
                        && let Some(qc) = unsafe { cbuf.as_ref::<QUERY_SERVICE_CONFIGW>() }
                    {
                        startup_type = match qc.dwStartType.0 {
                            0 => "Boot",
                            1 => "System",
                            2 => "Auto",
                            3 => "Manual",
                            4 => "Disabled",
                            _ => "Other",
                        }
                        .to_string();
                        binary_path = pwstr_to_string(qc.lpBinaryPathName);
                        account = pwstr_to_string(qc.lpServiceStartName);
                    }
                }
            }

            out.push(ServiceEntry {
                service_name: name,
                display_name: display,
                status,
                startup_type,
                service_type: format!("{:#x}", item.ServiceStatusProcess.dwServiceType.0),
                binary_path,
                account,
                description: String::new(),
                pid: item.ServiceStatusProcess.dwProcessId,
                company: String::new(),
                signed: false,
            });
        }

        Ok(out)
    }

    fn list_drivers(&self) -> Sys2RustResult<Vec<DriverEntry>> {
        let windir = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".to_string());
        let mut needed = 0u32;
        // SAFETY: Sizing call passes null buffer and `0` byte count.
        let _ = unsafe { EnumDeviceDrivers(std::ptr::null_mut(), 0, &raw mut needed) };
        if needed > 0 {
            let count = (needed as usize) / size_of::<*mut c_void>();
            let mut addrs = vec![std::ptr::null_mut::<c_void>(); count];
            // SAFETY: `addrs` holds `count * size_of::<*mut c_void>()` bytes matching `needed`.
            let enum_ok = unsafe { EnumDeviceDrivers(addrs.as_mut_ptr(), needed, &raw mut needed) }.is_ok();
            if enum_ok {
                let raw_addrs: Vec<usize> = addrs.into_iter().map(|p| p as usize).collect();
                let valid_addrs = filter_non_null_driver_addrs(&raw_addrs);
                if !valid_addrs.is_empty() {
                    let mut seen_paths = BTreeSet::new();
                    let mut out = Vec::with_capacity(valid_addrs.len());
                    for addr_val in valid_addrs {
                        let addr = addr_val as *mut c_void;
                        let mut fbuf = [0u16; 512];
                        // SAFETY: `addr` was returned by `EnumDeviceDrivers` and `fbuf` is a 512-`u16` stack buffer.
                        let flen = unsafe { GetDeviceDriverFileNameW(addr, &mut fbuf) };
                        if flen == 0 {
                            continue;
                        }
                        let raw_path = String::from_utf16_lossy(&fbuf[..flen as usize]);
                        let path = normalize_driver_path(&raw_path, &windir);
                        if path.is_empty() || !seen_paths.insert(path.to_ascii_lowercase()) {
                            continue;
                        }
                        let name = Path::new(&path)
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or(&path)
                            .to_string();
                        let (file_size, modified_time) = std::fs::metadata(&path)
                            .map(|m| (m.len(), m.modified().ok().map(DateTime::<Utc>::from)))
                            .unwrap_or((0, None));
                        let (product_name, version, company) = query_driver_version_info(&path);
                        out.push(DriverEntry {
                            driver_name: name,
                            address: addr_val as u64,
                            end_address: (addr_val as u64).saturating_add(file_size),
                            size_bytes: file_size,
                            load_count: 1,
                            driver_type: "Kernel".to_string(),
                            path,
                            product_name,
                            version,
                            company,
                            modified_time,
                        });
                    }
                    if !out.is_empty() {
                        return Ok(out);
                    }
                }
            }
        }
        // Fallback for unprivileged Windows 11 where EnumDeviceDrivers zeroes kernel addresses (KASLR)
        list_drivers_via_scm(&windir)
    }

    fn list_devices(&self) -> Sys2RustResult<Vec<DeviceEntry>> {
        // SAFETY: Opens PnP device info list via `SetupDiGetClassDevsW`; destroyed by `DevInfoGuard`.
        let hdev = DevInfoGuard(
            unsafe { SetupDiGetClassDevsW(None, None, None, DIGCF_ALLCLASSES) }.map_err(|_| {
                Sys2RustError::SourceUnavailable {
                    source_name: "SetupDiGetClassDevsW",
                    detail: "Failed to open PnP device info set".to_string(),
                }
            })?,
        );
        let get_prop = |dev_info: &SP_DEVINFO_DATA,
                        prop: windows::Win32::Devices::DeviceAndDriverInstallation::SETUP_DI_REGISTRY_PROPERTY|
         -> String {
            let mut buf = [0u8; 1024];
            let mut req = 0u32;
            // SAFETY: `hdev.0` is an open device info set, `dev_info` is initialized, and `buf` is a 1024-byte output buffer.
            let ok = unsafe {
                SetupDiGetDeviceRegistryPropertyW(
                    hdev.0,
                    &raw const *dev_info,
                    prop,
                    None,
                    Some(&mut buf),
                    Some(&raw mut req),
                )
            }
            .is_ok();
            if ok {
                let cap = u32::try_from(buf.len()).unwrap_or(u32::MAX);
                decode_utf16le_nul(&buf[..req.min(cap) as usize])
            } else {
                String::new()
            }
        };

        let mut out = Vec::new();
        let mut idx = 0u32;
        loop {
            // SAFETY: `SP_DEVINFO_DATA` is a plain-old-data C struct valid when zeroed with `cbSize` set.
            let mut dev_info = SP_DEVINFO_DATA {
                cbSize: u32::try_from(size_of::<SP_DEVINFO_DATA>()).unwrap_or(u32::MAX),
                ..unsafe { zeroed() }
            };
            // SAFETY: `hdev.0` is open and `dev_info.cbSize` is initialized.
            if unsafe { SetupDiEnumDeviceInfo(hdev.0, idx, &raw mut dev_info) }.is_err() {
                break;
            }
            idx += 1;

            let friendly = get_prop(&dev_info, SPDRP_FRIENDLYNAME);
            let desc = get_prop(&dev_info, SPDRP_DEVICEDESC);
            let device_name = if !friendly.is_empty() { friendly } else { desc };
            let device_type = get_prop(&dev_info, SPDRP_CLASS);
            let hardware_id = get_prop(&dev_info, SPDRP_HARDWAREID);
            let manufacturer = get_prop(&dev_info, SPDRP_MFG);
            let service_name = get_prop(&dev_info, SPDRP_SERVICE);

            let mut inst_buf = [0u16; 512];
            let mut req = 0u32;
            // SAFETY: `hdev.0` and `dev_info` are valid and `inst_buf` is a 512-`u16` writable buffer.
            let inst_ok = unsafe {
                SetupDiGetDeviceInstanceIdW(hdev.0, &raw const dev_info, Some(&mut inst_buf), Some(&raw mut req))
            }
            .is_ok();
            let instance_id = if inst_ok {
                wchar_to_string(&inst_buf)
            } else {
                String::new()
            };

            let mut status_flags = CM_DEVNODE_STATUS_FLAGS(0);
            let mut problem_code_raw = CM_PROB(0);
            // SAFETY: `status_flags` and `problem_code_raw` are writable output pointers for `dev_info.DevInst`.
            let cm_ok =
                unsafe { CM_Get_DevNode_Status(&raw mut status_flags, &raw mut problem_code_raw, dev_info.DevInst, 0) }
                    == CR_SUCCESS;
            let problem_code = problem_code_raw.0;
            let connected = cm_ok && problem_code == 0;
            let status = if !cm_ok {
                "Disconnected"
            } else if problem_code == 0 {
                "OK"
            } else {
                "Problem"
            }
            .to_string();

            out.push(DeviceEntry {
                device_name,
                device_type,
                status,
                connected,
                problem_code,
                hardware_id,
                driver_name: String::new(),
                driver_version: String::new(),
                manufacturer,
                instance_id,
                service_name,
            });
        }

        Ok(out)
    }

    fn list_tasks(&self) -> Sys2RustResult<Vec<TaskEntry>> {
        // Primary: Task Scheduler COM (ITaskService)
        let mut out = Vec::new();
        {
            let _com = ComGuard::init();
            // SAFETY: COM is initialized via `_com`; queries `ITaskService` instance.
            if let Ok(service) = unsafe { CoCreateInstance::<_, ITaskService>(&TaskScheduler, None, CLSCTX_ALL) }
                // SAFETY: COM is initialized via `_com`; connects to local Task Scheduler service.
                && unsafe {
                    service.Connect(
                        &VARIANT::default(),
                        &VARIANT::default(),
                        &VARIANT::default(),
                        &VARIANT::default(),
                    )
                }
                .is_ok()
                // SAFETY: COM is initialized via `_com`; opens root task folder.
                && let Ok(root) = unsafe { service.GetFolder(&BSTR::from(r"\")) }
            {
                fn walk_folder(folder: &ITaskFolder, path: &str, out: &mut Vec<TaskEntry>) {
                    // SAFETY: `folder` is a valid `ITaskFolder` COM object.
                    if let Ok(tasks) = unsafe { folder.GetTasks(1) }
                        // SAFETY: `tasks` is a valid `IRegisteredTaskCollection`.
                        && let Ok(count) = unsafe { tasks.Count() }
                    {
                        for i in 1..=count.min(256) {
                            // SAFETY: `tasks` is a valid `IRegisteredTaskCollection` and `i` is in `1..=count`.
                            if let Ok(task) = unsafe { tasks.get_Item(&VARIANT::from(i)) } {
                                // SAFETY: `task` is a valid `IRegisteredTask`.
                                let name = unsafe { task.Name() }.map(|b| b.to_string()).unwrap_or_default();
                                // SAFETY: `task` is a valid `IRegisteredTask`.
                                let enabled = unsafe { task.Enabled() }.map(|b| b.as_bool()).unwrap_or(false);
                                // SAFETY: `task` is a valid `IRegisteredTask`.
                                let xml_str = unsafe { task.Xml() }.map(|b| b.to_string()).unwrap_or_default();
                                if let Ok(mut parsed) = parse_task_scheduler_xml(path, &name, xml_str.as_bytes()) {
                                    parsed.enabled = enabled;
                                    // SAFETY: `task` is a valid `IRegisteredTask`.
                                    parsed.last_result = unsafe { task.LastTaskResult() }.unwrap_or(0).cast_unsigned();
                                    out.push(parsed);
                                }
                            }
                        }
                    }
                    // SAFETY: `folder` is a valid `ITaskFolder`.
                    if let Ok(subfolders) = unsafe { folder.GetFolders(0) }
                        // SAFETY: `subfolders` is a valid `ITaskFolderCollection`.
                        && let Ok(fcount) = unsafe { subfolders.Count() }
                    {
                        for i in 1..=fcount.min(64) {
                            // SAFETY: `subfolders` is a valid `ITaskFolderCollection` and `i` is in `1..=fcount`.
                            if let Ok(sub) = unsafe { subfolders.get_Item(&VARIANT::from(i)) } {
                                // SAFETY: `sub` is a valid `ITaskFolder`.
                                let sub_path = unsafe { sub.Path() }.map(|b| b.to_string()).unwrap_or_default();
                                walk_folder(&sub, &sub_path, out);
                            }
                        }
                    }
                }
                walk_folder(&root, r"\", &mut out);
                if !out.is_empty() {
                    return Ok(out);
                }
            }
        }

        // Fallback: Pure-Rust roxmltree scan of %WINDIR%\System32\Tasks
        const MAX_TASK_XML_BYTES: u64 = 4 * 1024 * 1024;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        let windir = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".to_string());
        let tasks_root = Path::new(&windir).join("System32").join("Tasks");
        if tasks_root.exists() {
            use std::io::Read;
            use std::os::windows::fs::MetadataExt;
            for entry in std::fs::read_dir(&tasks_root).into_iter().flatten().flatten() {
                let p = entry.path();
                let Ok(meta) = std::fs::symlink_metadata(&p) else {
                    continue;
                };
                if meta.file_type().is_symlink()
                    || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                    || !meta.file_type().is_file()
                    || meta.len() > MAX_TASK_XML_BYTES
                {
                    continue;
                }
                let Ok(file) = std::fs::File::open(&p) else {
                    continue;
                };
                let mut bytes = Vec::new();
                if file.take(MAX_TASK_XML_BYTES + 1).read_to_end(&mut bytes).is_ok()
                    && (bytes.len() as u64) <= MAX_TASK_XML_BYTES
                    && let Some(name) = p.file_name().and_then(|n| n.to_str())
                    && let Ok(t) = parse_task_scheduler_xml(r"\", name, &bytes)
                {
                    out.push(t);
                }
            }
        }
        Ok(out)
    }

    fn query_wmi(&self, namespace: &str, wql: &str) -> Sys2RustResult<Vec<WmiRowEntry>> {
        let ns = if namespace.is_empty() {
            &self.cfg.wmi_namespace
        } else {
            namespace
        };
        let query = if wql.is_empty() { &self.cfg.wmi_query } else { wql };

        let _com = ComGuard::init();
        // SAFETY: COM is initialized via `_com`; instantiates `WbemLocator`.
        let locator: IWbemLocator = unsafe { CoCreateInstance(&WbemLocator, None, CLSCTX_ALL) }.map_err(|e| {
            Sys2RustError::SourceUnavailable {
                source_name: "WbemLocator",
                detail: format!("CoCreateInstance failed: {e}"),
            }
        })?;

        // SAFETY: COM is initialized via `_com` and `locator` is a valid `IWbemLocator`.
        let svc = unsafe {
            locator.ConnectServer(
                &BSTR::from(ns),
                &BSTR::new(),
                &BSTR::new(),
                &BSTR::new(),
                0,
                &BSTR::new(),
                None,
            )
        }
        .map_err(|e| Sys2RustError::SourceUnavailable {
            source_name: "IWbemLocator::ConnectServer",
            detail: format!("ConnectServer('{ns}') failed: {e}"),
        })?;

        // SAFETY: `svc` is a valid `IWbemServices` proxy.
        let _ = unsafe {
            CoSetProxyBlanket(
                &svc,
                RPC_C_AUTHN_WINNT,
                0,
                None,
                RPC_C_AUTHN_LEVEL_CALL,
                RPC_C_IMP_LEVEL_IMPERSONATE,
                None,
                EOLE_AUTHENTICATION_CAPABILITIES(0),
            )
        };

        // SAFETY: `svc` is connected; executes read-only forward-only WQL query.
        let enumerator = unsafe {
            svc.ExecQuery(
                &BSTR::from("WQL"),
                &BSTR::from(query),
                WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
                None,
            )
        }
        .map_err(|e| Sys2RustError::InvalidArgument(format!("WQL ExecQuery failed: {e}")))?;

        let mut out = Vec::new();
        let mut objs = [None; 1];
        let mut returned = 0u32;
        loop {
            // SAFETY: `enumerator` is a valid `IEnumWbemClassObject` and `objs`/`returned` match single-element output.
            let next_ok = unsafe { enumerator.Next(WBEM_INFINITE, &mut objs, &raw mut returned) }.is_ok();
            if !next_ok || returned == 0 {
                break;
            }
            if let Some(obj) = objs[0].take() {
                let mut props = BTreeMap::new();
                let mut class_name = String::new();
                let mut instance_id = String::new();
                let mut ts_utc = None;

                // SAFETY: `obj` is a valid `IWbemClassObject`; `GetNames` returns an owned `SAFEARRAY`.
                if let Ok(psa) = unsafe {
                    obj.GetNames(
                        None,
                        windows::Win32::System::Wmi::WBEM_CONDITION_FLAG_TYPE(0),
                        std::ptr::null(),
                    )
                } {
                    // SAFETY: `psa` is a valid `SAFEARRAY` returned by `GetNames`.
                    let lb = unsafe { SafeArrayGetLBound(psa, 1) }.unwrap_or(0);
                    // SAFETY: `psa` is a valid `SAFEARRAY` returned by `GetNames`.
                    let ub = unsafe { SafeArrayGetUBound(psa, 1) }.unwrap_or(-1);
                    for idx in lb..=ub {
                        let mut prop_bstr = BSTR::default();
                        // SAFETY: `psa` holds `BSTR` elements within `lb..=ub`.
                        if unsafe { SafeArrayGetElement(psa, &raw const idx, (&raw mut prop_bstr).cast()) }.is_ok() {
                            let key = prop_bstr.to_string();
                            if key.starts_with("__") {
                                if key == "__CLASS" {
                                    let mut val = VARIANT::default();
                                    // SAFETY: `obj` is valid, `prop_bstr` is NUL-terminated, and `val` receives the variant.
                                    if unsafe { obj.Get(PCWSTR(prop_bstr.as_ptr()), 0, &raw mut val, None, None) }
                                        .is_ok()
                                    {
                                        class_name = variant_to_string(&val);
                                    }
                                    // SAFETY: `val` is an initialized `VARIANT` cleared once.
                                    let _ = unsafe { VariantClear(&raw mut val) };
                                }
                                continue;
                            }
                            let mut val = VARIANT::default();
                            // SAFETY: `obj` is valid, `prop_bstr` is NUL-terminated, and `val` receives the variant.
                            if unsafe { obj.Get(PCWSTR(prop_bstr.as_ptr()), 0, &raw mut val, None, None) }.is_ok() {
                                let s = variant_to_string(&val);
                                if ts_utc.is_none() && (key.contains("Time") || key.contains("Date")) {
                                    ts_utc = dmtf_to_datetime(&s);
                                }
                                if instance_id.is_empty() && !s.is_empty() {
                                    instance_id = s.clone();
                                }
                                props.insert(key, s);
                            }
                            // SAFETY: `val` is an initialized `VARIANT` cleared once.
                            let _ = unsafe { VariantClear(&raw mut val) };
                        }
                    }
                    // SAFETY: `psa` is owned from `obj.GetNames` and destroyed once.
                    let _ = unsafe { SafeArrayDestroy(psa) };
                }

                out.push(WmiRowEntry {
                    namespace: ns.to_string(),
                    class_name,
                    instance_id,
                    properties: props,
                    timestamp_utc: ts_utc,
                });
            }
            if out.len() >= 256 {
                break;
            }
        }
        Ok(out)
    }

    fn list_firmware_tables(&self) -> Sys2RustResult<Vec<FirmwareTableEntry>> {
        let mut out = Vec::new();
        for (sig_str, sig_u32) in [
            ("RSMB", u32::from_be_bytes(*b"RSMB")),
            ("ACPI", u32::from_be_bytes(*b"ACPI")),
        ] {
            let prov = FIRMWARE_TABLE_PROVIDER(sig_u32);
            // SAFETY: Sizing query passes `None` output buffer.
            let needed = unsafe { EnumSystemFirmwareTables(prov, None) };
            if needed == 0 {
                continue;
            }
            let mut id_buf = vec![0u8; needed as usize];
            // SAFETY: `id_buf` is sized to `needed` bytes as returned above.
            let got = unsafe { EnumSystemFirmwareTables(prov, Some(&mut id_buf)) };
            let got_len = (got as usize).min(id_buf.len());
            for &chunk in id_buf[..got_len].as_chunks::<4>().0 {
                let tid = u32::from_le_bytes(chunk);
                // SAFETY: Sizing query passes `None` output buffer.
                let t_sz = unsafe { GetSystemFirmwareTable(prov, tid, None) };
                if t_sz == 0 || t_sz > 16 * 1024 * 1024 {
                    continue;
                }
                let mut raw = vec![0u8; t_sz as usize];
                // SAFETY: `raw` is sized to `t_sz` bytes as returned above.
                let actual = unsafe { GetSystemFirmwareTable(prov, tid, Some(&mut raw)) };
                raw.truncate((actual as usize).min(raw.len()));
                if sig_str == "RSMB" {
                    if let Ok(entry) = parse_smbios_raw_data(&raw) {
                        out.push(entry);
                    }
                } else if let Ok(entry) = parse_acpi_table(&raw) {
                    out.push(entry);
                }
            }
        }
        Ok(out)
    }

    fn list_batteries(&self) -> Sys2RustResult<Vec<BatteryEntry>> {
        let battery_guid = GUID_DEVICE_BATTERY;
        // SAFETY: Enumerates present `GUID_DEVICE_BATTERY` interfaces; destroyed by `DevInfoGuard`.
        let hdev = DevInfoGuard(
            unsafe {
                SetupDiGetClassDevsW(
                    Some(&raw const battery_guid),
                    None,
                    None,
                    DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
                )
            }
            .map_err(|_| Sys2RustError::HardwareNotFound {
                device: "Battery",
                detail: "SetupDiGetClassDevsW(GUID_DEVICE_BATTERY) failed".to_string(),
            })?,
        );

        let mut batteries = Vec::new();
        let mut idx = 0u32;
        loop {
            // SAFETY: `SP_DEVICE_INTERFACE_DATA` is a plain-old-data C struct valid when zeroed with `cbSize` set.
            let mut if_data = SP_DEVICE_INTERFACE_DATA {
                cbSize: u32::try_from(size_of::<SP_DEVICE_INTERFACE_DATA>()).unwrap_or(u32::MAX),
                ..unsafe { zeroed() }
            };
            // SAFETY: `hdev.0` is open and `if_data.cbSize` is initialized.
            if unsafe { SetupDiEnumDeviceInterfaces(hdev.0, None, &raw const battery_guid, idx, &raw mut if_data) }
                .is_err()
            {
                // SAFETY: Reads thread-local Win32 last error code.
                if unsafe { GetLastError() } == ERROR_NO_MORE_ITEMS {
                    break;
                }
                break;
            }
            idx += 1;

            let mut req_size = 0u32;
            // SAFETY: Sizing query passes `None` detail buffer.
            let _ = unsafe {
                SetupDiGetDeviceInterfaceDetailW(hdev.0, &raw const if_data, None, 0, Some(&raw mut req_size), None)
            };
            if (req_size as usize) < size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>() {
                continue;
            }
            let mut detail_buf = AlignedBuf::zeroed(req_size as usize);
            {
                // SAFETY: `detail_buf` is 8-byte aligned and at least `size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>()` bytes.
                let Some(detail) = (unsafe { detail_buf.as_mut::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>() }) else {
                    continue;
                };
                detail.cbSize = u32::try_from(size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>()).unwrap_or(u32::MAX);
                let detail_ptr: *mut SP_DEVICE_INTERFACE_DETAIL_DATA_W = detail;
                // SAFETY: `detail_ptr` points into `detail_buf` of `req_size` bytes with `cbSize` set.
                if unsafe {
                    SetupDiGetDeviceInterfaceDetailW(hdev.0, &raw const if_data, Some(detail_ptr), req_size, None, None)
                }
                .is_err()
                {
                    continue;
                }
            }
            let dev_path_off = std::mem::offset_of!(SP_DEVICE_INTERFACE_DETAIL_DATA_W, DevicePath);
            let Some(dev_path_w) = detail_buf.read_utf16_nul(dev_path_off) else {
                continue;
            };
            // SAFETY: `dev_path_w` is a NUL-terminated device interface path; returned handle is managed by `OwnedHandleGuard`.
            let Ok(h_bat_raw) = (unsafe {
                CreateFileW(
                    PCWSTR(dev_path_w.as_ptr()),
                    GENERIC_READ.0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    None,
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL,
                    None,
                )
            }) else {
                continue;
            };
            let h_bat = OwnedHandleGuard(h_bat_raw);

            let mut tag = 0u32;
            let wait = 0u32;
            let mut bytes_ret = 0u32;
            // SAFETY: `h_bat.0` is an open battery device handle; `wait` and `tag` are stack `u32`s of 4 bytes.
            let tag_ok = unsafe {
                DeviceIoControl(
                    h_bat.0,
                    IOCTL_BATTERY_QUERY_TAG,
                    Some((&raw const wait).cast()),
                    4,
                    Some((&raw mut tag).cast()),
                    4,
                    Some(&raw mut bytes_ret),
                    None,
                )
            }
            .is_ok();
            if tag_ok && tag != 0 {
                let bqi = BATTERY_QUERY_INFORMATION {
                    BatteryTag: tag,
                    InformationLevel: BatteryInformation,
                    AtRate: 0,
                };
                // SAFETY: `BATTERY_INFORMATION` is a plain-old-data C struct valid when zeroed.
                let mut bi: BATTERY_INFORMATION = unsafe { zeroed() };
                // SAFETY: `h_bat.0` is open and `bqi`/`bi` match their exact struct sizes.
                let _ = unsafe {
                    DeviceIoControl(
                        h_bat.0,
                        IOCTL_BATTERY_QUERY_INFORMATION,
                        Some((&raw const bqi).cast()),
                        u32::try_from(size_of::<BATTERY_QUERY_INFORMATION>()).unwrap_or(u32::MAX),
                        Some((&raw mut bi).cast()),
                        u32::try_from(size_of::<BATTERY_INFORMATION>()).unwrap_or(u32::MAX),
                        Some(&raw mut bytes_ret),
                        None,
                    )
                };

                let bqs = windows::Win32::System::Power::BATTERY_WAIT_STATUS {
                    BatteryTag: tag,
                    Timeout: 0,
                    PowerState: 0,
                    LowCapacity: 0,
                    HighCapacity: 0,
                };
                // SAFETY: `BATTERY_STATUS` is a plain-old-data C struct valid when zeroed.
                let mut bs: BATTERY_STATUS = unsafe { zeroed() };
                // SAFETY: `h_bat.0` is open and `bqs`/`bs` match their exact struct sizes.
                let _ = unsafe {
                    DeviceIoControl(
                        h_bat.0,
                        IOCTL_BATTERY_QUERY_STATUS,
                        Some((&raw const bqs).cast()),
                        u32::try_from(size_of::<windows::Win32::System::Power::BATTERY_WAIT_STATUS>())
                            .unwrap_or(u32::MAX),
                        Some((&raw mut bs).cast()),
                        u32::try_from(size_of::<BATTERY_STATUS>()).unwrap_or(u32::MAX),
                        Some(&raw mut bytes_ret),
                        None,
                    )
                };

                let design = u64::from(bi.DesignedCapacity);
                let full = u64::from(bi.FullChargedCapacity);
                let wear = if design > 0 && full <= design {
                    ((design - full) as f64 / design as f64) * 100.0
                } else {
                    0.0
                };
                let chem = String::from_utf8_lossy(&bi.Chemistry)
                    .trim_end_matches('\0')
                    .to_string();
                batteries.push(BatteryEntry {
                    battery_name: format!("Battery #{idx}"),
                    manufacturer: String::new(),
                    serial: format!("Tag-{tag}"),
                    chemistry: chem,
                    designed_capacity_mwh: design,
                    full_charged_capacity_mwh: full,
                    wear_level_pct: wear,
                    current_capacity_mwh: u64::from(bs.Capacity),
                    voltage_mv: u64::from(bs.Voltage),
                    power_state: format!("{:#x}", bs.PowerState),
                    charge_rate_mw: i64::from(bs.Rate),
                });
            }
        }

        if batteries.is_empty() {
            return Err(Sys2RustError::HardwareNotFound {
                device: "Battery",
                detail: "No active smart batteries detected on this system".to_string(),
            });
        }
        Ok(batteries)
    }

    fn list_codecs(&self) -> Sys2RustResult<Vec<CodecEntry>> {
        let mut out = Vec::new();
        // 1. Media Foundation Transforms via MFTEnum2
        {
            let _com = ComGuard::init();
            for (label, cat) in [
                ("MFT Video Decoder", MFT_CATEGORY_VIDEO_DECODER),
                ("MFT Video Encoder", MFT_CATEGORY_VIDEO_ENCODER),
                ("MFT Audio Decoder", MFT_CATEGORY_AUDIO_DECODER),
                ("MFT Audio Encoder", MFT_CATEGORY_AUDIO_ENCODER),
            ] {
                let mut pp_act: *mut Option<IMFActivate> = std::ptr::null_mut();
                let mut count = 0u32;
                // SAFETY: COM is initialized via `_com` and `pp_act`/`count` receive an owned array freed by `MftActivateGuard`.
                let mft_ok = unsafe {
                    MFTEnum2(
                        cat,
                        MFT_ENUM_FLAG_ALL,
                        None,
                        None,
                        None,
                        &raw mut pp_act,
                        &raw mut count,
                    )
                }
                .is_ok();
                if mft_ok && !pp_act.is_null() {
                    let act_guard = MftActivateGuard {
                        ptr: pp_act,
                        count: count as usize,
                    };
                    // SAFETY: `MFTEnum2` initialized `act_guard.count` `Option<IMFActivate>` elements at `act_guard.ptr`.
                    let acts = unsafe { std::slice::from_raw_parts(act_guard.ptr, act_guard.count) };
                    for act in acts.iter().flatten() {
                        let mut name_ptr = PWSTR::null();
                        let mut len = 0u32;
                        let attr_guid = MFT_FRIENDLY_NAME_Attribute;
                        // SAFETY: `act` is a valid `IMFActivate` and `name_ptr` receives a `CoTaskMemAlloc` string.
                        let name_ok =
                            unsafe { act.GetAllocatedString(&raw const attr_guid, &raw mut name_ptr, &raw mut len) }
                                .is_ok();
                        let name = if name_ok {
                            let s = pwstr_to_string(name_ptr);
                            // SAFETY: `name_ptr` was allocated by `GetAllocatedString` via `CoTaskMemAlloc`.
                            unsafe { CoTaskMemFree(Some(name_ptr.0.cast())) };
                            s
                        } else {
                            "Unnamed MFT".to_string()
                        };
                        out.push(CodecEntry {
                            codec_name: name,
                            codec_type: label.to_string(),
                            clsid: String::new(),
                            filename: String::new(),
                            merit: 0,
                            disabled: false,
                            version: String::new(),
                            company: String::new(),
                        });
                    }
                }
            }
        }

        // 2. Registry Drivers32 (+ Drivers32\Disabled)
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        if let Ok(drv32) = hklm.open_subkey(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Drivers32") {
            for (name, val) in drv32.enum_values().flatten() {
                let s = val.to_string();
                if !s.is_empty() {
                    out.push(CodecEntry {
                        codec_name: name,
                        codec_type: "Drivers32 Registry".to_string(),
                        clsid: String::new(),
                        filename: s,
                        merit: 0,
                        disabled: false,
                        version: String::new(),
                        company: String::new(),
                    });
                }
            }
            if let Ok(dis) = drv32.open_subkey("Disabled") {
                for (name, val) in dis.enum_values().flatten() {
                    let s = val.to_string();
                    if !s.is_empty() {
                        out.push(CodecEntry {
                            codec_name: name,
                            codec_type: "Drivers32 Registry".to_string(),
                            clsid: String::new(),
                            filename: s,
                            merit: 0,
                            disabled: true,
                            version: String::new(),
                            company: String::new(),
                        });
                    }
                }
            }
        }

        // 3. SYSTEM.INI [drivers32]
        const MAX_SYSTEM_INI_BYTES: u64 = 1024 * 1024;
        let windir = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".to_string());
        let sys_ini = Path::new(&windir).join("system.ini");
        if let Ok(text) = sys2rust_core::read_regular_text_bounded(&sys_ini, MAX_SYSTEM_INI_BYTES) {
            out.extend(parse_system_ini_drivers32(&text));
        }

        Ok(out)
    }

    fn list_timezones(&self) -> Sys2RustResult<Vec<TimeZoneEntry>> {
        let mut out = Vec::new();
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        let tz_root = hklm
            .open_subkey(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Time Zones")
            .ok();
        let now_utc = Utc::now();

        let mut idx = 0u32;
        loop {
            // SAFETY: `DYNAMIC_TIME_ZONE_INFORMATION` is a plain-old-data C struct valid when zeroed.
            let mut dtzi: DYNAMIC_TIME_ZONE_INFORMATION = unsafe { zeroed() };
            // SAFETY: `dtzi` is zero-initialized and writable for `DYNAMIC_TIME_ZONE_INFORMATION`.
            let rc = unsafe { EnumDynamicTimeZoneInformation(idx, &raw mut dtzi) };
            if rc != 0 {
                break;
            }
            idx += 1;
            let id = wchar_to_string(&dtzi.TimeZoneKeyName);
            let std_name = wchar_to_string(&dtzi.StandardName);
            let dst_name = wchar_to_string(&dtzi.DaylightName);
            let mut display_name = id.clone();
            let mut utc_offset_min = -i64::from(dtzi.Bias);
            let mut supports_dst = !dtzi.DynamicDaylightTimeDisabled && dtzi.StandardDate.wMonth != 0;
            let mut dst_start_rule = String::new();
            let mut dst_end_rule = String::new();

            if let Some(ref root) = tz_root
                && let Ok(sub) = root.open_subkey(&id)
            {
                if let Ok(disp) = sub.get_value::<String, _>("Display") {
                    display_name = disp;
                }
                if let Ok(raw_tzi) = sub.get_raw_value("TZI")
                    && let Ok(decoded) = decode_reg_tzi(&raw_tzi.bytes)
                {
                    utc_offset_min = decoded.utc_offset_min;
                    supports_dst = decoded.supports_dst;
                    dst_start_rule = decoded.dst_start_rule;
                    dst_end_rule = decoded.dst_end_rule;
                }
            }

            out.push(TimeZoneEntry {
                time_zone_id: id,
                display_name,
                standard_name: std_name,
                daylight_name: dst_name,
                utc_offset_min,
                supports_dst,
                current_local_time: current_local_from_offset(now_utc, utc_offset_min),
                dst_start_rule,
                dst_end_rule,
            });
        }
        Ok(out)
    }

    fn list_special_folders(&self) -> Sys2RustResult<Vec<SpecialFolderEntry>> {
        let defs: &[(&str, &str, &GUID, &str)] = &[
            (
                "Desktop",
                "CSIDL_DESKTOPDIRECTORY",
                &FOLDERID_Desktop,
                "%USERPROFILE%\\Desktop",
            ),
            (
                "Documents",
                "CSIDL_MYDOCUMENTS",
                &FOLDERID_Documents,
                "%USERPROFILE%\\Documents",
            ),
            ("Downloads", "N/A", &FOLDERID_Downloads, "%USERPROFILE%\\Downloads"),
            (
                "Favorites",
                "CSIDL_FAVORITES",
                &FOLDERID_Favorites,
                "%USERPROFILE%\\Favorites",
            ),
            ("Music", "CSIDL_MYMUSIC", &FOLDERID_Music, "%USERPROFILE%\\Music"),
            (
                "Pictures",
                "CSIDL_MYPICTURES",
                &FOLDERID_Pictures,
                "%USERPROFILE%\\Pictures",
            ),
            ("Videos", "CSIDL_MYVIDEO", &FOLDERID_Videos, "%USERPROFILE%\\Videos"),
            (
                "Recent",
                "CSIDL_RECENT",
                &FOLDERID_Recent,
                "%APPDATA%\\Microsoft\\Windows\\Recent",
            ),
            (
                "SendTo",
                "CSIDL_SENDTO",
                &FOLDERID_SendTo,
                "%APPDATA%\\Microsoft\\Windows\\SendTo",
            ),
            (
                "StartMenu",
                "CSIDL_STARTMENU",
                &FOLDERID_StartMenu,
                "%APPDATA%\\Microsoft\\Windows\\Start Menu",
            ),
            (
                "Programs",
                "CSIDL_PROGRAMS",
                &FOLDERID_Programs,
                "%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs",
            ),
            (
                "Startup",
                "CSIDL_STARTUP",
                &FOLDERID_Startup,
                "%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
            ),
            ("RoamingAppData", "CSIDL_APPDATA", &FOLDERID_RoamingAppData, "%APPDATA%"),
            (
                "LocalAppData",
                "CSIDL_LOCAL_APPDATA",
                &FOLDERID_LocalAppData,
                "%LOCALAPPDATA%",
            ),
            (
                "Templates",
                "CSIDL_TEMPLATES",
                &FOLDERID_Templates,
                "%APPDATA%\\Microsoft\\Windows\\Templates",
            ),
            ("Profile", "CSIDL_PROFILE", &FOLDERID_Profile, "%USERPROFILE%"),
            ("Windows", "CSIDL_WINDOWS", &FOLDERID_Windows, "%WINDIR%"),
            ("System32", "CSIDL_SYSTEM", &FOLDERID_System, "%WINDIR%\\System32"),
            ("SysWOW64", "CSIDL_SYSTEMX86", &FOLDERID_SystemX86, "%WINDIR%\\SysWOW64"),
            ("Fonts", "CSIDL_FONTS", &FOLDERID_Fonts, "%WINDIR%\\Fonts"),
            (
                "ProgramFiles",
                "CSIDL_PROGRAM_FILES",
                &FOLDERID_ProgramFiles,
                "%ProgramFiles%",
            ),
            (
                "ProgramFilesX86",
                "CSIDL_PROGRAM_FILESX86",
                &FOLDERID_ProgramFilesX86,
                "%ProgramFiles(x86)%",
            ),
            (
                "ProgramData",
                "CSIDL_COMMON_APPDATA",
                &FOLDERID_ProgramData,
                "%ProgramData%",
            ),
            (
                "CommonPrograms",
                "CSIDL_COMMON_PROGRAMS",
                &FOLDERID_CommonPrograms,
                "%ProgramData%\\Microsoft\\Windows\\Start Menu\\Programs",
            ),
            (
                "CommonStartup",
                "CSIDL_COMMON_STARTUP",
                &FOLDERID_CommonStartup,
                "%ProgramData%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
            ),
            ("Public", "N/A", &FOLDERID_Public, "%PUBLIC%"),
            (
                "PublicDesktop",
                "CSIDL_COMMON_DESKTOPDIRECTORY",
                &FOLDERID_PublicDesktop,
                "%PUBLIC%\\Desktop",
            ),
            (
                "PublicDocuments",
                "CSIDL_COMMON_DOCUMENTS",
                &FOLDERID_PublicDocuments,
                "%PUBLIC%\\Documents",
            ),
            ("AppDataDesktop", "N/A", &FOLDERID_AppDataDesktop, "%LOCALAPPDATA%"),
        ];

        let mut out = Vec::with_capacity(defs.len());
        for &(name, csidl, guid, env_var) in defs {
            // SAFETY: `guid` is a static `KNOWNFOLDERID` reference; returned `PWSTR` is freed via `CoTaskMemFree`.
            let resolved = if let Ok(pw) = unsafe { SHGetKnownFolderPath(guid, KNOWN_FOLDER_FLAG(0), None) } {
                let s = pwstr_to_string(pw);
                // SAFETY: `pw` was allocated by `SHGetKnownFolderPath` via `CoTaskMemAlloc`.
                unsafe { CoTaskMemFree(Some(pw.0.cast())) };
                s
            } else {
                String::new()
            };
            let exists = !resolved.is_empty() && Path::new(&resolved).exists();
            let g = *guid;
            out.push(SpecialFolderEntry {
                folder_name: name.to_string(),
                csidl: csidl.to_string(),
                known_folder_guid: format!(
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
                ),
                resolved_path: resolved,
                exists,
                env_variable: env_var.to_string(),
            });
        }
        Ok(out)
    }

    fn control_service(
        &self,
        service_name: &str,
        action: &str,
        startup_type: Option<&str>,
        dry_run: bool,
    ) -> Sys2RustResult<String> {
        if dry_run {
            return Ok(format!(
                "[dry-run] would execute '{action}' on service '{service_name}'"
            ));
        }
        // SAFETY: Connects to local SCM.
        let scm = ScHandleGuard(unsafe { OpenSCManagerW(None, None, SC_MANAGER_CONNECT) }.map_err(|_| {
            Sys2RustError::PermissionDenied {
                operation: "OpenSCManagerW",
                detail: "Cannot connect to SCM".to_string(),
                hint: "Run elevated as Administrator".to_string(),
            }
        })?);
        let access = SERVICE_START | SERVICE_STOP | SERVICE_PAUSE_CONTINUE | SERVICE_CHANGE_CONFIG;
        let name_w = wide_z(service_name);
        // SAFETY: `scm.0` is open and `name_w` is NUL-terminated UTF-16.
        let hs = ScHandleGuard(
            unsafe { OpenServiceW(scm.0, PCWSTR(name_w.as_ptr()), access) }.map_err(|_| {
                Sys2RustError::PermissionDenied {
                    operation: "OpenServiceW",
                    detail: format!("Cannot open service '{service_name}' for control"),
                    hint: "Run elevated as Administrator".to_string(),
                }
            })?,
        );

        let mut status = SERVICE_STATUS::default();
        let res = match action {
            // SAFETY: `hs.0` is an open service handle with `SERVICE_START`.
            "start" => unsafe { StartServiceW(hs.0, None) },
            // SAFETY: `hs.0` is an open service handle with `SERVICE_STOP` and `status` receives updated state.
            "stop" => unsafe { ControlService(hs.0, SERVICE_CONTROL_STOP, &raw mut status) },
            // SAFETY: `hs.0` is an open service handle with `SERVICE_PAUSE_CONTINUE`.
            "pause" => unsafe { ControlService(hs.0, SERVICE_CONTROL_PAUSE, &raw mut status) },
            // SAFETY: `hs.0` is an open service handle with `SERVICE_PAUSE_CONTINUE`.
            "resume" => unsafe { ControlService(hs.0, SERVICE_CONTROL_CONTINUE, &raw mut status) },
            "set_startup" => {
                let st = match startup_type.unwrap_or("Manual") {
                    "Auto" => SERVICE_AUTO_START,
                    "Disabled" => SERVICE_DISABLED,
                    _ => SERVICE_DEMAND_START,
                };
                // SAFETY: `hs.0` is an open service handle with `SERVICE_CHANGE_CONFIG`.
                unsafe {
                    ChangeServiceConfigW(
                        hs.0,
                        ENUM_SERVICE_TYPE(SERVICE_NO_CHANGE),
                        st,
                        SERVICE_ERROR(SERVICE_NO_CHANGE),
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                    )
                }
            }
            other => {
                return Err(Sys2RustError::InvalidArgument(format!("unknown action '{other}'")));
            }
        };
        res.map_err(|e| Sys2RustError::OsError {
            api: "ServiceControl",
            code: e.code().0.cast_unsigned(),
            message: e.message(),
        })?;
        Ok(format!("service '{service_name}' {action} succeeded"))
    }

    fn control_device(&self, instance_id: &str, enable: bool, dry_run: bool) -> Sys2RustResult<String> {
        let verb = if enable { "enable" } else { "disable" };
        if dry_run {
            return Ok(format!("[dry-run] would {verb} PnP device '{instance_id}'"));
        }
        // SAFETY: Opens PnP device info list via `SetupDiGetClassDevsW`; destroyed by `DevInfoGuard`.
        let hdev = DevInfoGuard(
            unsafe { SetupDiGetClassDevsW(None, None, None, DIGCF_ALLCLASSES) }
                .map_err(|e| map_win32_error("SetupDiGetClassDevsW", e))?,
        );
        let mut idx = 0u32;
        let mut found = false;
        loop {
            // SAFETY: `SP_DEVINFO_DATA` is a plain-old-data C struct valid when zeroed with `cbSize` set.
            let mut dev_info = SP_DEVINFO_DATA {
                cbSize: u32::try_from(size_of::<SP_DEVINFO_DATA>()).unwrap_or(u32::MAX),
                ..unsafe { zeroed() }
            };
            // SAFETY: `hdev.0` is open and `dev_info.cbSize` is initialized.
            if unsafe { SetupDiEnumDeviceInfo(hdev.0, idx, &raw mut dev_info) }.is_err() {
                break;
            }
            idx += 1;
            let mut ibuf = [0u16; 512];
            let mut req = 0u32;
            // SAFETY: `hdev.0` and `dev_info` are valid and `ibuf` is a 512-`u16` writable buffer.
            let id_ok = unsafe {
                SetupDiGetDeviceInstanceIdW(hdev.0, &raw const dev_info, Some(&mut ibuf), Some(&raw mut req))
            }
            .is_ok();
            if id_ok && wchar_to_string(&ibuf).eq_ignore_ascii_case(instance_id) {
                let params = SP_PROPCHANGE_PARAMS {
                    ClassInstallHeader: SP_CLASSINSTALL_HEADER {
                        cbSize: u32::try_from(size_of::<SP_CLASSINSTALL_HEADER>()).unwrap_or(u32::MAX),
                        InstallFunction: DIF_PROPERTYCHANGE,
                    },
                    StateChange: if enable { DICS_ENABLE } else { DICS_DISABLE },
                    Scope: DICS_FLAG_GLOBAL,
                    HwProfile: 0,
                };
                // SAFETY: `params` is an initialized `SP_PROPCHANGE_PARAMS` whose exact size matches the passed length.
                unsafe {
                    SetupDiSetClassInstallParamsW(
                        hdev.0,
                        Some(&raw const dev_info),
                        Some((&raw const params).cast()),
                        u32::try_from(size_of::<SP_PROPCHANGE_PARAMS>()).unwrap_or(u32::MAX),
                    )
                }
                .map_err(|e| map_win32_error("SetupDiSetClassInstallParamsW", e))?;
                // SAFETY: `hdev.0` and `dev_info` have valid property-change class install params set above.
                unsafe { SetupDiCallClassInstaller(DIF_PROPERTYCHANGE, hdev.0, Some(&raw const dev_info)) }
                    .map_err(|e| map_win32_error("SetupDiCallClassInstaller", e))?;
                found = true;
                break;
            }
        }
        if !found {
            return Err(Sys2RustError::NotFound(format!("device '{instance_id}'")));
        }
        Ok(format!("device '{instance_id}' {verb} succeeded"))
    }

    fn control_task(&self, task_path: &str, action: &str, dry_run: bool) -> Sys2RustResult<String> {
        if dry_run {
            return Ok(format!("[dry-run] would {action} scheduled task '{task_path}'"));
        }
        let _com = ComGuard::init();
        // SAFETY: COM is initialized via `_com`; instantiates `ITaskService`.
        let service: ITaskService = unsafe { CoCreateInstance(&TaskScheduler, None, CLSCTX_ALL) }.map_err(|e| {
            Sys2RustError::SourceUnavailable {
                source_name: "TaskScheduler",
                detail: e.to_string(),
            }
        })?;
        // SAFETY: COM is initialized via `_com` and `service` is a valid `ITaskService`.
        unsafe {
            service.Connect(
                &VARIANT::default(),
                &VARIANT::default(),
                &VARIANT::default(),
                &VARIANT::default(),
            )
        }
        .map_err(|e| Sys2RustError::PermissionDenied {
            operation: "ITaskService::Connect",
            detail: e.to_string(),
            hint: "Run elevated".to_string(),
        })?;
        // SAFETY: `service` is connected; opens root task folder.
        let root =
            unsafe { service.GetFolder(&BSTR::from(r"\")) }.map_err(|e| Sys2RustError::NotFound(e.to_string()))?;
        // SAFETY: `root` is a valid `ITaskFolder`; retrieves task by path.
        let task = unsafe { root.GetTask(&BSTR::from(task_path)) }
            .map_err(|_| Sys2RustError::NotFound(format!("task '{task_path}'")))?;
        match action {
            // SAFETY: `task` is a valid `IRegisteredTask`.
            "enable" => unsafe { task.SetEnabled(windows::Win32::Foundation::VARIANT_BOOL(-1)) }.map_err(|e| {
                Sys2RustError::OsError {
                    api: "IRegisteredTask::SetEnabled",
                    code: e.code().0.cast_unsigned(),
                    message: e.message(),
                }
            })?,
            // SAFETY: `task` is a valid `IRegisteredTask`.
            "disable" => unsafe { task.SetEnabled(windows::Win32::Foundation::VARIANT_BOOL(0)) }.map_err(|e| {
                Sys2RustError::OsError {
                    api: "IRegisteredTask::SetEnabled",
                    code: e.code().0.cast_unsigned(),
                    message: e.message(),
                }
            })?,
            "run" => {
                // SAFETY: `task` is a valid `IRegisteredTask`.
                let _ = unsafe { task.Run(&VARIANT::default()) }.map_err(|e| Sys2RustError::OsError {
                    api: "IRegisteredTask::Run",
                    code: e.code().0.cast_unsigned(),
                    message: e.message(),
                })?;
            }
            other => return Err(Sys2RustError::InvalidArgument(format!("unknown task action '{other}'"))),
        }
        Ok(format!("task '{task_path}' {action} succeeded"))
    }

    fn control_codec(&self, codec_id: &str, enable: bool, dry_run: bool) -> Sys2RustResult<String> {
        let verb = if enable { "enable" } else { "disable" };
        if dry_run {
            return Ok(format!("[dry-run] would {verb} codec '{codec_id}'"));
        }
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        let drv32_path = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Drivers32";
        let drv32 = hklm
            .open_subkey_with_flags(drv32_path, KEY_READ | KEY_WRITE)
            .map_err(|e| map_reg_io_error("RegOpenKey(Drivers32)", e))?;

        if enable {
            if let Ok(dis) = drv32.open_subkey_with_flags("Disabled", KEY_READ | KEY_WRITE)
                && let Ok(val) = dis.get_raw_value(codec_id)
            {
                drv32
                    .set_raw_value(codec_id, &val)
                    .map_err(|e| map_reg_io_error("RegSetValue(Drivers32)", e))?;
                let _ = dis.delete_value(codec_id);
                return Ok(format!("enabled Drivers32 codec '{codec_id}'"));
            }
            if drv32.get_raw_value(codec_id).is_ok() {
                return Ok(format!("Drivers32 codec '{codec_id}' is already enabled"));
            }
        } else if let Ok(val) = drv32.get_raw_value(codec_id) {
            let (dis, _) = drv32
                .create_subkey_with_flags("Disabled", KEY_READ | KEY_WRITE)
                .map_err(|e| map_reg_io_error("RegCreateKey(Drivers32\\Disabled)", e))?;
            dis.set_raw_value(codec_id, &val)
                .map_err(|e| map_reg_io_error("RegSetValue(Drivers32\\Disabled)", e))?;
            drv32
                .delete_value(codec_id)
                .map_err(|e| map_reg_io_error("RegDeleteValue(Drivers32)", e))?;
            return Ok(format!("disabled Drivers32 codec '{codec_id}'"));
        }

        // DirectShow CLSID merit/disable toggle (strict GUID validation blocks registry path traversal)
        if codec_id.starts_with('{') && codec_id.ends_with('}') {
            let is_valid_guid = codec_id.len() == 38
                && codec_id.as_bytes()[9] == b'-'
                && codec_id.as_bytes()[14] == b'-'
                && codec_id.as_bytes()[19] == b'-'
                && codec_id.as_bytes()[24] == b'-'
                && codec_id[1..37]
                    .bytes()
                    .enumerate()
                    .all(|(i, b)| matches!(i, 8 | 13 | 18 | 23) || b.is_ascii_hexdigit());
            if !is_valid_guid {
                return Err(Sys2RustError::InvalidArgument(format!(
                    "invalid DirectShow codec CLSID '{codec_id}': expected {{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}}"
                )));
            }
            let clsid_path = format!(r"SOFTWARE\Classes\CLSID\{codec_id}");
            let ck = hklm
                .open_subkey_with_flags(&clsid_path, KEY_READ | KEY_WRITE)
                .map_err(|e| match e.kind() {
                    std::io::ErrorKind::NotFound => Sys2RustError::NotFound(format!("codec CLSID '{codec_id}'")),
                    _ => map_reg_io_error("RegOpenKey(CLSID)", e),
                })?;
            if enable {
                let _ = ck.delete_value("Disabled");
            } else {
                ck.set_value("Disabled", &1u32)
                    .map_err(|e| map_reg_io_error("RegSetValue(CLSID\\Disabled)", e))?;
            }
            return Ok(format!("{verb}d DirectShow codec CLSID '{codec_id}'"));
        }

        // SYSTEM.INI [drivers32] fallback
        const MAX_SYSTEM_INI_BYTES: u64 = 1024 * 1024;
        let windir = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".to_string());
        let sys_ini = Path::new(&windir).join("system.ini");
        if let Ok(content) = sys2rust_core::read_regular_text_bounded(&sys_ini, MAX_SYSTEM_INI_BYTES) {
            let mut in_section = false;
            let mut changed = false;
            let mut lines_out = Vec::new();
            for raw in content.lines() {
                let trimmed = raw.trim();
                if trimmed.starts_with('[') && trimmed.ends_with(']') {
                    in_section = trimmed.eq_ignore_ascii_case("[drivers32]");
                    lines_out.push(raw.to_string());
                    continue;
                }
                if in_section {
                    let effective = trimmed.strip_prefix(';').map(str::trim).unwrap_or(trimmed);
                    if let Some((k, _)) = effective.split_once('=')
                        && k.trim().eq_ignore_ascii_case(codec_id)
                    {
                        changed = true;
                        if enable {
                            lines_out.push(effective.to_string());
                        } else {
                            lines_out.push(format!(";{effective}"));
                        }
                        continue;
                    }
                }
                lines_out.push(raw.to_string());
            }
            if changed {
                sys2rust_core::ensure_regular_non_symlink(&sys_ini)?;
                let updated = format!("{}\r\n", lines_out.join("\r\n"));
                std::fs::write(&sys_ini, updated).map_err(|e| map_reg_io_error("Write(system.ini)", e))?;
                return Ok(format!("{verb}d system.ini codec '{codec_id}'"));
            }
        }

        Err(Sys2RustError::NotFound(format!("codec '{codec_id}'")))
    }
}
