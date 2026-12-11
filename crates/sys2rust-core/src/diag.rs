use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivilegeInfo {
    pub name: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ElevationStatus {
    pub is_elevated: bool,
    pub integrity_level: String,
    pub privileges: Vec<PrivilegeInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AvailabilityReport {
    pub elevation: ElevationStatus,
    pub se_debug_available: bool,
    pub etw_session_hint: String,
    pub windows_build: String,
}

#[cfg(windows)]
#[allow(unsafe_code)]
pub fn check_elevation() -> ElevationStatus {
    use crate::AlignedBuf;
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
        GetTokenInformation, LUID_AND_ATTRIBUTES, LookupPrivilegeNameW, SE_PRIVILEGE_ENABLED, TOKEN_ELEVATION,
        TOKEN_PRIVILEGES, TOKEN_QUERY, TokenElevation, TokenPrivileges,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut status = ElevationStatus {
        is_elevated: false,
        integrity_level: "Medium".to_string(),
        privileges: Vec::new(),
    };

    // SAFETY: Queries current process token read-only via `OpenProcessToken(TOKEN_QUERY)` and `GetTokenInformation`
    // into 8-byte aligned `AlignedBuf` / stack structs, and closes `token` with `CloseHandle` before returning.
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return status;
        }

        let mut elevation = TOKEN_ELEVATION::default();
        let mut ret_len = 0u32;
        if GetTokenInformation(
            token,
            TokenElevation,
            Some((&raw mut elevation).cast()),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
        .is_ok()
        {
            status.is_elevated = elevation.TokenIsElevated != 0;
            if status.is_elevated {
                status.integrity_level = "High".to_string();
            }
        }

        let mut priv_len = 0u32;
        let _ = GetTokenInformation(token, TokenPrivileges, None, 0, &mut priv_len);
        if priv_len as usize >= std::mem::size_of::<TOKEN_PRIVILEGES>() {
            let mut buf = AlignedBuf::zeroed(priv_len as usize);
            let mut returned_len = 0u32;
            if GetTokenInformation(
                token,
                TokenPrivileges,
                Some(buf.as_mut_ptr().cast()),
                priv_len,
                &mut returned_len,
            )
            .is_ok()
            {
                let valid_len = (returned_len as usize).min(buf.byte_len());
                if let Some(tp) = buf.as_ref_with_len::<TOKEN_PRIVILEGES>(valid_len) {
                    let count = tp.PrivilegeCount as usize;
                    let priv_off = std::mem::offset_of!(TOKEN_PRIVILEGES, Privileges);
                    let max_entries = valid_len.saturating_sub(priv_off) / std::mem::size_of::<LUID_AND_ATTRIBUTES>();
                    let slice = buf
                        .as_slice_at_with_len::<LUID_AND_ATTRIBUTES>(priv_off, count.min(max_entries), valid_len)
                        .unwrap_or(&[]);
                    for entry in slice {
                        let mut name_buf = [0u16; 128];
                        let mut name_len = name_buf.len() as u32;
                        let name = if LookupPrivilegeNameW(
                            None,
                            &entry.Luid,
                            Some(windows::core::PWSTR(name_buf.as_mut_ptr())),
                            &mut name_len,
                        )
                        .is_ok()
                        {
                            let bounded = (name_len as usize).min(name_buf.len());
                            String::from_utf16_lossy(&name_buf[..bounded])
                        } else {
                            format!("LUID({}:{})", entry.Luid.HighPart, entry.Luid.LowPart)
                        };
                        status.privileges.push(PrivilegeInfo {
                            name,
                            enabled: (entry.Attributes & SE_PRIVILEGE_ENABLED)
                                != windows::Win32::Security::TOKEN_PRIVILEGES_ATTRIBUTES(0),
                        });
                    }
                }
            }
        }

        let _ = CloseHandle(token);
    }

    status
}

#[cfg(not(windows))]
pub fn check_elevation() -> ElevationStatus {
    ElevationStatus {
        is_elevated: false,
        integrity_level: "NonWindows".to_string(),
        privileges: Vec::new(),
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
pub fn enable_se_debug_privilege() -> bool {
    use windows::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, GetLastError, HANDLE, LUID};
    use windows::Win32::Security::{
        AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_DEBUG_NAME, SE_PRIVILEGE_ENABLED,
        TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    // SAFETY: Opens current process token with `TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY`, resolves `SE_DEBUG_NAME` LUID,
    // adjusts single privilege via stack `TOKEN_PRIVILEGES`, and closes `token` with `CloseHandle`.
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut luid = LUID::default();
        let ok = if LookupPrivilegeValueW(None, SE_DEBUG_NAME, &mut luid).is_ok() {
            let tp = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                Privileges: [LUID_AND_ATTRIBUTES {
                    Luid: luid,
                    Attributes: SE_PRIVILEGE_ENABLED,
                }],
            };
            AdjustTokenPrivileges(token, false, Some(&tp), 0, None, None).is_ok() && GetLastError() == ERROR_SUCCESS
        } else {
            false
        };
        let _ = CloseHandle(token);
        ok
    }
}

#[cfg(not(windows))]
pub fn enable_se_debug_privilege() -> bool {
    false
}

pub fn check_availability() -> AvailabilityReport {
    let elevation = check_elevation();
    let se_debug_available = elevation
        .privileges
        .iter()
        .any(|p| p.name.eq_ignore_ascii_case("SeDebugPrivilege"));
    let etw_session_hint = if elevation.is_elevated {
        "Elevated: real-time ETW Kernel-File and Kernel-Process sessions available".to_string()
    } else {
        "Non-elevated: ETW real-time Kernel sessions require Administrator or Performance Log Users membership; offline/synthetic traces remain available".to_string()
    };

    AvailabilityReport {
        elevation,
        se_debug_available,
        etw_session_hint,
        windows_build: std::env::consts::OS.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn availability_report_does_not_require_elevation() {
        let report = check_availability();
        assert!(!report.etw_session_hint.is_empty());
        assert!(!report.elevation.integrity_level.is_empty());
    }
}
