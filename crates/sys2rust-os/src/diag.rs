use sys2rust_core::{AvailabilityReport, ElevationStatus};

#[cfg(windows)]
#[allow(unsafe_code)]
pub fn check_elevation() -> ElevationStatus {
    use sys2rust_core::{AlignedBuf, PrivilegeInfo};
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
        GetTokenInformation, LUID_AND_ATTRIBUTES, LookupPrivilegeNameW, SE_PRIVILEGE_ENABLED, TOKEN_ELEVATION,
        TOKEN_PRIVILEGES, TOKEN_QUERY, TokenElevation, TokenPrivileges,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    use crate::AlignedBufFfiExt;

    struct OwnedToken(HANDLE);
    impl Drop for OwnedToken {
        fn drop(&mut self) {
            // SAFETY: `self.0` was opened by `OpenProcessToken` and is closed exactly once on drop.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }

    let mut status = ElevationStatus {
        is_elevated: false,
        integrity_level: "Medium".to_string(),
        privileges: Vec::new(),
    };

    // SAFETY: `GetCurrentProcess` returns a pseudo-handle requiring no cleanup.
    let process = unsafe { GetCurrentProcess() };
    let mut raw_token = HANDLE::default();
    // SAFETY: `process` is the current process pseudo-handle and `raw_token` is writable stack storage.
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &raw mut raw_token) }.is_err() {
        return status;
    }
    let token = OwnedToken(raw_token);

    let mut elevation = TOKEN_ELEVATION::default();
    let mut ret_len = 0u32;
    let elev_sz = u32::try_from(std::mem::size_of::<TOKEN_ELEVATION>()).unwrap_or(u32::MAX);
    // SAFETY: `token.0` is a valid queryable token handle and `elevation` is stack storage of size `elev_sz`.
    if unsafe {
        GetTokenInformation(
            token.0,
            TokenElevation,
            Some((&raw mut elevation).cast()),
            elev_sz,
            &raw mut ret_len,
        )
    }
    .is_ok()
    {
        status.is_elevated = elevation.TokenIsElevated != 0;
        if status.is_elevated {
            status.integrity_level = "High".to_string();
        }
    }

    let mut priv_len = 0u32;
    // SAFETY: Size-query call with `None` buffer and `0` length writes required byte size into `priv_len`.
    let _ = unsafe { GetTokenInformation(token.0, TokenPrivileges, None, 0, &raw mut priv_len) };
    if priv_len as usize >= std::mem::size_of::<TOKEN_PRIVILEGES>() {
        let mut buf = AlignedBuf::zeroed(priv_len as usize);
        let mut returned_len = 0u32;
        // SAFETY: `buf` has 8-byte alignment and capacity `priv_len`; `returned_len` is writable stack storage.
        let got_privs = unsafe {
            GetTokenInformation(
                token.0,
                TokenPrivileges,
                Some(buf.as_mut_ptr().cast()),
                priv_len,
                &raw mut returned_len,
            )
        };
        if got_privs.is_ok() {
            let valid_len = (returned_len as usize).min(buf.byte_len());
            // SAFETY: `GetTokenInformation(TokenPrivileges)` wrote a valid `TOKEN_PRIVILEGES` header within `valid_len`.
            if let Some(tp) = unsafe { buf.as_ref_with_len::<TOKEN_PRIVILEGES>(valid_len) } {
                let count = tp.PrivilegeCount as usize;
                let priv_off = std::mem::offset_of!(TOKEN_PRIVILEGES, Privileges);
                let max_entries = valid_len.saturating_sub(priv_off) / std::mem::size_of::<LUID_AND_ATTRIBUTES>();
                // SAFETY: `priv_off` and `count.min(max_entries)` lie within initialized `valid_len` bytes.
                let slice = unsafe {
                    buf.as_slice_at_with_len::<LUID_AND_ATTRIBUTES>(priv_off, count.min(max_entries), valid_len)
                }
                .unwrap_or(&[]);
                for entry in slice {
                    let mut name_buf = [0u16; 128];
                    let mut name_len = u32::try_from(name_buf.len()).unwrap_or(u32::MAX);
                    // SAFETY: `entry.Luid` is a valid stack/slice LUID and `name_buf` is writable UTF-16 storage of `name_len`.
                    let ok = unsafe {
                        LookupPrivilegeNameW(
                            None,
                            &raw const entry.Luid,
                            Some(windows::core::PWSTR(name_buf.as_mut_ptr())),
                            &raw mut name_len,
                        )
                    };
                    let name = if ok.is_ok() {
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

    struct OwnedToken(HANDLE);
    impl Drop for OwnedToken {
        fn drop(&mut self) {
            // SAFETY: `self.0` was opened by `OpenProcessToken` and is closed exactly once on drop.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }

    // SAFETY: `GetCurrentProcess` returns a pseudo-handle requiring no cleanup.
    let process = unsafe { GetCurrentProcess() };
    let mut raw_token = HANDLE::default();
    // SAFETY: `process` is valid and `raw_token` is writable stack storage.
    if unsafe { OpenProcessToken(process, TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &raw mut raw_token) }.is_err() {
        return false;
    }
    let token = OwnedToken(raw_token);

    let mut luid = LUID::default();
    // SAFETY: `SE_DEBUG_NAME` is a static wide constant and `luid` is writable stack storage.
    if unsafe { LookupPrivilegeValueW(None, SE_DEBUG_NAME, &raw mut luid) }.is_err() {
        return false;
    }

    let tp = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: luid,
            Attributes: SE_PRIVILEGE_ENABLED,
        }],
    };
    // SAFETY: `token.0` has `TOKEN_ADJUST_PRIVILEGES` and `&raw const tp` points to valid stack `TOKEN_PRIVILEGES`.
    if unsafe { AdjustTokenPrivileges(token.0, false, Some(&raw const tp), 0, None, None) }.is_err() {
        return false;
    }
    // SAFETY: `GetLastError` reads the thread-local Win32 error status after `AdjustTokenPrivileges`.
    unsafe { GetLastError() == ERROR_SUCCESS }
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
