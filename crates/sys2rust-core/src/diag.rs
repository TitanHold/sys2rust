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
