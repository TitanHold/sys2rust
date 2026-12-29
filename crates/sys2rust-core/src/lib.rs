#![deny(unsafe_code)]

pub mod aligned_buf;
pub mod binary;
pub mod config;
pub mod diag;
pub mod error;
pub mod fs_guard;
pub mod logging;
pub mod traits;

pub use aligned_buf::{AlignedBuf, AlignedU16Buf};
pub use config::Sys2RustConfig;
pub use diag::{
    AvailabilityReport, ElevationStatus, PrivilegeInfo, check_availability, check_elevation, enable_se_debug_privilege,
};
pub use error::{Sys2RustError, Sys2RustResult};
pub use fs_guard::{ensure_regular_non_symlink, read_regular_text_bounded};
pub use logging::init_logging;
pub use traits::{ToolCatalogEntry, ToolDomain};
