#![deny(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]

pub mod aligned_buf_ffi;
pub mod diag;

pub use aligned_buf_ffi::{AlignedBufFfiExt, AlignedU16BufFfiExt};
pub use diag::{check_availability, check_elevation, enable_se_debug_privilege};
