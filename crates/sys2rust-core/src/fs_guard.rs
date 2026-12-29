use std::io::Read;
use std::path::Path;

use crate::{Sys2RustError, Sys2RustResult};

fn is_windows_reparse_point(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        false
    }
}

/// Ensures `path` (if it already exists) is a regular file and neither a symlink nor a Windows reparse point.
pub fn ensure_regular_non_symlink(path: &Path) -> Sys2RustResult<()> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(Sys2RustError::Io(e)),
    };
    if meta.file_type().is_symlink() || is_windows_reparse_point(&meta) || !meta.file_type().is_file() {
        return Err(Sys2RustError::InvalidArgument(format!(
            "refusing symlink, reparse point, or non-regular file '{}'",
            path.display()
        )));
    }
    Ok(())
}

/// Reads a regular, non-symlink, non-reparse-point UTF-8 file up to `max_bytes`.
pub fn read_regular_text_bounded(path: &Path, max_bytes: u64) -> Sys2RustResult<String> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            Sys2RustError::NotFound(path.display().to_string())
        } else {
            Sys2RustError::Io(e)
        }
    })?;
    if meta.file_type().is_symlink() || is_windows_reparse_point(&meta) || !meta.file_type().is_file() {
        return Err(Sys2RustError::InvalidArgument(format!(
            "refusing symlink, reparse point, or non-regular file '{}'",
            path.display()
        )));
    }
    if meta.len() > max_bytes {
        return Err(Sys2RustError::InvalidArgument(format!(
            "file '{}' exceeds max allowed size ({max_bytes} bytes)",
            path.display()
        )));
    }

    let file = std::fs::File::open(path)?;
    let opened_meta = file.metadata()?;
    if opened_meta.file_type().is_symlink()
        || is_windows_reparse_point(&opened_meta)
        || !opened_meta.file_type().is_file()
    {
        return Err(Sys2RustError::InvalidArgument(format!(
            "refusing symlink, reparse point, or non-regular file '{}'",
            path.display()
        )));
    }
    if opened_meta.len() > max_bytes {
        return Err(Sys2RustError::InvalidArgument(format!(
            "file '{}' exceeds max allowed size ({max_bytes} bytes)",
            path.display()
        )));
    }

    let mut bytes = Vec::new();
    let limit = max_bytes.saturating_add(1);
    file.take(limit).read_to_end(&mut bytes)?;
    if (bytes.len() as u64) > max_bytes {
        return Err(Sys2RustError::InvalidArgument(format!(
            "file '{}' grew beyond max allowed size ({max_bytes} bytes)",
            path.display()
        )));
    }
    String::from_utf8(bytes)
        .map_err(|e| Sys2RustError::InvalidArgument(format!("invalid UTF-8 in '{}': {e}", path.display())))
}
