//! Host-file path admission shared by network configuration entry points.

use std::path::{Path, PathBuf};

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Pin the operator-owned parent of a file-backed resource once at admission.
///
/// Configuration and launch admission call this before the network engine is
/// constructed. Canonicalizing the parent resolves symlinks above the anchor, such as macOS
/// `/var`, `/tmp`, or a symlinked `$HOME`. The final component is left untouched
/// so the no-follow reader still refuses a symlinked file or a symlink
/// introduced beneath the resolved parent. If the parent cannot be resolved yet
/// (for example because it is missing), the original path is retained and the
/// reader fails closed at use time.
pub(crate) fn resolve_file_secret_path(path: &Path) -> PathBuf {
    let Some(file_name) = path.file_name() else {
        return path.to_path_buf();
    };
    let Some(parent) = path.parent() else {
        return path.to_path_buf();
    };

    match parent.canonicalize() {
        Ok(parent) => parent.join(file_name),
        Err(_) => path.to_path_buf(),
    }
}
