//! Safe host-file reader for file-backed secrets.
//!
//! [`SecretSource::File`](microsandbox_types::SecretSource::File) secrets are
//! re-read on every eligible connection (see `new_inner` in
//! `crates/network/lib/engine/secrets/handler.rs`) so a host process rotating
//! the credential file is picked up without restarting the sandbox. This module
//! is the deep, independently-tested primitive that performs that read
//! safely: it caps the size and never lets a failure leak partial file
//! contents into a log or error message — only the path and a failure kind.
//!
//! The operator-owned parent directory is resolved once when the secrets handle
//! is created ([`resolve_file_secret_path`]), so symlinks above that anchor
//! (for example macOS `/var`, `/tmp`, or a symlinked `$HOME`) are allowed. The
//! resolved path is what handlers read on each connection. From that anchor
//! down, every path component is opened without following a symlink: Unix walks
//! the path with `openat(..., O_NOFOLLOW)` relative to the previously opened
//! directory, using search-only descriptors for parent directories where the
//! platform supports them; Windows opens each component relative to the
//! preceding directory handle with reparse-point refusal. The final descriptor
//! is then checked and read, so replacing a checked path component or the file
//! itself cannot redirect the read.

use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::secrets::config::MAX_SECRET_FILE_BYTES;

#[cfg(windows)]
use std::os::windows::fs::MetadataExt;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// `FILE_ATTRIBUTE_REPARSE_POINT` from the Win32 API. Used for a defense-in-depth
/// check on the descriptor opened through `cap-primitives`.
#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

/// `ERROR_STOPPED_ON_SYMLINK` from `Win32_Foundation`, returned by
/// `cap-primitives` when a component is a reparse point under no-follow.
#[cfg(windows)]
const ERROR_STOPPED_ON_SYMLINK: i32 = 0x8000_0026u32 as i32;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Why a file-backed secret could not be resolved for this connection.
///
/// `Display` and [`kind_str`](Self::kind_str) name the path and failure kind
/// only; neither ever carries file contents.
#[derive(Debug, thiserror::Error)]
pub(crate) enum FileSecretError {
    /// No file exists at the configured path.
    #[error("secret file {path}: not found")]
    NotFound {
        /// Configured path (not secret; safe to display and log).
        path: PathBuf,
    },

    /// The final path component is a symlink. Rejected even when the link
    /// target is itself a valid, readable file — see the module docs.
    #[error("secret file {path}: refusing to follow a symlink")]
    Symlink {
        /// Configured path (not secret; safe to display and log).
        path: PathBuf,
    },

    /// The path resolves to something other than a regular file (directory,
    /// FIFO, device, ...).
    #[error("secret file {path}: not a regular file")]
    NotRegular {
        /// Configured path (not secret; safe to display and log).
        path: PathBuf,
    },

    /// The file exceeds [`MAX_SECRET_FILE_BYTES`].
    #[error("secret file {path}: exceeds the {MAX_SECRET_FILE_BYTES}-byte limit")]
    TooLarge {
        /// Configured path (not secret; safe to display and log).
        path: PathBuf,
    },

    /// The file content is not valid UTF-8 (the resolved secret `value` is a
    /// `String`).
    #[error("secret file {path}: not valid UTF-8")]
    NotUtf8 {
        /// Configured path (not secret; safe to display and log).
        path: PathBuf,
    },

    /// The file is empty, or contains only ASCII whitespace once trailing
    /// whitespace is trimmed. An empty credential is treated as a resolve
    /// failure rather than substituted as `""`.
    #[error("secret file {path}: empty after trimming trailing whitespace")]
    Empty {
        /// Configured path (not secret; safe to display and log).
        path: PathBuf,
    },

    /// Any other I/O failure (permission denied, etc.).
    #[error("secret file {path}: {source}")]
    Io {
        /// Configured path (not secret; safe to display and log).
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl FileSecretError {
    /// Stable short name for structured logs.
    pub(crate) fn kind_str(&self) -> &'static str {
        match self {
            Self::NotFound { .. } => "not_found",
            Self::Symlink { .. } => "symlink",
            Self::NotRegular { .. } => "not_regular",
            Self::TooLarge { .. } => "too_large",
            Self::NotUtf8 { .. } => "not_utf8",
            Self::Empty { .. } => "empty",
            Self::Io { .. } => "io",
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Resolve the operator-owned parent of a file-backed secret once at admission.
///
/// Canonicalizing the parent resolves symlinks above the anchor, such as macOS
/// `/var`, `/tmp`, or a symlinked `$HOME`. The final component is left untouched
/// so [`read_file_secret`] still refuses a symlinked file or a symlink introduced
/// beneath the resolved parent. If the parent cannot be resolved yet (for
/// example because it is missing), the original path is retained and the
/// no-follow reader fails closed at connection time.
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

/// Read a file-backed secret's current value.
///
/// Opens `path` refusing to follow a symlink at the final component, checks
/// the file type and size on the resulting file descriptor (not the path —
/// this defeats a path swap between the open and the check), reads at most
/// `MAX_SECRET_FILE_BYTES + 1` bytes, requires valid UTF-8, and trims
/// trailing ASCII whitespace. An empty result after trimming is a failure,
/// not a valid empty credential.
pub(crate) fn read_file_secret(path: &Path) -> Result<Zeroizing<String>, FileSecretError> {
    let file = open_no_follow(path)?;

    let metadata = file.metadata().map_err(|source| FileSecretError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !metadata.is_file() {
        return Err(FileSecretError::NotRegular {
            path: path.to_path_buf(),
        });
    }

    // Read into a zeroizing buffer so the raw credential bytes are wiped on
    // drop rather than lingering in freed heap. Validate UTF-8 by reference
    // (no owned intermediate `String`), so the only un-wiped copy that ever
    // exists is the trimmed value we return, itself wrapped in `Zeroizing`.
    let mut buf: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
    file.take(MAX_SECRET_FILE_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|source| FileSecretError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if buf.len() > MAX_SECRET_FILE_BYTES {
        return Err(FileSecretError::TooLarge {
            path: path.to_path_buf(),
        });
    }

    let text = std::str::from_utf8(&buf).map_err(|_| FileSecretError::NotUtf8 {
        path: path.to_path_buf(),
    })?;
    let trimmed = text.trim_end_matches(|c: char| c.is_ascii_whitespace());
    if trimmed.is_empty() {
        return Err(FileSecretError::Empty {
            path: path.to_path_buf(),
        });
    }

    Ok(Zeroizing::new(trimmed.to_string()))
}

/// Open `path` for reading while refusing symlinks in every path component.
///
/// Each component is resolved relative to the directory handle opened for the
/// previous component, so a concurrent replacement of an ancestor cannot
/// redirect the lookup to a path outside the approved chain.
fn open_no_follow(path: &Path) -> Result<File, FileSecretError> {
    #[cfg(unix)]
    {
        open_no_follow_unix(path)
    }
    #[cfg(windows)]
    {
        open_no_follow_windows(path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Err(FileSecretError::Io {
            path: path.to_path_buf(),
            source: io::Error::new(
                io::ErrorKind::Unsupported,
                "symlink-safe secret file reads are unsupported on this platform",
            ),
        })
    }
}

#[cfg(unix)]
fn open_no_follow_unix(path: &Path) -> Result<File, FileSecretError> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Component;

    fn is_symlink_at(parent: RawFd, name: &std::ffi::CStr) -> bool {
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        let result = unsafe {
            libc::fstatat(
                parent,
                name.as_ptr(),
                stat.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        result == 0 && unsafe { stat.assume_init() }.st_mode & libc::S_IFMT == libc::S_IFLNK
    }

    fn map_error(path: &Path, source: io::Error) -> FileSecretError {
        if source.raw_os_error() == Some(libc::ELOOP) {
            FileSecretError::Symlink {
                path: path.to_path_buf(),
            }
        } else if source.kind() == io::ErrorKind::NotFound {
            FileSecretError::NotFound {
                path: path.to_path_buf(),
            }
        } else if source.raw_os_error() == Some(libc::ENOTDIR) {
            FileSecretError::NotRegular {
                path: path.to_path_buf(),
            }
        } else {
            FileSecretError::Io {
                path: path.to_path_buf(),
                source,
            }
        }
    }

    fn openat(
        parent: RawFd,
        name: &std::ffi::CStr,
        flags: libc::c_int,
        path: &Path,
    ) -> Result<OwnedFd, FileSecretError> {
        let fd = unsafe { libc::openat(parent, name.as_ptr(), flags, 0) };
        if fd < 0 {
            let error = io::Error::last_os_error();
            if matches!(error.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR))
                && is_symlink_at(parent, name)
            {
                return Err(FileSecretError::Symlink {
                    path: path.to_path_buf(),
                });
            }
            return Err(map_error(path, error));
        }
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    fn search_directory_flags() -> libc::c_int {
        #[cfg(target_os = "linux")]
        {
            libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW
        }
        #[cfg(target_os = "macos")]
        {
            libc::O_SEARCH | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW
        }
    }

    const FILE_OPEN_FLAGS: libc::c_int =
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;

    let mut components = path.components().peekable();
    let mut current: Option<OwnedFd> = None;

    if matches!(components.peek(), Some(Component::RootDir)) {
        let root = CString::new("/").unwrap();
        current = Some(openat(
            libc::AT_FDCWD,
            &root,
            search_directory_flags(),
            path,
        )?);
        components.next();
    }

    if components.peek().is_none() {
        return match current {
            Some(fd) => Ok(File::from(fd)),
            None => Err(FileSecretError::NotFound {
                path: path.to_path_buf(),
            }),
        };
    }

    while let Some(component) = components.next() {
        let is_last = components.peek().is_none();
        let name = match component {
            Component::RootDir => continue,
            Component::CurDir => {
                if !is_last {
                    continue;
                }
                CString::new(".").unwrap()
            }
            Component::ParentDir => CString::new("..").unwrap(),
            Component::Normal(part) => {
                CString::new(part.as_bytes()).map_err(|_| FileSecretError::Io {
                    path: path.to_path_buf(),
                    source: io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"),
                })?
            }
            Component::Prefix(_) => unreachable!("prefix components are Windows-only"),
        };
        let parent = current.as_ref().map_or(libc::AT_FDCWD, |fd| fd.as_raw_fd());
        let flags = if is_last {
            FILE_OPEN_FLAGS
        } else {
            search_directory_flags()
        };
        let fd = openat(parent, &name, flags, path)?;
        let file = File::from(fd);
        let metadata = file.metadata().map_err(|source| FileSecretError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if metadata.file_type().is_symlink() {
            return Err(FileSecretError::Symlink {
                path: path.to_path_buf(),
            });
        }
        if is_last {
            return Ok(file);
        }
        if !metadata.is_dir() {
            return Err(FileSecretError::NotRegular {
                path: path.to_path_buf(),
            });
        }
        current = Some(file.into());
    }

    Err(FileSecretError::NotFound {
        path: path.to_path_buf(),
    })
}

#[cfg(windows)]
fn open_no_follow_windows(path: &Path) -> Result<File, FileSecretError> {
    use std::ffi::OsString;
    use std::path::{Component, PathBuf};

    use cap_primitives::ambient_authority;
    use cap_primitives::fs::{
        FollowSymlinks, OpenOptions, open, open_ambient_dir, open_dir_nofollow,
    };

    fn map_error(path: &Path, source: io::Error) -> FileSecretError {
        if source.raw_os_error() == Some(ERROR_STOPPED_ON_SYMLINK) {
            FileSecretError::Symlink {
                path: path.to_path_buf(),
            }
        } else if source.kind() == io::ErrorKind::NotFound {
            FileSecretError::NotFound {
                path: path.to_path_buf(),
            }
        } else {
            FileSecretError::Io {
                path: path.to_path_buf(),
                source,
            }
        }
    }

    // Windows resolves `..` lexically. Because every component is opened
    // without following reparse points, lexical collapse cannot skip a link.
    let mut root = PathBuf::new();
    let mut components: Vec<OsString> = Vec::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => root.push(prefix.as_os_str()),
            Component::RootDir => root.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if components.pop().is_none() && root.as_os_str().is_empty() {
                    return Err(FileSecretError::Io {
                        path: path.to_path_buf(),
                        source: io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "relative path escapes the working directory",
                        ),
                    });
                }
            }
            Component::Normal(part) => components.push(part.to_os_string()),
        }
    }

    if components.is_empty() {
        if root.as_os_str().is_empty() {
            return Err(FileSecretError::NotFound {
                path: path.to_path_buf(),
            });
        }
        let file = open_ambient_dir(&root, ambient_authority())
            .map_err(|source| map_error(path, source))?;
        return Ok(file);
    }

    let start_path = if root.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        root
    };
    let mut dir = open_ambient_dir(&start_path, ambient_authority())
        .map_err(|source| map_error(path, source))?;
    let last_index = components.len() - 1;
    for component in &components[..last_index] {
        dir = open_dir_nofollow(&dir, Path::new(component))
            .map_err(|source| map_error(path, source))?;
    }

    let mut options = OpenOptions::new();
    options.read(true);
    options._cap_fs_ext_follow(FollowSymlinks::No);
    let file = open(&dir, Path::new(&components[last_index]), &options)
        .map_err(|source| map_error(path, source))?;
    let metadata = file.metadata().map_err(|source| FileSecretError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if metadata.file_type().is_symlink()
        || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    {
        return Err(FileSecretError::Symlink {
            path: path.to_path_buf(),
        });
    }
    Ok(file)
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    fn test_root(dir: &tempfile::TempDir) -> PathBuf {
        // On macOS, `tempdir()` returns `/var/...`, which traverses the
        // system `/var` symlink. Resolve the test root once so only test-created
        // components are traversed.
        dir.path().canonicalize().unwrap()
    }

    fn write_file(dir: &tempfile::TempDir, name: &str, contents: &[u8]) -> PathBuf {
        let path = test_root(dir).join(name);
        let mut file = File::create(&path).unwrap();
        file.write_all(contents).unwrap();
        path
    }

    #[test]
    fn reads_value_and_trims_trailing_whitespace() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_file(&dir, "token", b"tok-AAA\n");

        let value = read_file_secret(&path).unwrap();

        assert_eq!(value.as_str(), "tok-AAA");
    }

    #[test]
    fn missing_file_fails_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let path = test_root(&dir).join("does-not-exist");

        let error = read_file_secret(&path).unwrap_err();

        assert_eq!(error.kind_str(), "not_found");
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_file_fails_io() {
        use std::os::unix::fs::PermissionsExt;

        // Skip under root, where permission bits are ignored.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let path = write_file(&dir, "token", b"tok-AAA\n");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();

        let error = read_file_secret(&path).unwrap_err();

        assert_eq!(error.kind_str(), "io");

        // Restore permissions so the tempdir can clean itself up.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn symlink_to_valid_file_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let target = write_file(&dir, "token", b"tok-AAA\n");
        let link = test_root(&dir).join("token-link");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let error = read_file_secret(&link).unwrap_err();

        assert_eq!(error.kind_str(), "symlink");
    }

    #[test]
    fn oversized_file_fails_too_large() {
        let dir = tempfile::tempdir().unwrap();
        let oversized = vec![b'a'; MAX_SECRET_FILE_BYTES + 1];
        let path = write_file(&dir, "token", &oversized);

        let error = read_file_secret(&path).unwrap_err();

        assert_eq!(error.kind_str(), "too_large");
    }

    #[test]
    fn exactly_max_size_is_accepted() {
        let dir = tempfile::tempdir().unwrap();
        let at_limit = vec![b'a'; MAX_SECRET_FILE_BYTES];
        let path = write_file(&dir, "token", &at_limit);

        let value = read_file_secret(&path).unwrap();

        assert_eq!(value.len(), MAX_SECRET_FILE_BYTES);
    }

    #[test]
    fn empty_file_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_file(&dir, "token", b"");

        let error = read_file_secret(&path).unwrap_err();

        assert_eq!(error.kind_str(), "empty");
    }

    #[test]
    fn whitespace_only_file_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_file(&dir, "token", b"   \n\t\n");

        let error = read_file_secret(&path).unwrap_err();

        assert_eq!(error.kind_str(), "empty");
    }

    #[test]
    fn directory_fails_not_regular() {
        let dir = tempfile::tempdir().unwrap();

        let error = read_file_secret(&test_root(&dir)).unwrap_err();

        assert_eq!(error.kind_str(), "not_regular");
    }

    #[cfg(unix)]
    #[test]
    fn fifo_fails_not_regular() {
        use std::ffi::CString;

        let dir = tempfile::tempdir().unwrap();
        let path = test_root(&dir).join("fifo");
        let c_path = CString::new(path.to_str().unwrap()).unwrap();
        let result = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
        assert_eq!(result, 0, "mkfifo failed: {}", io::Error::last_os_error());

        let error = read_file_secret(&path).unwrap_err();

        assert_eq!(error.kind_str(), "not_regular");
    }

    #[test]
    fn non_utf8_bytes_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_file(&dir, "token", &[0xff, 0xfe, 0xfd]);

        let error = read_file_secret(&path).unwrap_err();

        assert_eq!(error.kind_str(), "not_utf8");
    }

    #[test]
    fn rotation_is_picked_up_on_next_read() {
        let dir = tempfile::tempdir().unwrap();
        let path = write_file(&dir, "token", b"tok-AAA\n");

        let first = read_file_secret(&path).unwrap();
        assert_eq!(first.as_str(), "tok-AAA");

        write_file(&dir, "token", b"tok-BBB\n");
        let second = read_file_secret(&path).unwrap();
        assert_eq!(second.as_str(), "tok-BBB");
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_parent_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let real = test_root(&dir).join("real");
        std::fs::create_dir(&real).unwrap();
        let token = real.join("token");
        std::fs::write(&token, b"tok-AAA\n").unwrap();
        let link = test_root(&dir).join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let error = read_file_secret(&link.join("token")).unwrap_err();

        assert_eq!(error.kind_str(), "symlink");
    }

    #[cfg(windows)]
    #[test]
    fn symlinked_parent_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let real = test_root(&dir).join("real");
        std::fs::create_dir(&real).unwrap();
        std::fs::write(real.join("token"), b"tok-AAA\n").unwrap();
        let link = test_root(&dir).join("link");
        if std::os::windows::fs::symlink_dir(&real, &link).is_err() {
            return;
        }

        let error = read_file_secret(&link.join("token")).unwrap_err();

        assert_eq!(error.kind_str(), "symlink");
    }

    #[cfg(unix)]
    #[test]
    fn allowed_symlinked_ancestor_resolves_once_and_final_symlink_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let real = test_root(&dir).join("real");
        std::fs::create_dir(&real).unwrap();
        let token = real.join("token");
        std::fs::write(&token, b"tok-AAA\n").unwrap();
        let link = test_root(&dir).join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let resolved = resolve_file_secret_path(&link.join("token"));
        assert_eq!(resolved, real.canonicalize().unwrap().join("token"));
        assert_eq!(read_file_secret(&resolved).unwrap().as_str(), "tok-AAA");

        let final_link = real.join("token-link");
        std::os::unix::fs::symlink(&token, &final_link).unwrap();
        let resolved_link = resolve_file_secret_path(&final_link);
        assert_eq!(
            read_file_secret(&resolved_link).unwrap_err().kind_str(),
            "symlink"
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlink_introduced_below_pinned_anchor_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let anchor = test_root(&dir).join("anchor");
        let outside = test_root(&dir).join("outside");
        let parked = test_root(&dir).join("parked");
        std::fs::create_dir(&anchor).unwrap();
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(anchor.join("token"), b"safe").unwrap();
        std::fs::write(outside.join("token"), b"outside").unwrap();

        let resolved = resolve_file_secret_path(&anchor.join("token"));
        std::fs::rename(&anchor, &parked).unwrap();
        std::os::unix::fs::symlink(&outside, &anchor).unwrap();

        let error = read_file_secret(&resolved).unwrap_err();
        assert_eq!(error.kind_str(), "symlink");
    }

    #[cfg(unix)]
    #[test]
    fn search_only_parent_directory_is_traversable() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let parent = test_root(&dir).join("search-only");
        std::fs::create_dir(&parent).unwrap();
        let token = parent.join("token");
        std::fs::write(&token, b"tok-AAA\n").unwrap();
        let resolved = resolve_file_secret_path(&token);

        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o111)).unwrap();
        let value = read_file_secret(&resolved);
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o755)).unwrap();

        assert_eq!(value.unwrap().as_str(), "tok-AAA");
    }

    #[cfg(unix)]
    #[test]
    fn concurrent_parent_replacement_never_follows_symlink() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let dir = tempfile::tempdir().unwrap();
        let switch = test_root(&dir).join("switch");
        let outside = test_root(&dir).join("outside");
        let parked = test_root(&dir).join("parked");
        std::fs::create_dir(&switch).unwrap();
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(switch.join("token"), b"safe").unwrap();
        std::fs::write(outside.join("token"), b"outside").unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);
        let switch_thread = switch.clone();
        let outside_thread = outside.clone();
        let parked_thread = parked.clone();
        let swaps = Arc::new(AtomicUsize::new(0));
        let swaps_thread = Arc::clone(&swaps);
        let toggler = std::thread::spawn(move || {
            while !stop_thread.load(Ordering::Relaxed) {
                if std::fs::rename(&switch_thread, &parked_thread).is_ok() {
                    if std::os::unix::fs::symlink(&outside_thread, &switch_thread).is_ok() {
                        swaps_thread.fetch_add(1, Ordering::Relaxed);
                        std::thread::yield_now();
                    }
                    let _ = std::fs::remove_file(&switch_thread);
                    let _ = std::fs::rename(&parked_thread, &switch_thread);
                }
            }
        });

        let path = switch.join("token");
        for _ in 0..500 {
            match read_file_secret(&path) {
                Ok(value) => assert_eq!(value.as_str(), "safe"),
                Err(error) => assert!(
                    matches!(
                        error.kind_str(),
                        "symlink" | "not_found" | "empty" | "not_regular" | "io"
                    ),
                    "unexpected kind: {}",
                    error.kind_str()
                ),
            }
        }
        stop.store(true, Ordering::Relaxed);
        toggler.join().unwrap();
        assert!(
            swaps.load(Ordering::Relaxed) > 0,
            "the race test never installed the symlink"
        );
    }
}
