// Copyright 2026 The ChromiumOS Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use std::io;

use fuse::filesystem::is_read_only_open;
use fuse::filesystem::FsOptions;

use crate::config::Config;
use crate::config::SharePolicy;
use crate::passthrough::FileType;

/// The policy checks that `PassthroughFs` makes by itself.
///
/// `fuse::Server` rejects most requests that modify a read-only file system before they reach
/// `PassthroughFs`; see `fuse::filesystem::FileSystem::is_read_only`. The checks here cover the
/// requests that the server cannot decide, and `SharePolicy::Restricted`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Policy {
    read_only: bool,
    restricted: bool,
}

impl Policy {
    pub(crate) fn from_config(cfg: &Config) -> Self {
        Self {
            read_only: cfg.read_only,
            restricted: cfg.policy == SharePolicy::Restricted,
        }
    }

    pub(crate) fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// Removes the options that the policy does not allow from the options offered by the guest.
    pub(crate) fn filter_fs_options(&self, mut capable: FsOptions) -> FsOptions {
        if self.restricted {
            // Every open has to reach `open` / `opendir` so that special files are rejected
            // there and every file and directory gets a handle.
            capable.remove(FsOptions::ZERO_MESSAGE_OPEN | FsOptions::ZERO_MESSAGE_OPENDIR);
        }
        capable
    }

    pub(crate) fn require_openat2(&self) -> bool {
        self.restricted
    }

    pub(crate) fn allow_special_files(&self) -> bool {
        !self.restricted
    }

    /// Fails with `EROFS` if the file system is read-only.
    pub(crate) fn check_write(&self) -> io::Result<()> {
        if self.read_only {
            return Err(io::Error::from_raw_os_error(libc::EROFS));
        }
        Ok(())
    }

    /// Fails with `EROFS` if the file system is read-only and an open with `flags` could modify
    /// it.
    pub(crate) fn check_open_flags(&self, flags: i32) -> io::Result<()> {
        if self.read_only && !is_read_only_open(flags) {
            return Err(io::Error::from_raw_os_error(libc::EROFS));
        }
        Ok(())
    }

    /// Fails with `EPERM` if the policy does not allow creating symlinks, hard links and special
    /// nodes.
    pub(crate) fn check_special_node_creation(&self) -> io::Result<()> {
        if self.restricted {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        }
        Ok(())
    }

    /// Fails with `EPERM` if the policy does not allow using an inode of type `filetype`.
    pub(crate) fn check_inode_usable(&self, filetype: FileType) -> io::Result<()> {
        if self.restricted && filetype == FileType::Other {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ZERO_MESSAGE: FsOptions =
        FsOptions::ZERO_MESSAGE_OPEN.union(FsOptions::ZERO_MESSAGE_OPENDIR);

    #[test]
    fn test_default_policy_allows_everything() {
        let policy = Policy::from_config(&Config::default());
        assert!(!policy.is_read_only());
        assert_eq!(policy.filter_fs_options(ZERO_MESSAGE), ZERO_MESSAGE);
        assert!(!policy.require_openat2());
        assert!(policy.allow_special_files());
        assert!(policy.check_write().is_ok());
        assert!(policy
            .check_open_flags(libc::O_RDWR | libc::O_CREAT)
            .is_ok());
        assert!(policy.check_special_node_creation().is_ok());
        assert!(policy.check_inode_usable(FileType::Other).is_ok());
    }

    #[test]
    fn test_read_only_policy_rejects_writes() {
        let cfg = Config {
            read_only: true,
            ..Default::default()
        };
        let policy = Policy::from_config(&cfg);
        assert!(policy.is_read_only());
        assert_eq!(
            policy.check_write().unwrap_err().raw_os_error(),
            Some(libc::EROFS)
        );
        assert!(policy.check_open_flags(libc::O_RDONLY).is_ok());
        assert!(policy
            .check_open_flags(libc::O_RDONLY | libc::O_DIRECTORY)
            .is_ok());
        for bad_flags in [
            libc::O_WRONLY,
            libc::O_RDWR,
            libc::O_ACCMODE,
            libc::O_RDONLY | libc::O_TRUNC,
            libc::O_RDONLY | libc::O_CREAT,
            libc::O_RDONLY | libc::O_TMPFILE,
        ] {
            assert_eq!(
                policy
                    .check_open_flags(bad_flags)
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::EROFS),
                "flags {bad_flags:#x}"
            );
        }
        // These are not what makes a share read-only.
        assert!(policy.check_special_node_creation().is_ok());
        assert!(policy.check_inode_usable(FileType::Other).is_ok());
    }

    #[test]
    fn test_restricted_policy_rejects_special_files() {
        let cfg = Config {
            policy: SharePolicy::Restricted,
            ..Default::default()
        };
        let policy = Policy::from_config(&cfg);
        assert!(!policy.is_read_only());
        assert_eq!(
            policy.filter_fs_options(ZERO_MESSAGE | FsOptions::WRITEBACK_CACHE),
            FsOptions::WRITEBACK_CACHE
        );
        assert!(policy.require_openat2());
        assert!(!policy.allow_special_files());
        assert!(policy.check_write().is_ok());
        assert!(policy.check_open_flags(libc::O_RDWR).is_ok());
        assert_eq!(
            policy
                .check_special_node_creation()
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EPERM)
        );
        assert!(policy.check_inode_usable(FileType::Regular).is_ok());
        assert!(policy.check_inode_usable(FileType::Directory).is_ok());
        assert_eq!(
            policy
                .check_inode_usable(FileType::Other)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EPERM)
        );
    }
}
