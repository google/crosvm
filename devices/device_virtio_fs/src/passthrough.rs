// Copyright 2019 The ChromiumOS Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use std::borrow::Cow;
use std::cell::RefCell;
use std::cmp;
use std::collections::btree_map;
use std::collections::BTreeMap;
use std::ffi::CStr;
use std::ffi::CString;
#[cfg(feature = "fs_runtime_ugid_map")]
use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::mem;
use std::mem::size_of;
use std::mem::MaybeUninit;
use std::os::raw::c_int;
use std::os::raw::c_long;
#[cfg(feature = "fs_runtime_ugid_map")]
use std::os::unix::ffi::OsStrExt;
#[cfg(feature = "fs_runtime_ugid_map")]
use std::path::Path;
use std::ptr;
use std::ptr::addr_of;
use std::ptr::addr_of_mut;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::sync::MutexGuard;
use std::sync::RwLock;
use std::time::Duration;

#[cfg(feature = "arc_quota")]
use base::debug;
use base::error;
use base::ioctl_ior_nr;
use base::ioctl_iow_nr;
use base::ioctl_iowr_nr;
use base::ioctl_with_mut_ptr;
use base::ioctl_with_ptr;
use base::open_how;
use base::openat2;
use base::syscall;
use base::unix::FileFlags;
use base::warn;
use base::AsRawDescriptor;
use base::FromRawDescriptor;
use base::IntoRawDescriptor;
use base::IoctlNr;
use base::Protection;
use base::RawDescriptor;
use base::SafeDescriptor;
#[cfg(feature = "arc_quota")]
use base::Tube;
use fuse::filesystem::Context;
use fuse::filesystem::DirectoryIterator;
use fuse::filesystem::Entry;
use fuse::filesystem::FileSystem;
use fuse::filesystem::FsOptions;
use fuse::filesystem::GetxattrReply;
use fuse::filesystem::IoctlFlags;
use fuse::filesystem::IoctlReply;
use fuse::filesystem::ListxattrReply;
use fuse::filesystem::OpenOptions;
use fuse::filesystem::RemoveMappingOne;
use fuse::filesystem::SetattrValid;
use fuse::filesystem::ZeroCopyReader;
use fuse::filesystem::ZeroCopyWriter;
use fuse::filesystem::O_TMPFILE_BIT;
use fuse::filesystem::ROOT_ID;
use fuse::sys::WRITE_KILL_PRIV;
use fuse::Mapper;
use sync::Mutex;
use zerocopy::FromBytes;
use zerocopy::FromZeros;
use zerocopy::Immutable;
use zerocopy::IntoBytes;
use zerocopy::KnownLayout;

use crate::allowlist::PathAllowlist;
#[cfg(feature = "arc_quota")]
use crate::arc_ioctl::FsPathXattrDataBuffer;
#[cfg(feature = "arc_quota")]
use crate::arc_ioctl::FsPermissionDataBuffer;
#[cfg(feature = "arc_quota")]
use crate::arc_ioctl::XattrData;
use crate::caps::Capability;
use crate::caps::Caps;
use crate::caps::Set as CapSet;
use crate::caps::Value as CapValue;
use crate::config::CachePolicy;
use crate::config::Config;
#[cfg(feature = "fs_permission_translation")]
use crate::config::PermissionData;
use crate::expiring_map::ExpiringMap;
use crate::multikey::MultikeyBTreeMap;
use crate::policy::Policy;
#[cfg(feature = "arc_quota")]
use crate::quota::is_android_project_id;
#[cfg(feature = "arc_quota")]
use crate::quota::FsQuotaRequest;
#[cfg(feature = "arc_quota")]
use crate::quota::FsQuotaResponse;
use crate::read_dir::ReadDir;

// RESOLVE_* constants are missing in libc crate for some targets (e.g. Android).
// Define them here as they are stable Linux kernel API constants.
const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
const RESOLVE_NO_SYMLINKS: u64 = 0x04;
const RESOLVE_IN_ROOT: u64 = 0x10;

const EMPTY_CSTR: &CStr = c"";
const PROC_CSTR: &CStr = c"/proc";
const UNLABELED_CSTR: &CStr = c"unlabeled";

const USER_VIRTIOFS_XATTR: &[u8] = b"user.virtiofs.";
const SECURITY_XATTR: &[u8] = b"security.";
const SELINUX_XATTR: &[u8] = b"security.selinux";

const FSCRYPT_KEY_DESCRIPTOR_SIZE: usize = 8;
const FSCRYPT_KEY_IDENTIFIER_SIZE: usize = 16;

#[cfg(feature = "arc_quota")]
const FS_PROJINHERIT_FL: c_int = 0x20000000;

/// Internal utility wrapper for `cros_tracing::trace_event!()` macro with VirtioFS calls.
macro_rules! fs_trace {
    ($tag:expr, $name:expr, $($arg:expr),+) => {
        cros_tracing::trace_event!(VirtioFs, $name, $tag, $($arg),*)
    };
}

#[repr(C)]
#[derive(Clone, Copy, FromBytes, Immutable, IntoBytes, KnownLayout)]
struct fscrypt_policy_v1 {
    _version: u8,
    _contents_encryption_mode: u8,
    _filenames_encryption_mode: u8,
    _flags: u8,
    _master_key_descriptor: [u8; FSCRYPT_KEY_DESCRIPTOR_SIZE],
}

#[repr(C)]
#[derive(Clone, Copy, FromBytes, Immutable, IntoBytes, KnownLayout)]
struct fscrypt_policy_v2 {
    _version: u8,
    _contents_encryption_mode: u8,
    _filenames_encryption_mode: u8,
    _flags: u8,
    __reserved: [u8; 4],
    master_key_identifier: [u8; FSCRYPT_KEY_IDENTIFIER_SIZE],
}

#[repr(C)]
#[derive(Copy, Clone, FromBytes, Immutable, KnownLayout)]
union fscrypt_policy {
    _version: u8,
    _v1: fscrypt_policy_v1,
    _v2: fscrypt_policy_v2,
}

#[repr(C)]
#[derive(Copy, Clone, FromBytes, Immutable, KnownLayout)]
struct fscrypt_get_policy_ex_arg {
    policy_size: u64,       /* input/output */
    policy: fscrypt_policy, /* output */
}

impl From<&fscrypt_get_policy_ex_arg> for &[u8] {
    fn from(value: &fscrypt_get_policy_ex_arg) -> Self {
        assert!(value.policy_size <= size_of::<fscrypt_policy>() as u64);
        let data_raw: *const fscrypt_get_policy_ex_arg = value;
        // SAFETY: the length of the output slice is asserted to be within the struct it points to
        unsafe {
            std::slice::from_raw_parts(
                data_raw.cast(),
                value.policy_size as usize + size_of::<u64>(),
            )
        }
    }
}

ioctl_iowr_nr!(FS_IOC_GET_ENCRYPTION_POLICY_EX, 'f' as u32, 22, [u8; 9]);

#[repr(C)]
#[derive(Clone, Copy, FromBytes, Immutable, IntoBytes, KnownLayout)]
struct fsxattr {
    fsx_xflags: u32,     /* xflags field value (get/set) */
    fsx_extsize: u32,    /* extsize field value (get/set) */
    fsx_nextents: u32,   /* nextents field value (get) */
    fsx_projid: u32,     /* project identifier (get/set) */
    fsx_cowextsize: u32, /* CoW extsize field value (get/set) */
    fsx_pad: [u8; 8],
}

ioctl_ior_nr!(FS_IOC_FSGETXATTR, 'X' as u32, 31, fsxattr);
ioctl_iow_nr!(FS_IOC_FSSETXATTR, 'X' as u32, 32, fsxattr);

ioctl_ior_nr!(FS_IOC_GETFLAGS, 'f' as u32, 1, c_long);
ioctl_iow_nr!(FS_IOC_SETFLAGS, 'f' as u32, 2, c_long);

ioctl_ior_nr!(FS_IOC32_GETFLAGS, 'f' as u32, 1, u32);
ioctl_iow_nr!(FS_IOC32_SETFLAGS, 'f' as u32, 2, u32);

ioctl_ior_nr!(FS_IOC64_GETFLAGS, 'f' as u32, 1, u64);
ioctl_iow_nr!(FS_IOC64_SETFLAGS, 'f' as u32, 2, u64);

#[cfg(feature = "arc_quota")]
ioctl_iow_nr!(FS_IOC_SETPERMISSION, 'f' as u32, 1, FsPermissionDataBuffer);
#[cfg(feature = "arc_quota")]
ioctl_iow_nr!(FS_IOC_SETPATHXATTR, 'f' as u32, 1, FsPathXattrDataBuffer);

#[repr(C)]
#[derive(Clone, Copy, FromBytes, Immutable, IntoBytes, KnownLayout)]
struct fsverity_enable_arg {
    _version: u32,
    _hash_algorithm: u32,
    _block_size: u32,
    salt_size: u32,
    salt_ptr: u64,
    sig_size: u32,
    __reserved1: u32,
    sig_ptr: u64,
    __reserved2: [u64; 11],
}

#[repr(C)]
#[derive(Clone, Copy, FromBytes, Immutable, IntoBytes, KnownLayout)]
struct fsverity_digest {
    _digest_algorithm: u16,
    digest_size: u16,
    // __u8 digest[];
}

ioctl_iow_nr!(FS_IOC_ENABLE_VERITY, 'f' as u32, 133, fsverity_enable_arg);
ioctl_iowr_nr!(FS_IOC_MEASURE_VERITY, 'f' as u32, 134, fsverity_digest);

/// The ioctls that `PassthroughFs` supports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IoctlCmd {
    GetEncryptionPolicyEx,
    FsGetXattr,
    FsSetXattr,
    GetFlags,
    SetFlags,
    EnableVerity,
    MeasureVerity,
    #[cfg(feature = "arc_quota")]
    SetPermission,
    #[cfg(feature = "arc_quota")]
    SetPathXattr,
}

impl IoctlCmd {
    /// Returns the ioctl that `cmd` stands for, or `None` if `PassthroughFs` does not support it.
    fn from_raw(cmd: u32) -> Option<Self> {
        match cmd as IoctlNr {
            FS_IOC_GET_ENCRYPTION_POLICY_EX => Some(Self::GetEncryptionPolicyEx),
            FS_IOC_FSGETXATTR => Some(Self::FsGetXattr),
            FS_IOC_FSSETXATTR => Some(Self::FsSetXattr),
            FS_IOC32_GETFLAGS | FS_IOC64_GETFLAGS => Some(Self::GetFlags),
            FS_IOC32_SETFLAGS | FS_IOC64_SETFLAGS => Some(Self::SetFlags),
            FS_IOC_ENABLE_VERITY => Some(Self::EnableVerity),
            FS_IOC_MEASURE_VERITY => Some(Self::MeasureVerity),
            #[cfg(feature = "arc_quota")]
            FS_IOC_SETPERMISSION => Some(Self::SetPermission),
            #[cfg(feature = "arc_quota")]
            FS_IOC_SETPATHXATTR => Some(Self::SetPathXattr),
            _ => None,
        }
    }

    /// Returns whether the ioctl changes the file system or the state of `PassthroughFs`.
    ///
    /// The match has no wildcard arm on purpose: a new ioctl does not compile until it is
    /// classified here.
    fn is_mutating(self) -> bool {
        match self {
            Self::GetEncryptionPolicyEx
            | Self::FsGetXattr
            | Self::GetFlags
            | Self::MeasureVerity => false,
            Self::FsSetXattr | Self::SetFlags | Self::EnableVerity => true,
            #[cfg(feature = "arc_quota")]
            Self::SetPermission | Self::SetPathXattr => true,
        }
    }
}

pub type Inode = u64;
type Handle = u64;

#[derive(Clone, Copy, Debug, PartialOrd, Ord, PartialEq, Eq)]
struct InodeAltKey {
    ino: libc::ino64_t,
    dev: libc::dev_t,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum FileType {
    Regular,
    Directory,
    Other,
}

impl From<libc::mode_t> for FileType {
    fn from(mode: libc::mode_t) -> Self {
        match mode & libc::S_IFMT {
            libc::S_IFREG => FileType::Regular,
            libc::S_IFDIR => FileType::Directory,
            _ => FileType::Other,
        }
    }
}

#[derive(Debug)]
struct OpenedFile {
    file: Option<File>,
    open_flags: libc::c_int,
}

impl AsRawDescriptor for OpenedFile {
    fn as_raw_descriptor(&self) -> RawDescriptor {
        self.file().as_raw_descriptor()
    }
}

impl OpenedFile {
    fn new(file: File, open_flags: libc::c_int) -> Self {
        OpenedFile {
            file: Some(file),
            open_flags,
        }
    }

    fn file(&self) -> &File {
        self.file.as_ref().expect("must have a file")
    }

    fn file_mut(&mut self) -> &mut File {
        self.file.as_mut().expect("must have a file")
    }

    /// Leaks the file descriptor and makes the struct unusable.
    ///
    /// This is an optimization to speed up dropping `OpenedFile` instances, which is useful
    /// during an abrupt shutdown. Instead of properly closing the file descriptor, which
    /// involves a syscall, this function effectively forgets the file descriptor, relying on the
    /// OS to clean it up when the process terminates.
    fn leak_fd(&mut self) {
        let f = self.file.take().expect("must have a file");
        let _ = f.into_raw_descriptor();
    }
}

#[derive(Debug)]
enum RootDir {
    Path(String),
    Fd(SafeDescriptor),
}

#[derive(Debug)]
struct InodeData {
    inode: Inode,
    // (File, open_flags)
    file: Mutex<OpenedFile>,
    refcount: AtomicU64,
    filetype: FileType,
    path: String,
    // This needs to be atomic because we need to set it through a shared reference.
    unsafe_leak_fd: AtomicBool,
}

impl AsRawDescriptor for InodeData {
    fn as_raw_descriptor(&self) -> RawDescriptor {
        self.file.lock().as_raw_descriptor()
    }
}

impl Drop for InodeData {
    /// If `unsafe_leak_fd` is set, this `drop` implementation will "leak" the file descriptor.
    /// This is an optimization to speed up the cleanup process, based on the
    /// assumption that the OS will handle the cleanup of file descriptors after the process
    /// terminates. This is only okay if the process is guaranteed to terminate immediately
    /// after the `PassthroughFs` instance is dropped.
    fn drop(&mut self) {
        if self.unsafe_leak_fd.load(Ordering::Relaxed) {
            self.file.get_mut().leak_fd();
        }
    }
}

impl InodeData {
    fn set_unsafe_leak_fd(&self) {
        self.unsafe_leak_fd.store(true, Ordering::Relaxed);
    }
}

#[derive(Debug)]
struct HandleData {
    inode: Inode,
    file: Mutex<OpenedFile>,

    unsafe_leak_fd: AtomicBool,
}

impl AsRawDescriptor for HandleData {
    fn as_raw_descriptor(&self) -> RawDescriptor {
        self.file.lock().as_raw_descriptor()
    }
}

impl Drop for HandleData {
    /// If `unsafe_leak_fd` is set, this `drop` implementation will "leak" the file descriptor by
    /// forgetting it. This is an optimization to speed up the cleanup process, based on the
    /// assumption that the OS will handle the cleanup of file descriptors after the process
    // terminates. This is only safe if the process is guaranteed to terminate immediately
    /// after the `PassthroughFs` instance is dropped.
    fn drop(&mut self) {
        if self.unsafe_leak_fd.load(Ordering::Relaxed) {
            self.file.get_mut().leak_fd();
        }
    }
}

impl HandleData {
    fn set_unsafe_leak_fd(&self) {
        self.unsafe_leak_fd.store(true, Ordering::Relaxed);
    }
}

macro_rules! scoped_cred {
    ($name:ident, $ty:ty, $syscall_nr:expr) => {
        #[derive(Debug)]
        struct $name {
            old: $ty,
        }

        impl $name {
            // Changes the effective uid/gid of the current thread to `val`. Changes the thread's
            // credentials back to `old` when the returned struct is dropped.
            fn new(val: $ty, old: $ty) -> io::Result<Option<$name>> {
                if val == old {
                    // Nothing to do since we already have the correct value.
                    return Ok(None);
                }

                // We want credential changes to be per-thread because otherwise
                // we might interfere with operations being carried out on other
                // threads with different uids/gids.  However, posix requires that
                // all threads in a process share the same credentials.  To do this
                // libc uses signals to ensure that when one thread changes its
                // credentials the other threads do the same thing.
                //
                // So instead we invoke the syscall directly in order to get around
                // this limitation.  Another option is to use the setfsuid and
                // setfsgid systems calls.   However since those calls have no way to
                // return an error, it's preferable to do this instead.

                // SAFETY: this call is safe because it doesn't modify any memory and we
                // check the return value.
                let res = unsafe { libc::syscall($syscall_nr, -1, val, -1) };
                if res == 0 {
                    Ok(Some($name { old }))
                } else {
                    Err(io::Error::last_os_error())
                }
            }
        }

        impl Drop for $name {
            fn drop(&mut self) {
                // SAFETY: trivially safe
                let res = unsafe { libc::syscall($syscall_nr, -1, self.old, -1) };
                if res < 0 {
                    error!(
                        "failed to change credentials back to {}: {}",
                        self.old,
                        io::Error::last_os_error(),
                    );
                }
            }
        }
    };
}
scoped_cred!(ScopedUid, libc::uid_t, libc::SYS_setresuid);
scoped_cred!(ScopedGid, libc::gid_t, libc::SYS_setresgid);

const SYS_GETEUID: libc::c_long = libc::SYS_geteuid;
const SYS_GETEGID: libc::c_long = libc::SYS_getegid;

thread_local! {
    // SAFETY: both calls take no parameters and only return an integer value. The kernel also
    // guarantees that they can never fail.
    static THREAD_EUID: libc::uid_t = unsafe { libc::syscall(SYS_GETEUID) as libc::uid_t };
    // SAFETY: both calls take no parameters and only return an integer value. The kernel also
    // guarantees that they can never fail.
    static THREAD_EGID: libc::gid_t = unsafe { libc::syscall(SYS_GETEGID) as libc::gid_t };
}

fn set_creds(
    uid: libc::uid_t,
    gid: libc::gid_t,
) -> io::Result<(Option<ScopedUid>, Option<ScopedGid>)> {
    let olduid = THREAD_EUID.with(|uid| *uid);
    let oldgid = THREAD_EGID.with(|gid| *gid);

    // We have to change the gid before we change the uid because if we change the uid first then we
    // lose the capability to change the gid.  However changing back can happen in any order.
    ScopedGid::new(gid, oldgid).and_then(|gid| Ok((ScopedUid::new(uid, olduid)?, gid)))
}

// Temporarily restores the thread's default effective uid/gid when a caller (such as
// `atomic_open()`) has already switched credentials via `set_creds()`.
fn restore_default_creds() -> io::Result<(Option<ScopedGid>, Option<ScopedUid>)> {
    let default_uid = THREAD_EUID.with(|uid| *uid);
    let default_gid = THREAD_EGID.with(|gid| *gid);
    // SAFETY: both calls take no parameters and only return an integer value. The kernel also
    // guarantees that they can never fail.
    let cur_uid = unsafe { libc::syscall(SYS_GETEUID) as libc::uid_t };
    // SAFETY: both calls take no parameters and only return an integer value. The kernel also
    // guarantees that they can never fail.
    let cur_gid = unsafe { libc::syscall(SYS_GETEGID) as libc::gid_t };

    // Restore uid before gid so we regain CAP_SETGID before changing gid. Return `(gid, uid)` so
    // `Drop` switches the thread's gid back before dropping uid back to `cur_uid`.
    let uid = ScopedUid::new(default_uid, cur_uid)?;
    let gid = ScopedGid::new(default_gid, cur_gid)?;
    Ok((gid, uid))
}

thread_local!(static THREAD_FSCREATE: RefCell<Option<File>> = const { RefCell::new(None) });

// Opens and returns a write-only handle to /proc/thread-self/attr/fscreate. Panics if it fails to
// open the file.
fn open_fscreate(proc: &File) -> File {
    let fscreate = c"thread-self/attr/fscreate";

    // SAFETY: this doesn't modify any memory and we check the return value.
    let raw_descriptor = unsafe {
        libc::openat(
            proc.as_raw_descriptor(),
            fscreate.as_ptr(),
            libc::O_CLOEXEC | libc::O_WRONLY,
        )
    };

    // We don't expect this to fail and we're not in a position to return an error here so just
    // panic.
    if raw_descriptor < 0 {
        panic!(
            "Failed to open /proc/thread-self/attr/fscreate: {}",
            io::Error::last_os_error()
        );
    }

    // SAFETY: safe because we just opened this descriptor.
    unsafe { File::from_raw_descriptor(raw_descriptor) }
}

struct ScopedSecurityContext;

impl ScopedSecurityContext {
    fn new(proc: &File, ctx: &CStr) -> io::Result<ScopedSecurityContext> {
        THREAD_FSCREATE.with(|thread_fscreate| {
            let mut fscreate = thread_fscreate.borrow_mut();
            let file = fscreate.get_or_insert_with(|| open_fscreate(proc));
            // SAFETY: this doesn't modify any memory and we check the return value.
            let ret = unsafe {
                libc::write(
                    file.as_raw_descriptor(),
                    ctx.as_ptr() as *const libc::c_void,
                    ctx.to_bytes_with_nul().len(),
                )
            };
            if ret < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(ScopedSecurityContext)
            }
        })
    }
}

impl Drop for ScopedSecurityContext {
    fn drop(&mut self) {
        THREAD_FSCREATE.with(|thread_fscreate| {
            // expect is safe here because the thread local would have been initialized by the call
            // to `new` above.
            let fscreate = thread_fscreate.borrow();
            let file = fscreate
                .as_ref()
                .expect("Uninitialized thread-local when dropping ScopedSecurityContext");

            // SAFETY: this doesn't modify any memory and we check the return value.
            let ret = unsafe { libc::write(file.as_raw_descriptor(), ptr::null(), 0) };

            if ret < 0 {
                warn!(
                    "Failed to restore security context: {}",
                    io::Error::last_os_error()
                );
            }
        })
    }
}

struct ScopedUmask {
    old: libc::mode_t,
    mask: libc::mode_t,
}

impl ScopedUmask {
    fn new(mask: libc::mode_t) -> ScopedUmask {
        ScopedUmask {
            // SAFETY: this doesn't modify any memory and always succeeds.
            old: unsafe { libc::umask(mask) },
            mask,
        }
    }
}

impl Drop for ScopedUmask {
    fn drop(&mut self) {
        // SAFETY: this doesn't modify any memory and always succeeds.
        let previous = unsafe { libc::umask(self.old) };
        debug_assert_eq!(
            previous, self.mask,
            "umask changed while holding ScopedUmask"
        );
    }
}

struct ScopedFsetid(Caps);
impl Drop for ScopedFsetid {
    fn drop(&mut self) {
        if let Err(e) = raise_cap_fsetid(&mut self.0) {
            error!(
                "Failed to restore CAP_FSETID: {}.  Some operations may be broken.",
                e
            )
        }
    }
}

fn raise_cap_fsetid(c: &mut Caps) -> io::Result<()> {
    c.update(&[Capability::Fsetid], CapSet::Effective, CapValue::Set)?;
    c.apply()
}

// Drops CAP_FSETID from the effective set for the current thread and returns an RAII guard that
// adds the capability back when it is dropped.
fn drop_cap_fsetid() -> io::Result<ScopedFsetid> {
    let mut caps = Caps::for_current_thread()?;
    caps.update(&[Capability::Fsetid], CapSet::Effective, CapValue::Clear)?;
    caps.apply()?;
    Ok(ScopedFsetid(caps))
}

fn ebadf() -> io::Error {
    io::Error::from_raw_os_error(libc::EBADF)
}

fn eexist() -> io::Error {
    io::Error::from_raw_os_error(libc::EEXIST)
}

fn stat<F: AsRawDescriptor + ?Sized>(f: &F) -> io::Result<libc::stat64> {
    let mut st: MaybeUninit<libc::stat64> = MaybeUninit::<libc::stat64>::zeroed();

    // SAFETY: the kernel will only write data in `st` and we check the return value.
    syscall!(unsafe {
        libc::fstatat64(
            f.as_raw_descriptor(),
            EMPTY_CSTR.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
        )
    })?;

    // SAFETY: the kernel guarantees that the struct is now fully initialized.
    Ok(unsafe { st.assume_init() })
}

fn validate_path_component(name: &CStr) -> io::Result<()> {
    let bytes = name.to_bytes();
    if bytes == b".." || bytes.contains(&b'/') {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    Ok(())
}

/// How many times `create_or_open` tries before it gives up.
const CREATE_OR_OPEN_ATTEMPTS: usize = 8;

/// Emulates an `O_CREAT` open that is made in two steps: `create` creates the file and returns
/// `None` if the name is taken, and `open_existing` opens the file and returns `None` if there
/// is no such name.
///
/// Both return `None` in one round only if the name was removed in between. An `O_CREAT` open
/// does not fail with `ENOENT` because of that, so the two steps are tried again. If the name
/// keeps disappearing, this gives up with `EAGAIN`.
fn create_or_open<T>(
    mut create: impl FnMut() -> io::Result<Option<T>>,
    mut open_existing: impl FnMut() -> io::Result<Option<T>>,
) -> io::Result<T> {
    for _ in 0..CREATE_OR_OPEN_ATTEMPTS {
        if let Some(file) = create()? {
            return Ok(file);
        }
        if let Some(file) = open_existing()? {
            return Ok(file);
        }
    }
    Err(io::Error::from_raw_os_error(libc::EAGAIN))
}

/// Per-directory cache for `PassthroughFs::ascii_casefold_lookup()`.
///
/// The key of the underlying `BTreeMap` is a lower-cased file name in the direcoty.
/// The value is the case-sensitive file name stored in the host file system.
/// We assume that if PassthroughFs has exclusive access to the filesystem, this cache exhaustively
///  covers all file names that exist within the directory.
/// So every `PassthroughFs`'s handler that adds or removes files in the directory is expected to
/// update this cache.
struct CasefoldCache(BTreeMap<Vec<u8>, CString>);

impl CasefoldCache {
    fn new<D: AsRawDescriptor>(dir: &D) -> io::Result<Self> {
        let mut mp = BTreeMap::new();

        let mut buf = [0u8; 1024];
        let mut offset = 0;
        loop {
            let mut read_dir = ReadDir::new(dir, offset, &mut buf[..])?;
            if read_dir.remaining() == 0 {
                break;
            }

            while let Some(entry) = read_dir.next() {
                offset = entry.offset as libc::off64_t;
                let entry_name = entry.name;
                mp.insert(
                    entry_name.to_bytes().to_ascii_lowercase(),
                    entry_name.to_owned(),
                );
            }
        }
        Ok(Self(mp))
    }

    fn insert(&mut self, name: &CStr) {
        let lower_case = name.to_bytes().to_ascii_lowercase();
        self.0.insert(lower_case, name.into());
    }

    fn lookup(&self, name: &[u8]) -> Option<CString> {
        let lower = name.to_ascii_lowercase();
        self.0.get(&lower).cloned()
    }

    fn remove(&mut self, name: &CStr) {
        let lower_case = name.to_bytes().to_ascii_lowercase();
        self.0.remove(&lower_case);
    }
}

/// Time expiring mapping from an inode of a directory to `CasefoldCache` for the directory.
/// Each entry will be expired after `timeout`.
/// When ascii_casefold is disabled, this struct does nothing.
struct ExpiringCasefoldLookupCaches {
    inner: ExpiringMap<Inode, CasefoldCache>,
}

impl ExpiringCasefoldLookupCaches {
    fn new(timeout: Duration) -> Self {
        Self {
            inner: ExpiringMap::new(timeout),
        }
    }

    fn insert(&mut self, parent: Inode, name: &CStr) {
        if let Some(dir_cache) = self.inner.get_mut(&parent) {
            dir_cache.insert(name);
        }
    }

    fn remove(&mut self, parent: Inode, name: &CStr) {
        if let Some(dir_cache) = self.inner.get_mut(&parent) {
            dir_cache.remove(name);
        }
    }

    fn forget(&mut self, parent: Inode) {
        self.inner.remove(&parent);
    }

    /// Get `CasefoldCache` for the given directory.
    /// If the cache doesn't exist, populate it using `create`.
    fn get<F>(&mut self, parent: Inode, create: F) -> io::Result<&CasefoldCache>
    where
        F: FnOnce() -> io::Result<CasefoldCache>,
    {
        self.inner.get_or_insert_with(&parent, create)
    }

    #[cfg(test)]
    fn exists_in_cache(&mut self, parent: Inode, name: &CStr) -> bool {
        if let Some(dir_cache) = self.inner.get(&parent) {
            dir_cache.lookup(name.to_bytes()).is_some()
        } else {
            false
        }
    }
}

#[cfg(feature = "fs_permission_translation")]
impl PermissionData {
    pub(crate) fn need_set_permission(&self, path: &str) -> bool {
        path.starts_with(&self.perm_path)
    }
}

/// A file system that simply "passes through" all requests it receives to the underlying file
/// system. To keep the implementation simple it servers the contents of its root directory. Users
/// that wish to serve only a specific directory should set up the environment so that that
/// directory ends up as the root of the file system process. One way to accomplish this is via a
/// combination of mount namespaces and the pivot_root system call.
///
/// # Safety
///
/// The `Drop` implementation for this struct intentionally leaks all open file
/// descriptors. It is **critical** that an instance of `PassthroughFs` is
/// only dropped immediately prior to process termination. Failure to uphold
/// this invariant **will** result in resource leaks. This is a deliberate
/// performance optimization for abrupt shutdowns, where we let the OS
/// handle resource cleanup.
pub struct PassthroughFs {
    // Mutex that must be acquired before executing a process-wide operation such as fchdir.
    process_lock: Mutex<()>,
    // virtio-fs tag that the guest uses when mounting. This is only used for debugging
    // when tracing is enabled.
    tag: String,

    // File descriptors for various points in the file system tree.
    inodes: Mutex<MultikeyBTreeMap<Inode, InodeAltKey, Arc<InodeData>>>,
    next_inode: AtomicU64,

    // File descriptors for open files and directories. Unlike the fds in `inodes`, these _can_ be
    // used for reading and writing data.
    handles: Mutex<BTreeMap<Handle, Arc<HandleData>>>,
    next_handle: AtomicU64,

    // File descriptor pointing to the `/proc` directory. This is used to convert an fd from
    // `inodes` into one that can go into `handles`. This is accomplished by reading the
    // `self/fd/{}` symlink. We keep an open fd here in case the file system tree that we are meant
    // to be serving doesn't have access to `/proc`.
    proc: File,

    // Whether writeback caching is enabled for this directory. This will only be true when
    // `cfg.writeback` is true and `init` was called with `FsOptions::WRITEBACK_CACHE`.
    writeback: AtomicBool,

    // Whether zero message opens are supported by the kernel driver.
    zero_message_open: AtomicBool,

    // Whether zero message opendir is supported by the kernel driver.
    zero_message_opendir: AtomicBool,

    // IPC tube used to proxy quota requests (`SetProjectId` / `SetProjectInheritanceFlag`) to the
    // unsandboxed parent process instead of exposing a raw host D-Bus socket inside the sandbox.
    #[cfg(feature = "arc_quota")]
    quota_tube: Option<Mutex<Tube>>,

    // Time-expiring cache for `ascii_casefold_lookup()`.
    // The key is an inode of a directory, and the value is a cache for the directory.
    // Each value will be expired `cfg.timeout` after it's created.
    //
    // TODO(b/267748212): Instead of per-device Mutex, we might want to have per-directory Mutex
    // if we use PassthroughFs in multi-threaded environments.
    expiring_casefold_lookup_caches: Option<Mutex<ExpiringCasefoldLookupCaches>>,

    // paths and coresponding permission setting set by `crosvm_client_fs_permission_set` API
    #[cfg(feature = "fs_permission_translation")]
    permission_paths: RwLock<Vec<PermissionData>>,

    // paths and coresponding xattr setting set by `crosvm_client_fs_xattr_set` API
    #[cfg(feature = "arc_quota")]
    xattr_paths: RwLock<Vec<XattrData>>,

    cfg: Config,
    policy: Policy,

    // Set the root directory when pivot root isn't enabled for jailed process.
    //
    // virtio-fs typically uses mount namespaces and pivot_root for file system isolation,
    // making the jailed process's root directory "/".
    //
    // However, Android's security model prevents crosvm from having the necessary SYS_ADMIN
    // capability for mount namespaces and pivot_root. This lack of isolation means that
    // root_dir defaults to the path provided via "--shared-dir", or a directory descriptor
    // provided via "--shared-dir-fd".
    root_dir: RootDir,
    allowlist: Option<Arc<RwLock<PathAllowlist>>>,
}

impl std::fmt::Debug for PassthroughFs {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.debug_struct("PassthroughFs")
            .field("tag", &self.tag)
            .field("next_inode", &self.next_inode)
            .field("next_handle", &self.next_handle)
            .field("proc", &self.proc)
            .field("writeback", &self.writeback)
            .field("zero_message_open", &self.zero_message_open)
            .field("zero_message_opendir", &self.zero_message_opendir)
            .field("cfg", &self.cfg)
            .field("policy", &self.policy)
            .finish()
    }
}

enum XattrTarget<'a> {
    Fd(RawDescriptor),
    Path(&'a CStr),
}

impl PassthroughFs {
    pub fn new(tag: &str, cfg: Config) -> io::Result<PassthroughFs> {
        // SAFETY: this doesn't modify any memory and we check the return value.
        let raw_descriptor = syscall!(unsafe {
            libc::openat64(
                libc::AT_FDCWD,
                PROC_CSTR.as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        })?;

        // SAFETY: safe because we just opened this descriptor.
        let proc = unsafe { File::from_raw_descriptor(raw_descriptor) };

        let expiring_casefold_lookup_caches = if cfg.ascii_casefold {
            Some(Mutex::new(ExpiringCasefoldLookupCaches::new(cfg.timeout)))
        } else {
            None
        };

        let policy = Policy::from_config(&cfg);

        #[allow(unused_mut)]
        let mut passthroughfs = PassthroughFs {
            process_lock: Mutex::new(()),
            tag: tag.to_string(),
            inodes: Mutex::new(MultikeyBTreeMap::new()),
            next_inode: AtomicU64::new(ROOT_ID + 1),

            handles: Mutex::new(BTreeMap::new()),
            next_handle: AtomicU64::new(1),

            proc,

            writeback: AtomicBool::new(false),
            zero_message_open: AtomicBool::new(false),
            zero_message_opendir: AtomicBool::new(false),

            #[cfg(feature = "arc_quota")]
            quota_tube: None,
            expiring_casefold_lookup_caches,
            #[cfg(feature = "fs_permission_translation")]
            permission_paths: RwLock::new(Vec::new()),
            #[cfg(feature = "arc_quota")]
            xattr_paths: RwLock::new(Vec::new()),
            cfg,
            policy,
            root_dir: RootDir::Path("/".to_string()),
            allowlist: None,
        };

        #[cfg(feature = "fs_runtime_ugid_map")]
        passthroughfs.set_permission_path();

        cros_tracing::trace_simple_print!(
            VirtioFs,
            "New PassthroughFS initialized: {:?}",
            passthroughfs
        );
        Ok(passthroughfs)
    }

    pub fn set_allowlist(&mut self, allowlist: Option<Arc<RwLock<PathAllowlist>>>) {
        self.allowlist = allowlist;
    }

    fn is_path_accessible(&self, path: &str) -> bool {
        self.allowlist
            .as_ref()
            .map(|al| al.read().unwrap().is_accessible(path))
            .unwrap_or(true)
    }

    /// Validates and resolves a write path component against the dynamic path allowlist.
    ///
    /// This function enforces security boundaries by performing the following checks:
    /// 1. Checks if the `name` component does not contain malicious patterns (e.g., `..` or `/`).
    /// 2. Converts the `name` from a `CStr` to a UTF-8 string slice, failing with `EILSEQ` if
    ///    invalid.
    /// 3. Checks if the allowlist authorizes write access for the resolved path.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if any validation or authorization check fails:
    /// * `EINVAL` - If `name` contains `..` or `/`.
    /// * `EILSEQ` - If `name` is not valid UTF-8.
    /// * `EACCES` - If the dynamic allowlist does not grant full write access to the resolved path.
    fn authorize_write_path(&self, parent_path: &str, name: &CStr) -> io::Result<String> {
        validate_path_component(name)?;
        let name_str = name
            .to_str()
            .map_err(|_| io::Error::from_raw_os_error(libc::EILSEQ))?;
        let path = if parent_path.is_empty() || parent_path == "/" {
            format!("/{name_str}")
        } else {
            format!("{parent_path}/{name_str}")
        };
        let is_writable = self
            .allowlist
            .as_ref()
            .map(|al| al.read().unwrap().is_writable(&path))
            .unwrap_or(true);
        if !is_writable {
            return Err(io::Error::from_raw_os_error(libc::EACCES));
        }
        Ok(path)
    }

    #[cfg(feature = "fs_runtime_ugid_map")]
    fn set_permission_path(&mut self) {
        if !self.cfg.ugid_map.is_empty() {
            let mut write_lock = self
                .permission_paths
                .write()
                .expect("Failed to acquire write lock on permission_paths");
            *write_lock = self.cfg.ugid_map.clone();
        }
    }

    pub fn set_root_dir(&mut self, shared_dir: String) -> io::Result<()> {
        let canonicalized_root = match std::fs::canonicalize(shared_dir) {
            Ok(path) => path,
            Err(e) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("Failed to canonicalize root_dir: {e}"),
                ));
            }
        };
        self.root_dir = RootDir::Path(canonicalized_root.to_string_lossy().to_string());
        Ok(())
    }

    pub fn set_root_dir_fd(&mut self, fd: SafeDescriptor) -> io::Result<()> {
        let st = stat(&fd)?;
        if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
            return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
        }
        self.root_dir = RootDir::Fd(fd);
        Ok(())
    }

    pub fn cfg(&self) -> &Config {
        &self.cfg
    }

    #[cfg(feature = "arc_quota")]
    pub(crate) fn set_quota_tube(&mut self, tube: Tube) {
        self.quota_tube = Some(Mutex::new(tube));
    }

    pub fn keep_rds(&self) -> Vec<RawDescriptor> {
        let mut keep_rds = vec![self.proc.as_raw_descriptor()];
        if let RootDir::Fd(ref fd) = self.root_dir {
            keep_rds.push(fd.as_raw_descriptor());
        }
        #[cfg(feature = "arc_quota")]
        if let Some(tube) = &self.quota_tube {
            keep_rds.push(tube.lock().as_raw_descriptor());
        }
        keep_rds
    }

    fn rewrite_xattr_name<'xattr>(&self, name: &'xattr CStr) -> Cow<'xattr, CStr> {
        if !self.cfg.rewrite_security_xattrs {
            return Cow::Borrowed(name);
        }

        // Does not include nul-terminator.
        let buf = name.to_bytes();
        if !buf.starts_with(SECURITY_XATTR) || buf == SELINUX_XATTR {
            return Cow::Borrowed(name);
        }

        let mut newname = USER_VIRTIOFS_XATTR.to_vec();
        newname.extend_from_slice(buf);

        // The unwrap is safe here because the prefix doesn't contain any interior nul-bytes and the
        // to_bytes() call above will not return a byte slice with any interior nul-bytes either.
        Cow::Owned(CString::new(newname).expect("Failed to re-write xattr name"))
    }

    fn find_inode(&self, inode: Inode) -> io::Result<Arc<InodeData>> {
        self.inodes.lock().get(&inode).cloned().ok_or_else(ebadf)
    }

    fn find_handle(&self, handle: Handle, inode: Inode) -> io::Result<Arc<HandleData>> {
        self.handles
            .lock()
            .get(&handle)
            .filter(|hd| hd.inode == inode)
            .cloned()
            .ok_or_else(ebadf)
    }

    fn open_fd(&self, fd: RawDescriptor, flags: i32) -> io::Result<File> {
        // This only reopens a file that already exists. With `O_CREAT` or `O_TMPFILE`, `openat64`
        // would read a `mode` argument that is not passed below, and `O_TMPFILE` on a directory
        // would create a new file in it.
        if flags & (libc::O_CREAT | O_TMPFILE_BIT) != 0 {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }

        let pathname = CString::new(format!("self/fd/{fd}"))
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

        // SAFETY: this doesn't modify any memory and we check the return value. We don't really
        // check `flags` because if the kernel can't handle poorly specified flags then we have
        // much bigger problems. Also, clear the `O_NOFOLLOW` flag if it is set since we need
        // to follow the `/proc/self/fd` symlink to get the file.
        let raw_descriptor = syscall!(unsafe {
            libc::openat64(
                self.proc.as_raw_descriptor(),
                pathname.as_ptr(),
                (flags | libc::O_CLOEXEC) & !(libc::O_NOFOLLOW | libc::O_DIRECT),
            )
        })?;

        // SAFETY: safe because we just opened this descriptor.
        Ok(unsafe { File::from_raw_descriptor(raw_descriptor) })
    }

    /// Modifies the provided open flags based on the writeback caching configuration.
    /// Return the updated open flags.
    fn update_open_flags(&self, mut flags: i32) -> i32 {
        // When writeback caching is enabled, the kernel may send read requests even if the
        // userspace program opened the file write-only. So we need to ensure that we have opened
        // the file for reading as well as writing.
        let writeback = self.writeback.load(Ordering::Relaxed);
        if writeback && flags & libc::O_ACCMODE == libc::O_WRONLY {
            flags &= !libc::O_ACCMODE;
            flags |= libc::O_RDWR;
        }

        // When writeback caching is enabled the kernel is responsible for handling `O_APPEND`.
        // However, this breaks atomicity as the file may have changed on disk, invalidating the
        // cached copy of the data in the kernel and the offset that the kernel thinks is the end of
        // the file. Just allow this for now as it is the user's responsibility to enable writeback
        // caching only for directories that are not shared. It also means that we need to clear the
        // `O_APPEND` flag.
        if writeback && flags & libc::O_APPEND != 0 {
            flags &= !libc::O_APPEND;
        }

        flags
    }

    /// Opens `inode` with `flags`. The returned `OpenedFile` records the flags that were used,
    /// which can differ from `flags` when writeback caching is enabled.
    fn open_inode(&self, inode: &InodeData, flags: i32) -> io::Result<OpenedFile> {
        self.policy.check_open_flags(flags)?;
        self.policy.check_inode_usable(inode.filetype)?;
        // handle writeback caching cases
        let flags = self.update_open_flags(flags);

        let file = self.open_fd(inode.as_raw_descriptor(), flags)?;
        Ok(OpenedFile::new(file, flags))
    }

    // Increases the inode refcount and returns the inode.
    fn increase_inode_refcount(&self, inode_data: &InodeData) -> Inode {
        // Matches with the release store in `forget`.
        inode_data.refcount.fetch_add(1, Ordering::Acquire);
        inode_data.inode
    }

    // Creates a new entry for `f` or increases the refcount of the existing entry for `f`.
    // The inodes mutex lock must not be already taken by the same thread otherwise this
    // will deadlock.
    fn add_entry(
        &self,
        f: File,
        #[cfg_attr(not(feature = "fs_permission_translation"), allow(unused_mut))]
        mut st: libc::stat64,
        open_flags: libc::c_int,
        path: String,
    ) -> Entry {
        #[cfg(feature = "arc_quota")]
        self.set_permission(&mut st, &path);
        #[cfg(feature = "fs_runtime_ugid_map")]
        self.set_ugid_permission(&mut st, &path);
        let mut inodes = self.inodes.lock();

        let altkey = InodeAltKey {
            ino: st.st_ino,
            dev: st.st_dev,
        };

        let inode = if let Some(data) = inodes.get_alt(&altkey) {
            self.increase_inode_refcount(data)
        } else {
            let inode = self.next_inode.fetch_add(1, Ordering::Relaxed);
            inodes.insert(
                inode,
                altkey,
                Arc::new(InodeData {
                    inode,
                    file: Mutex::new(OpenedFile::new(f, open_flags)),
                    refcount: AtomicU64::new(1),
                    filetype: st.st_mode.into(),
                    path,
                    unsafe_leak_fd: AtomicBool::new(false),
                }),
            );

            inode
        };

        Entry {
            inode,
            generation: 0,
            attr: st,
            // We use the same timeout for the attribute and the entry.
            attr_timeout: self.cfg.timeout,
            entry_timeout: self.cfg.timeout,
        }
    }

    /// Acquires lock of `expiring_casefold_lookup_caches` if `ascii_casefold` is enabled.
    fn lock_casefold_lookup_caches(&self) -> Option<MutexGuard<'_, ExpiringCasefoldLookupCaches>> {
        self.expiring_casefold_lookup_caches
            .as_ref()
            .map(|c| c.lock())
    }

    // Returns an actual case-sensitive file name that matches with the given `name`.
    // Returns `Ok(None)` if no file matches with the give `name`.
    // This function will panic if casefold is not enabled.
    fn get_case_unfolded_name(
        &self,
        parent: &InodeData,
        name: &[u8],
    ) -> io::Result<Option<CString>> {
        let mut caches = self
            .lock_casefold_lookup_caches()
            .expect("casefold must be enabled");
        let dir_cache = caches.get(parent.inode, || {
            let file = parent.file.lock();
            if (file.open_flags & libc::O_PATH) != 0 {
                let dir = {
                    let _creds = restore_default_creds()?;
                    self.open_fd(file.as_raw_descriptor(), libc::O_RDONLY | libc::O_DIRECTORY)?
                };
                drop(file);
                CasefoldCache::new(&dir)
            } else {
                CasefoldCache::new(&*file)
            }
        })?;
        Ok(dir_cache.lookup(name))
    }

    // Performs an ascii case insensitive lookup.
    fn ascii_casefold_lookup(&self, parent: &InodeData, name: &[u8]) -> io::Result<Entry> {
        match self.get_case_unfolded_name(parent, name)? {
            None => Err(io::Error::from_raw_os_error(libc::ENOENT)),
            Some(actual_name) => self.do_lookup(parent, &actual_name),
        }
    }

    #[cfg(test)]
    fn exists_in_casefold_cache(&self, parent: Inode, name: &CStr) -> bool {
        let mut cache = self
            .lock_casefold_lookup_caches()
            .expect("casefold must be enabled");
        cache.exists_in_cache(parent, name)
    }

    /// Opens `name` relative to `dir` using `openat2(2)` with `resolve` flags.
    ///
    /// When `!self.policy.require_openat2()` and the host kernel does not support `openat2`
    /// (`ENOSYS`, e.g. kernels older than 5.6), falls back to `openat64`.
    fn open_relative<D: AsRawDescriptor>(
        &self,
        dir: &D,
        name: &CStr,
        flags: libc::c_int,
        mode: Option<libc::mode_t>,
        resolve: u64,
    ) -> io::Result<File> {
        let mut how = open_how {
            flags: flags as u64,
            resolve,
            ..Default::default()
        };
        if let Some(m) = mode {
            how.mode = (m & 0o7777) as u64;
        }

        match openat2(dir, name, &how) {
            Ok(file) => Ok(file),
            Err(e) if e.errno() == libc::ENOSYS && !self.policy.require_openat2() => {
                // Fallback to openat64 if openat2 is not supported.
                let fd = if let Some(m) = mode {
                    // SAFETY: openat64 doesn't modify any memory and we check the return value.
                    syscall!(unsafe {
                        libc::openat64(dir.as_raw_descriptor(), name.as_ptr(), flags, m)
                    })
                } else {
                    // SAFETY: openat64 doesn't modify any memory and we check the return value.
                    syscall!(unsafe {
                        libc::openat64(dir.as_raw_descriptor(), name.as_ptr(), flags)
                    })
                }?;
                // SAFETY: safe because we own the fd.
                Ok(unsafe { File::from_raw_descriptor(fd) })
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Opens `name` in `parent` with `flags`, which contain `O_CREAT` but not `O_EXCL`, without
    /// opening anything but a regular file.
    ///
    /// A plain `O_CREAT` open opens whatever already has the name, and opening a FIFO or a socket
    /// has side effects. So the file is created with `O_EXCL`, and if the name exists it is
    /// opened with `open_existing_regular`.
    fn create_or_open_regular(
        &self,
        parent: &InodeData,
        name: &CStr,
        flags: libc::c_int,
        mode: libc::mode_t,
        resolve: u64,
    ) -> io::Result<(File, libc::stat64)> {
        create_or_open(
            || match self.open_relative(parent, name, flags | libc::O_EXCL, Some(mode), resolve) {
                Ok(file) => {
                    let st = stat(&file)?;
                    Ok(Some((file, st)))
                }
                Err(e) if e.raw_os_error() == Some(libc::EEXIST) => Ok(None),
                Err(e) => Err(e),
            },
            || self.open_existing_regular(parent, name, flags & !libc::O_CREAT, resolve),
        )
    }

    /// Opens `name` in `parent` with `flags` if it is a regular file. Returns `None` if there is
    /// no such name.
    ///
    /// The name is opened with `O_PATH`, which has no side effects, and that descriptor is
    /// reopened once its type is known. So the file that is checked is the file that is opened,
    /// even if the name is replaced in the meantime.
    fn open_existing_regular(
        &self,
        parent: &InodeData,
        name: &CStr,
        flags: libc::c_int,
        resolve: u64,
    ) -> io::Result<Option<(File, libc::stat64)>> {
        let path_file = match self.open_relative(
            parent,
            name,
            libc::O_PATH | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            None,
            resolve,
        ) {
            Ok(file) => file,
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => return Ok(None),
            Err(e) => return Err(e),
        };
        let st = stat(&path_file)?;
        match st.st_mode & libc::S_IFMT {
            libc::S_IFLNK => return Err(io::Error::from_raw_os_error(libc::ELOOP)),
            libc::S_IFDIR => return Err(io::Error::from_raw_os_error(libc::EISDIR)),
            _ => self.policy.check_inode_usable(st.st_mode.into())?,
        }
        let file = self.open_fd(path_file.as_raw_descriptor(), flags)?;
        let st = stat(&file)?;
        Ok(Some((file, st)))
    }

    fn do_lookup(&self, parent: &InodeData, name: &CStr) -> io::Result<Entry> {
        let path_flags = libc::O_PATH | libc::O_CLOEXEC | libc::O_NOFOLLOW;
        let path_file = self.open_relative(
            parent,
            name,
            path_flags,
            None,
            RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_SYMLINKS,
        )?;

        #[allow(unused_mut)]
        let mut st = stat(&path_file)?;

        let altkey = InodeAltKey {
            ino: st.st_ino,
            dev: st.st_dev,
        };

        let path = format!(
            "{}/{}",
            parent.path.clone(),
            name.to_str().unwrap_or("<non UTF-8 str>")
        );

        // Check if we already have an entry before opening a new file.
        if let Some(data) = self.inodes.lock().get_alt(&altkey) {
            // Return the same inode with the reference counter increased.
            #[cfg(feature = "arc_quota")]
            self.set_permission(&mut st, &path);
            #[cfg(feature = "fs_runtime_ugid_map")]
            self.set_ugid_permission(&mut st, &path);
            return Ok(Entry {
                inode: self.increase_inode_refcount(data),
                generation: 0,
                attr: st,
                // We use the same timeout for the attribute and the entry.
                attr_timeout: self.cfg.timeout,
                entry_timeout: self.cfg.timeout,
            });
        }

        // Keep the O_PATH descriptor when zero-message open(dir) is disabled so cached inodes do
        // not hold live open descriptors on the underlying filesystem (e.g. Android MediaProvider
        // FUSE).
        let filetype = FileType::from(st.st_mode);
        let needs_open_fd = match filetype {
            FileType::Regular => self.zero_message_open.load(Ordering::Relaxed),
            FileType::Directory => self.zero_message_opendir.load(Ordering::Relaxed),
            FileType::Other => false,
        };
        if !needs_open_fd {
            return Ok(self.add_entry(path_file, st, path_flags, path));
        }

        // Now we need to get a file descriptor that can be used for operations
        // that don't support O_PATH. We try to open it with O_RDONLY or O_DIRECTORY
        // first.
        let mut flags = libc::O_RDONLY | libc::O_CLOEXEC;
        if matches!(filetype, FileType::Directory) {
            flags |= libc::O_DIRECTORY;
        }

        // We use /proc/self/fd/{path_fd} to open the file again with full permissions.
        // This is safe because we resolved the path securely above.
        let pathname = CString::new(format!("self/fd/{}", path_file.as_raw_descriptor()))
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

        // SAFETY: this doesn't modify any memory and we check the return value.
        let fd = match syscall!(unsafe {
            libc::openat64(self.proc.as_raw_descriptor(), pathname.as_ptr(), flags)
        }) {
            Ok(fd) => fd,
            Err(e) if e.errno() == libc::EACCES => {
                // Fall back to O_PATH if we can't read it.
                return Ok(self.add_entry(path_file, st, path_flags, path));
            }
            Err(e) => return Err(e.into()),
        };

        // SAFETY: safe because we own the fd.
        let f = unsafe { File::from_raw_descriptor(fd) };
        flags |= libc::O_NOFOLLOW;
        Ok(self.add_entry(f, st, flags, path))
    }

    fn get_cache_open_options(&self, flags: u32) -> OpenOptions {
        let mut opts = OpenOptions::empty();
        match self.cfg.cache_policy {
            // We only set the direct I/O option on files.
            CachePolicy::Never => opts.set(
                OpenOptions::DIRECT_IO,
                flags & (libc::O_DIRECTORY as u32) == 0,
            ),
            CachePolicy::Always => {
                opts |= if flags & (libc::O_DIRECTORY as u32) == 0 {
                    OpenOptions::KEEP_CACHE
                } else {
                    OpenOptions::CACHE_DIR
                }
            }
            _ => {}
        };
        opts
    }

    // Performs lookup using original name first, if it fails and ascii_casefold is enabled,
    // it tries to unfold the name and do lookup again.
    fn do_lookup_with_casefold_fallback(
        &self,
        parent: &InodeData,
        name: &CStr,
    ) -> io::Result<Entry> {
        let mut res = self.do_lookup(parent, name);
        // If `ascii_casefold` is enabled, fallback to `ascii_casefold_lookup()`.
        if res.is_err() && self.cfg.ascii_casefold {
            res = self.ascii_casefold_lookup(parent, name.to_bytes());
        }
        res
    }

    fn add_handle(&self, inode: Inode, file: OpenedFile) -> (Option<Handle>, OpenOptions) {
        let opts = self.get_cache_open_options(file.open_flags as u32);

        let handle = self.next_handle.fetch_add(1, Ordering::Relaxed);
        let data = HandleData {
            inode,
            file: Mutex::new(file),
            unsafe_leak_fd: AtomicBool::new(false),
        };

        self.handles.lock().insert(handle, Arc::new(data));

        (Some(handle), opts)
    }

    fn do_open(&self, inode: Inode, flags: u32) -> io::Result<(Option<Handle>, OpenOptions)> {
        let inode_data = self.find_inode(inode)?;

        let file = self.open_inode(&inode_data, flags as i32)?;
        Ok(self.add_handle(inode, file))
    }

    fn do_release(&self, inode: Inode, handle: Handle) -> io::Result<()> {
        let mut handles = self.handles.lock();

        if let btree_map::Entry::Occupied(e) = handles.entry(handle) {
            if e.get().inode == inode {
                // We don't need to close the file here because that will happen automatically when
                // the last `Arc` is dropped.
                e.remove();
                return Ok(());
            }
        }

        Err(ebadf())
    }

    fn do_getattr(&self, inode: &InodeData) -> io::Result<(libc::stat64, Duration)> {
        #[allow(unused_mut)]
        let mut st = stat(inode)?;

        #[cfg(feature = "arc_quota")]
        self.set_permission(&mut st, &inode.path);
        #[cfg(feature = "fs_runtime_ugid_map")]
        self.set_ugid_permission(&mut st, &inode.path);
        Ok((st, self.cfg.timeout))
    }

    fn do_unlink(&self, parent: &InodeData, name: &CStr, flags: libc::c_int) -> io::Result<()> {
        if name.to_bytes().contains(&b'/') {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        // SAFETY: this doesn't modify any memory and we check the return value.
        syscall!(unsafe { libc::unlinkat(parent.as_raw_descriptor(), name.as_ptr(), flags) })?;
        Ok(())
    }

    fn do_fsync<F: AsRawDescriptor>(&self, file: &F, datasync: bool) -> io::Result<()> {
        // SAFETY: this doesn't modify any memory and we check the return value.
        syscall!(unsafe {
            if datasync {
                libc::fdatasync(file.as_raw_descriptor())
            } else {
                libc::fsync(file.as_raw_descriptor())
            }
        })?;

        Ok(())
    }

    // Changes the CWD to `self.proc`, runs `f`, and then changes the CWD back to the root
    // directory. This effectively emulates an *at syscall starting at /proc, which is useful when
    // there is no *at syscall available.
    //
    // Callers holding a non-root `InodeData::file` lock must resolve `root` via
    // `find_inode(ROOT_ID)` before acquiring `inode.file` to preserve lock ordering
    // (`inodes` -> `caches` -> `non_root.file` -> `process_lock` -> `root.file`). `ROOT_ID` is
    // opened without `O_PATH`, so callers never invoke this while holding `root.file`.
    //
    // NOTE: this method acquires a `self`-wide lock. If any locks are acquired in `f`, care must
    // be taken to avoid the risk of deadlocks.
    fn with_proc_chdir<F, T>(&self, root: &InodeData, f: F) -> io::Result<T>
    where
        F: FnOnce() -> io::Result<T>,
    {
        // Acquire a lock for `fchdir`.
        let _proc_lock = self.process_lock.lock();
        // SAFETY: this doesn't modify any memory and we check the return value.
        syscall!(unsafe { libc::fchdir(self.proc.as_raw_descriptor()) })?;

        let res = f();

        // SAFETY: this doesn't modify any memory and we check the return value.
        if let Err(e) = syscall!(unsafe { libc::fchdir(root.as_raw_descriptor()) }) {
            error!("failed to fchdir back to root directory: {e}");
        }

        res
    }

    /// Runs an xattr syscall against `inode`.
    ///
    /// For non-`O_PATH` inodes, calls `f` with `XattrTarget::Fd` directly under `inode.file`
    /// without touching `self.inodes` or `process_lock`. For `O_PATH` inodes, where `f*xattr`
    /// fails with `EBADF`, resolves `ROOT_ID` before re-locking `inode.file` to preserve lock
    /// ordering (`inodes` -> `caches` -> `non_root.file` -> `process_lock` -> `root.file`) and
    /// calls `f` with `XattrTarget::Path` inside `with_proc_chdir`.
    fn with_xattr_target<T, F>(&self, inode: &InodeData, f: F) -> io::Result<T>
    where
        F: FnOnce(XattrTarget<'_>) -> io::Result<T>,
    {
        let file = inode.file.lock();
        if (file.open_flags & libc::O_PATH) == 0 {
            return f(XattrTarget::Fd(file.as_raw_descriptor()));
        }
        drop(file);

        // TODO: On Linux >= 6.13, use *xattrat(fd, "", AT_EMPTY_PATH, ...) with a cached ENOSYS
        // fallback (and matching seccomp policy updates) to avoid ROOT_ID lookup, process_lock,
        // and fchdir().
        let root = self.find_inode(ROOT_ID)?;
        if std::ptr::eq(inode, root.as_ref()) {
            return Err(ebadf());
        }

        let file = inode.file.lock();
        if (file.open_flags & libc::O_PATH) == 0 {
            return f(XattrTarget::Fd(file.as_raw_descriptor()));
        }

        let path = CString::new(format!("self/fd/{}", file.as_raw_descriptor()))
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        self.with_proc_chdir(&root, || f(XattrTarget::Path(&path)))
    }

    fn do_getxattr(&self, inode: &InodeData, name: &CStr, value: &mut [u8]) -> io::Result<usize> {
        let res = self.with_xattr_target(inode, |target| {
            let res = match target {
                XattrTarget::Fd(fd) => {
                    // SAFETY: this will only write to `value` and we check the return value.
                    unsafe {
                        libc::fgetxattr(
                            fd,
                            name.as_ptr(),
                            value.as_mut_ptr() as *mut libc::c_void,
                            value.len() as libc::size_t,
                        )
                    }
                }
                XattrTarget::Path(path) => {
                    // SAFETY: this will only write to `value` and we check the return value.
                    unsafe {
                        libc::getxattr(
                            path.as_ptr(),
                            name.as_ptr(),
                            value.as_mut_ptr() as *mut libc::c_void,
                            value.len() as libc::size_t,
                        )
                    }
                }
            };
            Ok(syscall!(res)?)
        })?;
        Ok(res as usize)
    }

    /// Ensures `file` (belonging to `inode`) has at least the access mode `required` (`O_RDONLY`,
    /// `O_WRONLY`, or `O_RDWR`) for zero-message I/O operations.
    ///
    /// If `file` is an `O_PATH` descriptor (for example, from an `EACCES` fallback in `do_lookup`
    /// before a subsequent `chmod`), reopens it only when `inode` is a regular file so a guest
    /// cannot open a FIFO or other special file through zero-message I/O.
    fn upgrade_inode_file(
        &self,
        inode: &InodeData,
        file: &mut OpenedFile,
        required: libc::c_int,
    ) -> io::Result<()> {
        let mut open_flags = file.open_flags;
        if (open_flags & libc::O_PATH) != 0 {
            if inode.filetype != FileType::Regular {
                return Err(ebadf());
            }
            if !matches!(required, libc::O_RDONLY | libc::O_WRONLY | libc::O_RDWR) {
                return Err(io::Error::from_raw_os_error(libc::EINVAL));
            }
            open_flags &= !(libc::O_ACCMODE | libc::O_PATH);
            open_flags |= required;
            let newfile = self.open_fd(file.as_raw_descriptor(), required)?;
            *file = OpenedFile::new(newfile, open_flags);
            return Ok(());
        }

        match (required, open_flags & libc::O_ACCMODE) {
            (libc::O_RDONLY, libc::O_RDONLY | libc::O_RDWR)
            | (libc::O_WRONLY, libc::O_WRONLY | libc::O_RDWR)
            | (libc::O_RDWR, libc::O_RDWR) => Ok(()),
            (libc::O_RDONLY, libc::O_WRONLY)
            | (libc::O_WRONLY, libc::O_RDONLY)
            | (libc::O_RDWR, libc::O_RDONLY | libc::O_WRONLY) => {
                open_flags &= !libc::O_ACCMODE;
                open_flags |= libc::O_RDWR;
                let newfile = self.open_fd(file.as_raw_descriptor(), libc::O_RDWR)?;
                *file = OpenedFile::new(newfile, open_flags);
                Ok(())
            }
            _ => Err(io::Error::from_raw_os_error(libc::EINVAL)),
        }
    }

    fn find_ioctl_descriptor(
        &self,
        inode: Inode,
        handle: Handle,
    ) -> io::Result<Arc<dyn AsRawDescriptor>> {
        let zmo_file = self.zero_message_open.load(Ordering::Relaxed);
        let zmo_dir = self.zero_message_opendir.load(Ordering::Relaxed);
        if !zmo_file && !zmo_dir {
            return Ok(self.find_handle(handle, inode)?);
        }
        if zmo_file && zmo_dir {
            return Ok(self.find_inode(inode)?);
        }
        let inode_data = self.find_inode(inode)?;
        let zero_message = match inode_data.filetype {
            FileType::Directory => zmo_dir,
            _ => zmo_file,
        };
        if zero_message {
            Ok(inode_data)
        } else {
            Ok(self.find_handle(handle, inode)?)
        }
    }

    fn get_encryption_policy_ex<R: io::Read>(
        &self,
        inode: Inode,
        handle: Handle,
        mut r: R,
    ) -> io::Result<IoctlReply> {
        let data = self.find_ioctl_descriptor(inode, handle)?;

        // SAFETY: this struct only has integer fields and any value is valid.
        let mut arg = unsafe { MaybeUninit::<fscrypt_get_policy_ex_arg>::zeroed().assume_init() };
        r.read_exact(arg.policy_size.as_mut_bytes())?;

        let policy_size = cmp::min(arg.policy_size, size_of::<fscrypt_policy>() as u64);
        arg.policy_size = policy_size;

        let res =
            // SAFETY: the kernel will only write to `arg` and we check the return value.
            unsafe { ioctl_with_mut_ptr(&*data, FS_IOC_GET_ENCRYPTION_POLICY_EX, &mut arg) };
        if res < 0 {
            Ok(IoctlReply::Done(Err(io::Error::last_os_error())))
        } else {
            let len = size_of::<u64>() + arg.policy_size as usize;
            Ok(IoctlReply::Done(Ok(<&[u8]>::from(&arg)[..len].to_vec())))
        }
    }

    fn get_fsxattr(&self, inode: Inode, handle: Handle) -> io::Result<IoctlReply> {
        let data = self.find_ioctl_descriptor(inode, handle)?;

        let mut buf = MaybeUninit::<fsxattr>::zeroed();

        // SAFETY: the kernel will only write to `buf` and we check the return value.
        let res = unsafe { ioctl_with_mut_ptr(&*data, FS_IOC_FSGETXATTR, buf.as_mut_ptr()) };
        if res < 0 {
            Ok(IoctlReply::Done(Err(io::Error::last_os_error())))
        } else {
            // SAFETY: the kernel guarantees that the policy is now initialized.
            let xattr = unsafe { buf.assume_init() };
            Ok(IoctlReply::Done(Ok(xattr.as_bytes().to_vec())))
        }
    }

    #[cfg(feature = "arc_quota")]
    fn send_quota_request(tube: &Mutex<Tube>, req: &FsQuotaRequest) -> io::Result<()> {
        let tube = tube.lock();
        tube.send(req).map_err(|e| {
            error!("failed to send FsQuotaRequest to quota proxy: {e}");
            io::Error::from_raw_os_error(libc::EIO)
        })?;
        match tube.recv::<FsQuotaResponse>() {
            Ok(FsQuotaResponse::Ok) => Ok(()),
            Ok(FsQuotaResponse::Err(errno)) => Err(io::Error::from_raw_os_error(errno)),
            Err(e) => {
                error!("failed to receive FsQuotaResponse from quota proxy: {e}");
                Err(io::Error::from_raw_os_error(libc::EIO))
            }
        }
    }

    #[cfg(feature = "arc_quota")]
    fn set_project_id(&self, data: &dyn AsRawDescriptor, project_id: u32) -> io::Result<()> {
        let Some(tube) = self.quota_tube.as_ref() else {
            return Ok(());
        };
        if !is_android_project_id(project_id) {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        let file = SafeDescriptor::try_from(data)?;
        Self::send_quota_request(tube, &FsQuotaRequest::SetProjectId { file, project_id })
    }

    #[cfg(feature = "arc_quota")]
    fn set_project_inheritance_flag(
        &self,
        data: &dyn AsRawDescriptor,
        enable: bool,
    ) -> io::Result<()> {
        let Some(tube) = self.quota_tube.as_ref() else {
            return Ok(());
        };
        let file = SafeDescriptor::try_from(data)?;
        Self::send_quota_request(
            tube,
            &FsQuotaRequest::SetProjectInheritanceFlag { file, enable },
        )
    }

    fn set_fsxattr<R: io::Read>(
        &self,
        #[cfg_attr(not(feature = "arc_quota"), allow(unused_variables))] ctx: Context,
        inode: Inode,
        handle: Handle,
        mut r: R,
    ) -> io::Result<IoctlReply> {
        let data = self.find_ioctl_descriptor(inode, handle)?;

        let mut in_attr = fsxattr::new_zeroed();
        r.read_exact(in_attr.as_mut_bytes())?;

        #[cfg(feature = "arc_quota")]
        let st = stat(&*data)?;

        #[cfg(feature = "arc_quota")]
        let ctx_uid = self.lookup_host_uid(&ctx, inode);

        // Changing quota project ID requires CAP_FOWNER or being file owner.
        // Here we use privileged_quota_uids because we cannot perform a CAP_FOWNER check.
        #[cfg(feature = "arc_quota")]
        if ctx_uid == st.st_uid || self.cfg.privileged_quota_uids.contains(&ctx_uid) {
            // Get the current fsxattr.
            let mut buf = MaybeUninit::<fsxattr>::zeroed();
            // SAFETY: the kernel will only write to `buf` and we check the return value.
            let res = unsafe { ioctl_with_mut_ptr(&*data, FS_IOC_FSGETXATTR, buf.as_mut_ptr()) };
            if res < 0 {
                return Ok(IoctlReply::Done(Err(io::Error::last_os_error())));
            }
            // SAFETY: the kernel guarantees that the policy is now initialized.
            let current_attr = unsafe { buf.assume_init() };

            // Project ID cannot be changed inside a user namespace.
            // Use Spaced to avoid this restriction.
            if current_attr.fsx_projid != in_attr.fsx_projid {
                if let Err(e) = self.set_project_id(&*data, in_attr.fsx_projid) {
                    return Ok(IoctlReply::Done(Err(e)));
                }
            }
        }

        //  SAFETY: this doesn't modify any memory and we check the return value.
        let res = unsafe { ioctl_with_ptr(&*data, FS_IOC_FSSETXATTR, &in_attr) };
        if res < 0 {
            Ok(IoctlReply::Done(Err(io::Error::last_os_error())))
        } else {
            Ok(IoctlReply::Done(Ok(Vec::new())))
        }
    }

    fn get_flags(&self, inode: Inode, handle: Handle) -> io::Result<IoctlReply> {
        let data = self.find_ioctl_descriptor(inode, handle)?;

        // The ioctl encoding is a long but the parameter is actually an int.
        let mut flags: c_int = 0;

        // SAFETY: the kernel will only write to `flags` and we check the return value.
        let res = unsafe { ioctl_with_mut_ptr(&*data, FS_IOC_GETFLAGS, &mut flags) };
        if res < 0 {
            Ok(IoctlReply::Done(Err(io::Error::last_os_error())))
        } else {
            Ok(IoctlReply::Done(Ok(flags.to_ne_bytes().to_vec())))
        }
    }

    fn set_flags<R: io::Read>(
        &self,
        #[cfg_attr(not(feature = "arc_quota"), allow(unused_variables))] ctx: Context,
        inode: Inode,
        handle: Handle,
        mut r: R,
    ) -> io::Result<IoctlReply> {
        let data = self.find_ioctl_descriptor(inode, handle)?;

        // The ioctl encoding is a long but the parameter is actually an int.
        let mut in_flags: c_int = 0;
        r.read_exact(in_flags.as_mut_bytes())?;

        #[cfg(feature = "arc_quota")]
        let st = stat(&*data)?;

        #[cfg(feature = "arc_quota")]
        let ctx_uid = self.lookup_host_uid(&ctx, inode);

        // Only privleged uid can perform FS_IOC_SETFLAGS through cryptohome.
        #[cfg(feature = "arc_quota")]
        if ctx_uid == st.st_uid || self.cfg.privileged_quota_uids.contains(&ctx_uid) {
            // Get the current flag.
            let mut buf = MaybeUninit::<c_int>::zeroed();
            // SAFETY: the kernel will only write to `buf` and we check the return value.
            let res = unsafe { ioctl_with_mut_ptr(&*data, FS_IOC_GETFLAGS, buf.as_mut_ptr()) };
            if res < 0 {
                return Ok(IoctlReply::Done(Err(io::Error::last_os_error())));
            }
            // SAFETY: the kernel guarantees that the policy is now initialized.
            let current_flags = unsafe { buf.assume_init() };

            // Project inheritance flag cannot be changed inside a user namespace.
            // Use Spaced to avoid this restriction.
            if (in_flags & FS_PROJINHERIT_FL) != (current_flags & FS_PROJINHERIT_FL) {
                // If the input flags contain FS_PROJINHERIT_FL, then it is a set. Otherwise it is
                // a reset.
                let enable = (in_flags & FS_PROJINHERIT_FL) == FS_PROJINHERIT_FL;
                if let Err(e) = self.set_project_inheritance_flag(&*data, enable) {
                    return Ok(IoctlReply::Done(Err(e)));
                }
            }
        }

        // SAFETY: this doesn't modify any memory and we check the return value.
        let res = unsafe { ioctl_with_ptr(&*data, FS_IOC_SETFLAGS, &in_flags) };
        if res < 0 {
            Ok(IoctlReply::Done(Err(io::Error::last_os_error())))
        } else {
            Ok(IoctlReply::Done(Ok(Vec::new())))
        }
    }

    fn enable_verity<R: io::Read>(
        &self,
        inode: Inode,
        handle: Handle,
        mut r: R,
    ) -> io::Result<IoctlReply> {
        let inode_data = self.find_inode(inode)?;

        // These match the return codes from `fsverity_ioctl_enable` in the kernel.
        match inode_data.filetype {
            FileType::Regular => {}
            FileType::Directory => return Err(io::Error::from_raw_os_error(libc::EISDIR)),
            FileType::Other => return Err(io::Error::from_raw_os_error(libc::EINVAL)),
        }

        let zero_message_open = self.zero_message_open.load(Ordering::Relaxed);
        {
            // We cannot enable verity while holding a writable fd so get a new one, if necessary.
            // O_PATH descriptors are never writable; only reopen them as O_RDONLY when
            // zero_message_open is enabled (since FS_IOC_ENABLE_VERITY will run on `inode_data`).
            let mut file = inode_data.file.lock();
            let mut flags = file.open_flags;
            if (flags & libc::O_PATH) != 0 {
                if zero_message_open {
                    flags &= !(libc::O_ACCMODE | libc::O_PATH);
                    flags |= libc::O_RDONLY;

                    let newfile = self.open_fd(file.as_raw_descriptor(), libc::O_RDONLY)?;
                    *file = OpenedFile::new(newfile, flags);
                }
            } else {
                match flags & libc::O_ACCMODE {
                    libc::O_WRONLY | libc::O_RDWR => {
                        flags &= !libc::O_ACCMODE;
                        flags |= libc::O_RDONLY;

                        // We need to get a read-only handle for this file.
                        let newfile = self.open_fd(file.as_raw_descriptor(), libc::O_RDONLY)?;
                        *file = OpenedFile::new(newfile, flags);
                    }
                    libc::O_RDONLY => {}
                    _ => return Err(io::Error::from_raw_os_error(libc::EINVAL)),
                }
            }
        }

        let data: Arc<dyn AsRawDescriptor> = if zero_message_open {
            inode_data
        } else {
            let data = self.find_handle(handle, inode)?;

            {
                // We can't enable verity while holding a writable fd. We don't know whether the
                // file was opened for writing so check it here. We don't expect
                // this to be a frequent operation so the extra latency should be
                // fine.
                let mut file = data.file.lock();
                let flags = FileFlags::from_file(&*file).map_err(io::Error::from)?;
                match flags {
                    FileFlags::ReadWrite | FileFlags::Write => {
                        // We need to get a read-only handle for this file.
                        *file = OpenedFile::new(
                            self.open_fd(file.as_raw_descriptor(), libc::O_RDONLY)?,
                            libc::O_RDONLY,
                        );
                    }
                    FileFlags::Read => {}
                }
            }

            data
        };

        let mut arg = fsverity_enable_arg::new_zeroed();
        r.read_exact(arg.as_mut_bytes())?;

        let mut salt;
        if arg.salt_size > 0 {
            if arg.salt_size > self.max_buffer_size() {
                return Ok(IoctlReply::Done(Err(io::Error::from_raw_os_error(
                    libc::ENOMEM,
                ))));
            }
            salt = vec![0; arg.salt_size as usize];
            r.read_exact(&mut salt)?;
            arg.salt_ptr = salt.as_ptr() as usize as u64;
        } else {
            arg.salt_ptr = 0;
        }

        let mut sig;
        if arg.sig_size > 0 {
            if arg.sig_size > self.max_buffer_size() {
                return Ok(IoctlReply::Done(Err(io::Error::from_raw_os_error(
                    libc::ENOMEM,
                ))));
            }
            sig = vec![0; arg.sig_size as usize];
            r.read_exact(&mut sig)?;
            arg.sig_ptr = sig.as_ptr() as usize as u64;
        } else {
            arg.sig_ptr = 0;
        }

        // SAFETY: this doesn't modify any memory and we check the return value.
        let res = unsafe { ioctl_with_ptr(&*data, FS_IOC_ENABLE_VERITY, &arg) };
        if res < 0 {
            Ok(IoctlReply::Done(Err(io::Error::last_os_error())))
        } else {
            Ok(IoctlReply::Done(Ok(Vec::new())))
        }
    }

    fn measure_verity<R: io::Read>(
        &self,
        inode: Inode,
        handle: Handle,
        mut r: R,
        out_size: u32,
    ) -> io::Result<IoctlReply> {
        let data = self.find_ioctl_descriptor(inode, handle)?;

        let mut digest = fsverity_digest::new_zeroed();
        r.read_exact(digest.as_mut_bytes())?;

        // Taken from fs/verity/fsverity_private.h.
        const FS_VERITY_MAX_DIGEST_SIZE: u16 = 64;

        // This digest size is what the fsverity command line utility uses.
        const DIGEST_SIZE: u16 = FS_VERITY_MAX_DIGEST_SIZE * 2 + 1;
        const BUFLEN: usize = size_of::<fsverity_digest>() + DIGEST_SIZE as usize;
        const ROUNDED_LEN: usize = BUFLEN.div_ceil(size_of::<fsverity_digest>());

        // Make sure we get a properly aligned allocation.
        let mut buf = [MaybeUninit::<fsverity_digest>::uninit(); ROUNDED_LEN];

        // SAFETY: we are only writing data and not reading uninitialized memory.
        unsafe {
            // TODO: Replace with `MaybeUninit::slice_as_mut_ptr` once it is stabilized.
            addr_of_mut!((*(buf.as_mut_ptr() as *mut fsverity_digest)).digest_size)
                .write(DIGEST_SIZE)
        };

        // SAFETY: this will only modify `buf` and we check the return value.
        let res = unsafe { ioctl_with_mut_ptr(&*data, FS_IOC_MEASURE_VERITY, buf.as_mut_ptr()) };
        if res < 0 {
            Ok(IoctlReply::Done(Err(io::Error::last_os_error())))
        } else {
            let digest_size =
                // SAFETY: this value was initialized by us already and then overwritten by the kernel.
                // TODO: Replace with `MaybeUninit::slice_as_ptr` once it is stabilized.
                unsafe { addr_of!((*(buf.as_ptr() as *const fsverity_digest)).digest_size).read() };
            let outlen = size_of::<fsverity_digest>() as u32 + u32::from(digest_size);

            // The kernel guarantees this but it doesn't hurt to be paranoid.
            debug_assert!(outlen <= (ROUNDED_LEN * size_of::<fsverity_digest>()) as u32);
            if digest.digest_size < digest_size || out_size < outlen {
                return Ok(IoctlReply::Done(Err(io::Error::from_raw_os_error(
                    libc::EOVERFLOW,
                ))));
            }

            let buf: [MaybeUninit<u8>; ROUNDED_LEN * size_of::<fsverity_digest>()] =
                // SAFETY: any bit pattern is valid for `MaybeUninit<u8>` and `fsverity_digest`
                // doesn't contain any references.
                unsafe { mem::transmute(buf) };

            let buf =
                // SAFETY: Casting to `*const [u8]` is safe because the kernel guarantees that the
                // first `outlen` bytes of `buf` are initialized and `MaybeUninit<u8>` is guaranteed
                // to have the same layout as `u8`.
                // TODO: Replace with `MaybeUninit::slice_assume_init_ref` once it is stabilized.
                unsafe { &*(&buf[..outlen as usize] as *const [MaybeUninit<u8>] as *const [u8]) };
            Ok(IoctlReply::Done(Ok(buf.to_vec())))
        }
    }
}

#[cfg(feature = "fs_runtime_ugid_map")]
impl PassthroughFs {
    fn find_and_set_ugid_permission(
        &self,
        st: &mut libc::stat64,
        path: &str,
        is_root_path: bool,
    ) -> bool {
        for perm_data in self
            .permission_paths
            .read()
            .expect("acquire permission_paths read lock")
            .iter()
        {
            if (is_root_path && perm_data.perm_path == "/")
                || (!is_root_path
                    && perm_data.perm_path != "/"
                    && perm_data.need_set_permission(path))
            {
                self.set_permission_from_data(st, perm_data);
                return true;
            }
        }
        false
    }

    fn set_permission_from_data(&self, st: &mut libc::stat64, perm_data: &PermissionData) {
        st.st_uid = perm_data.guest_uid;
        st.st_gid = perm_data.guest_gid;
        st.st_mode = (st.st_mode & libc::S_IFMT) | (0o777 & !perm_data.umask);
    }

    /// Set permission according to path
    fn set_ugid_permission(&self, st: &mut libc::stat64, path: &str) {
        let is_root_path = path.is_empty();

        if self.find_and_set_ugid_permission(st, path, is_root_path) {
            return;
        }

        if let Some(perm_data) = self
            .permission_paths
            .read()
            .expect("acquire permission_paths read lock")
            .iter()
            .find(|pd| pd.perm_path == "/")
        {
            self.set_permission_from_data(st, perm_data);
        }
    }

    /// Set host uid/gid to configured value according to path
    fn change_ugid_creds(&self, ctx: &Context, parent_data: &InodeData, name: &CStr) -> (u32, u32) {
        let path = format!(
            "{}/{}",
            parent_data.path.clone(),
            name.to_str().unwrap_or("<non UTF-8 str>")
        );

        self.change_ugid_creds_for_path(ctx, &path)
    }

    /// Set host uid/gid to configured value according to path
    fn change_ugid_creds_for_path(&self, ctx: &Context, path: &str) -> (u32, u32) {
        let is_root_path = path.is_empty();

        if let Some(creds) = self.find_ugid_creds_for_path(path, is_root_path) {
            return creds;
        }

        if let Some(perm_data) = self
            .permission_paths
            .read()
            .expect("acquire permission_paths read lock")
            .iter()
            .find(|pd| pd.perm_path == "/")
        {
            return (perm_data.host_uid, perm_data.host_gid);
        }

        (ctx.uid, ctx.gid)
    }

    fn find_ugid_creds_for_path(&self, path: &str, is_root_path: bool) -> Option<(u32, u32)> {
        for perm_data in self
            .permission_paths
            .read()
            .expect("acquire permission_paths read lock")
            .iter()
        {
            if (is_root_path && perm_data.perm_path == "/")
                || (!is_root_path
                    && perm_data.perm_path != "/"
                    && perm_data.need_set_permission(path))
            {
                return Some((perm_data.host_uid, perm_data.host_gid));
            }
        }
        None
    }
}

#[cfg(feature = "arc_quota")]
impl PassthroughFs {
    /// Convert u8 slice to string
    fn string_from_u8_slice(&self, buf: &[u8]) -> io::Result<String> {
        match CStr::from_bytes_until_nul(buf).map(|s| s.to_string_lossy().to_string()) {
            Ok(s) => Ok(s),
            Err(e) => {
                error!("fail to convert u8 slice to string: {}", e);
                Err(io::Error::from_raw_os_error(libc::EINVAL))
            }
        }
    }

    /// Set permission according to path
    fn set_permission(&self, st: &mut libc::stat64, path: &str) {
        for perm_data in self
            .permission_paths
            .read()
            .expect("acquire permission_paths read lock")
            .iter()
        {
            if perm_data.need_set_permission(path) {
                st.st_uid = perm_data.guest_uid;
                st.st_gid = perm_data.guest_gid;
                st.st_mode = (st.st_mode & libc::S_IFMT) | (0o777 & !perm_data.umask);
            }
        }
    }

    /// Set host uid/gid to configured value according to path
    fn change_creds(&self, ctx: &Context, parent_data: &InodeData, name: &CStr) -> (u32, u32) {
        let path = format!(
            "{}/{}",
            parent_data.path.clone(),
            name.to_str().unwrap_or("<non UTF-8 str>")
        );

        self.change_creds_for_path(ctx, &path)
    }

    /// Set host uid/gid to configured value according to path
    fn change_creds_for_path(&self, ctx: &Context, path: &str) -> (u32, u32) {
        for perm_data in self
            .permission_paths
            .read()
            .expect("acquire permission_paths read lock")
            .iter()
        {
            if perm_data.need_set_permission(path) {
                return (perm_data.host_uid, perm_data.host_gid);
            }
        }

        (ctx.uid, ctx.gid)
    }

    fn read_permission_data<R: io::Read>(&self, mut r: R) -> io::Result<PermissionData> {
        let mut fs_permission_data = FsPermissionDataBuffer::new_zeroed();
        r.read_exact(fs_permission_data.as_mut_bytes())?;

        let perm_path = self.string_from_u8_slice(&fs_permission_data.perm_path)?;
        if !perm_path.starts_with('/') {
            error!("FS_IOC_SETPERMISSION: perm path must start with '/'");
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        Ok(PermissionData {
            guest_uid: fs_permission_data.guest_uid,
            guest_gid: fs_permission_data.guest_gid,
            host_uid: fs_permission_data.host_uid,
            host_gid: fs_permission_data.host_gid,
            umask: fs_permission_data.umask,
            perm_path,
        })
    }

    /// Sets uid/gid/umask for all files and directories under a specific path.
    ///
    /// This ioctl does not correspond to any upstream FUSE feature. It is used for arcvm
    /// It associates the specified path with the provide uid, gid, and umask values within the
    /// filesystem metadata.
    ///
    /// During subsequent lookup operations, the stored uid/gid/umask values are retrieved and
    /// applied to all files and directories found under the registered path. Before sending
    /// file stat information to the client, the uid and gid are substituted by `guest_uid` and
    /// `guest_gid` if the file falls under the registered path. The file mode is masked by the
    ///  umask.
    ///
    /// When the guest creates a file within the specified path, the file gid/uid stat in host
    /// will be overwritten to `host_uid` and `host_gid` values.
    ///
    /// This functionality enables dynamic configuration of ownership and permissions for a
    /// specific directory hierarchy within the filesystem.
    ///
    /// # Notes
    /// - This method affects all existing and future files under the registered path.
    /// - The original file ownership and permissions are overridden by the provided values.
    /// - The registered path should not be renamed
    /// - Refer go/remove-mount-passthrough-fuse for more design details
    fn set_permission_by_path<R: io::Read>(&self, r: R) -> IoctlReply {
        if self
            .permission_paths
            .read()
            .expect("acquire permission_paths read lock")
            .len()
            >= self.cfg.max_dynamic_perm
        {
            error!(
                "FS_IOC_SETPERMISSION exceeds limits of max_dynamic_perm: {}",
                self.cfg.max_dynamic_perm
            );
            return IoctlReply::Done(Err(io::Error::from_raw_os_error(libc::EPERM)));
        }

        let perm_data = match self.read_permission_data(r) {
            Ok(data) => data,
            Err(e) => {
                error!("fail to read permission data: {}", e);
                return IoctlReply::Done(Err(e));
            }
        };

        self.permission_paths
            .write()
            .expect("acquire permission_paths write lock")
            .push(perm_data);

        IoctlReply::Done(Ok(Vec::new()))
    }

    // Get xattr value according to path and name
    fn get_xattr_by_path(&self, path: &str, name: &str) -> Option<String> {
        self.xattr_paths
            .read()
            .expect("acquire permission_paths read lock")
            .iter()
            .find(|data| data.need_set_guest_xattr(path, name))
            .map(|data| data.xattr_value.clone())
    }

    fn skip_host_set_xattr(&self, path: &str, name: &str) -> bool {
        self.get_xattr_by_path(path, name).is_some()
    }

    fn read_xattr_data<R: io::Read>(&self, mut r: R) -> io::Result<XattrData> {
        let mut fs_path_xattr_data = FsPathXattrDataBuffer::new_zeroed();
        r.read_exact(fs_path_xattr_data.as_mut_bytes())?;

        let xattr_path = self.string_from_u8_slice(&fs_path_xattr_data.path)?;
        if !xattr_path.starts_with('/') {
            error!("FS_IOC_SETPATHXATTR: perm path must start with '/'");
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        let xattr_name = self.string_from_u8_slice(&fs_path_xattr_data.xattr_name)?;
        let xattr_value = self.string_from_u8_slice(&fs_path_xattr_data.xattr_value)?;

        Ok(XattrData {
            xattr_path,
            xattr_name,
            xattr_value,
        })
    }

    /// Sets xattr value for all files and directories under a specific path.
    ///
    /// This ioctl does not correspond to any upstream FUSE feature. It is used for arcvm.
    /// It associates the specified path and xattr name with a value.
    ///
    /// When the getxattr is called for the specified path and name, the predefined
    /// value is returned.
    ///
    /// # Notes
    /// - This method affects all existing and future files under the registered path.
    /// - The SECURITY_CONTEXT feature will be disabled if this ioctl is enabled.
    /// - The registered path should not be renamed
    /// - Refer go/remove-mount-passthrough-fuse for more design details
    fn set_xattr_by_path<R: io::Read>(&self, r: R) -> IoctlReply {
        if self
            .xattr_paths
            .read()
            .expect("acquire xattr_paths read lock")
            .len()
            >= self.cfg.max_dynamic_xattr
        {
            error!(
                "FS_IOC_SETPATHXATTR exceeds limits of max_dynamic_xattr: {}",
                self.cfg.max_dynamic_xattr
            );
            return IoctlReply::Done(Err(io::Error::from_raw_os_error(libc::EPERM)));
        }

        let xattr_data = match self.read_xattr_data(r) {
            Ok(data) => data,
            Err(e) => {
                error!("fail to read xattr data: {}", e);
                return IoctlReply::Done(Err(e));
            }
        };

        self.xattr_paths
            .write()
            .expect("acquire xattr_paths write lock")
            .push(xattr_data);

        IoctlReply::Done(Ok(Vec::new()))
    }

    fn do_getxattr_with_filter(
        &self,
        data: Arc<InodeData>,
        name: Cow<CStr>,
        buf: &mut [u8],
    ) -> io::Result<usize> {
        let res: usize = match self.get_xattr_by_path(&data.path, &name.to_string_lossy()) {
            Some(predifined_xattr) => {
                let x = predifined_xattr.into_bytes();
                if x.len() > buf.len() {
                    return Err(io::Error::from_raw_os_error(libc::ERANGE));
                }
                buf[..x.len()].copy_from_slice(&x);
                x.len()
            }
            None => self.do_getxattr(&data, &name, &mut buf[..])?,
        };
        Ok(res)
    }

    /// Looks up the host uid according to the path of file that inode is referring to.
    fn lookup_host_uid(&self, ctx: &Context, inode: Inode) -> u32 {
        if let Ok(inode_data) = self.find_inode(inode) {
            let path = &inode_data.path;
            for perm_data in self
                .permission_paths
                .read()
                .expect("acquire permission_paths read lock")
                .iter()
            {
                if perm_data.need_set_permission(path) {
                    return perm_data.host_uid;
                }
            }
        }
        ctx.uid
    }
}

/// Decrements the refcount of the inode.
/// Returns `true` if the refcount became 0.
fn forget_one(
    inodes: &mut MultikeyBTreeMap<Inode, InodeAltKey, Arc<InodeData>>,
    inode: Inode,
    count: u64,
) -> bool {
    if let Some(data) = inodes.get(&inode) {
        // Acquiring the write lock on the inode map prevents new lookups from incrementing the
        // refcount but there is the possibility that a previous lookup already acquired a
        // reference to the inode data and is in the process of updating the refcount so we need
        // to loop here until we can decrement successfully.
        loop {
            let refcount = data.refcount.load(Ordering::Relaxed);

            // Saturating sub because it doesn't make sense for a refcount to go below zero and
            // we don't want misbehaving clients to cause integer overflow.
            let new_count = refcount.saturating_sub(count);

            // Synchronizes with the acquire load in `do_lookup`.
            if data
                .refcount
                .compare_exchange_weak(refcount, new_count, Ordering::Release, Ordering::Relaxed)
                .is_ok()
            {
                if new_count == 0 {
                    // We just removed the last refcount for this inode. There's no need for an
                    // acquire fence here because we hold a write lock on the inode map and any
                    // thread that is waiting to do a forget on the same inode will have to wait
                    // until we release the lock. So there's is no other release store for us to
                    // synchronize with before deleting the entry.
                    inodes.remove(&inode);
                    return true;
                }
                break;
            }
        }
    }
    false
}

// Strips any `user.virtiofs.` prefix from `buf`. If buf contains one or more nul-bytes, each
// nul-byte-separated slice is treated as a C string and the prefix is stripped from each one.
fn strip_xattr_prefix(buf: &mut Vec<u8>) {
    fn next_cstr(b: &[u8], start: usize) -> Option<&[u8]> {
        if start >= b.len() {
            return None;
        }

        let end = b[start..]
            .iter()
            .position(|&c| c == b'\0')
            .map(|p| start + p + 1)
            .unwrap_or(b.len());

        Some(&b[start..end])
    }

    let mut pos = 0;
    while let Some(name) = next_cstr(buf, pos) {
        if !name.starts_with(USER_VIRTIOFS_XATTR) {
            pos += name.len();
            continue;
        }

        let newlen = name.len() - USER_VIRTIOFS_XATTR.len();
        buf.drain(pos..pos + USER_VIRTIOFS_XATTR.len());
        pos += newlen;
    }
}

impl Drop for PassthroughFs {
    /// The `Drop` implementation for this struct intentionally leaks all open file descriptors.
    /// It sets the `unsafe_leak_fd` flag on all `InodeData` and `HandleData` instances, which
    /// causes their `drop` implementations to forget the underlying `File` objects.
    ///
    /// This is a deliberate performance optimization for abrupt shutdowns. It relies on the
    /// operating system to clean up the file descriptors when the process terminates. It is
    /// **critical** that an instance of `PassthroughFs` is only dropped immediately prior to
    /// process termination.
    fn drop(&mut self) {
        let inodes = self.inodes.lock();
        inodes.apply(|v| {
            v.set_unsafe_leak_fd();
        });
        let handles = self.handles.lock();
        handles.values().for_each(|v| v.set_unsafe_leak_fd());
    }
}

impl FileSystem for PassthroughFs {
    type Inode = Inode;
    type Handle = Handle;
    type DirIter = ReadDir<Box<[u8]>>;

    fn is_read_only(&self) -> bool {
        self.policy.is_read_only()
    }

    fn init(&self, capable: FsOptions) -> io::Result<FsOptions> {
        let flags = libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        let raw_descriptor = match &self.root_dir {
            RootDir::Path(path) => {
                let root = CString::new(path.as_str())
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
                // SAFETY: this doesn't modify any memory and we check the return value.
                unsafe { libc::openat64(libc::AT_FDCWD, root.as_ptr(), flags) }
            }
            RootDir::Fd(fd) => {
                // Reopen "." relative to the inherited directory descriptor so `init()` obtains a
                // fresh `O_RDONLY | O_DIRECTORY | O_CLOEXEC` file description (including when `fd`
                // was opened with `O_PATH` or `init()` is called again after `destroy()`) without
                // canonicalizing or resolving any host path.
                // SAFETY: this doesn't modify any memory and we check the return value.
                unsafe { libc::openat64(fd.as_raw_descriptor(), c".".as_ptr(), flags) }
            }
        };
        if raw_descriptor < 0 {
            return Err(io::Error::last_os_error());
        }

        // SAFETY: safe because we just opened this descriptor above.
        let f = unsafe { File::from_raw_descriptor(raw_descriptor) };

        let st = stat(&f)?;

        // SAFETY: this doesn't modify any memory and there is no need to check the return
        // value because this system call always succeeds. We need to clear the umask here because
        // we want the client to be able to set all the bits in the mode.
        unsafe { libc::umask(0o000) };

        let mut inodes = self.inodes.lock();

        // Not sure why the root inode gets a refcount of 2 but that's what libfuse does.
        inodes.insert(
            ROOT_ID,
            InodeAltKey {
                ino: st.st_ino,
                dev: st.st_dev,
            },
            Arc::new(InodeData {
                inode: ROOT_ID,
                file: Mutex::new(OpenedFile::new(f, flags)),
                refcount: AtomicU64::new(2),
                filetype: st.st_mode.into(),
                path: "".to_string(),
                unsafe_leak_fd: AtomicBool::new(false),
            }),
        );

        let mut opts = FsOptions::DO_READDIRPLUS
            | FsOptions::READDIRPLUS_AUTO
            | FsOptions::EXPORT_SUPPORT
            | FsOptions::DONT_MASK
            | FsOptions::CACHE_SYMLINKS;

        // Device using dynamic xattr feature will have different security context in
        // host and guests. The SECURITY_CONTEXT feature should not be enabled in the
        // device.
        if self.cfg.max_dynamic_xattr == 0 && self.cfg.security_ctx {
            opts |= FsOptions::SECURITY_CONTEXT;
        }

        let capable = self.policy.filter_fs_options(capable);

        if self.cfg.posix_acl {
            opts |= FsOptions::POSIX_ACL;
        }
        if self.cfg.writeback && capable.contains(FsOptions::WRITEBACK_CACHE) {
            opts |= FsOptions::WRITEBACK_CACHE;
            self.writeback.store(true, Ordering::Relaxed);
        }
        if self.cfg.cache_policy == CachePolicy::Always {
            if capable.contains(FsOptions::ZERO_MESSAGE_OPEN) {
                opts |= FsOptions::ZERO_MESSAGE_OPEN;
                self.zero_message_open.store(true, Ordering::Relaxed);
            }
            if capable.contains(FsOptions::ZERO_MESSAGE_OPENDIR) {
                opts |= FsOptions::ZERO_MESSAGE_OPENDIR;
                self.zero_message_opendir.store(true, Ordering::Relaxed);
            }
        }
        Ok(opts)
    }

    fn destroy(&self) {
        cros_tracing::trace_simple_print!(VirtioFs, "{:?}: destroy", self);
        self.handles.lock().clear();
        self.inodes.lock().clear();
    }

    fn statfs(&self, _ctx: Context, inode: Inode) -> io::Result<libc::statvfs64> {
        let _trace = fs_trace!(self.tag, "statfs", inode);
        let data = self.find_inode(inode)?;

        let mut out = MaybeUninit::<libc::statvfs64>::zeroed();

        // SAFETY: this will only modify `out` and we check the return value.
        syscall!(unsafe { libc::fstatvfs64(data.as_raw_descriptor(), out.as_mut_ptr()) })?;

        // SAFETY: the kernel guarantees that `out` has been initialized.
        Ok(unsafe { out.assume_init() })
    }

    fn lookup(&self, _ctx: Context, parent: Inode, name: &CStr) -> io::Result<Entry> {
        validate_path_component(name)?;
        let data = self.find_inode(parent)?;
        #[allow(unused_variables)]
        let path = format!(
            "{}/{}",
            data.path,
            name.to_str().unwrap_or("<non UTF-8 path>")
        );
        let _trace = fs_trace!(self.tag, "lookup", parent, path);

        if !self.is_path_accessible(&path) {
            return Err(io::Error::from_raw_os_error(libc::ENOENT));
        }

        let mut res = self.do_lookup_with_casefold_fallback(&data, name);

        // FUSE takes a inode=0 as a request to do negative dentry cache.
        // So, if `negative_timeout` is set, return success with the timeout value and inode=0 as a
        // response.
        if let Err(e) = &res {
            if e.kind() == std::io::ErrorKind::NotFound && !self.cfg.negative_timeout.is_zero() {
                res = Ok(Entry::new_negative(self.cfg.negative_timeout));
            }
        }

        res
    }

    fn forget(&self, _ctx: Context, inode: Inode, count: u64) {
        let _trace = fs_trace!(self.tag, "forget", inode, count);
        let mut inodes = self.inodes.lock();
        let caches = self.lock_casefold_lookup_caches();
        if forget_one(&mut inodes, inode, count) {
            if let Some(mut c) = caches {
                c.forget(inode);
            }
        }
    }

    fn batch_forget(&self, _ctx: Context, requests: Vec<(Inode, u64)>) {
        let mut inodes = self.inodes.lock();
        let mut caches = self.lock_casefold_lookup_caches();
        for (inode, count) in requests {
            if forget_one(&mut inodes, inode, count) {
                if let Some(c) = caches.as_mut() {
                    c.forget(inode);
                }
            }
        }
    }

    fn opendir(
        &self,
        _ctx: Context,
        inode: Inode,
        _flags: u32,
    ) -> io::Result<(Option<Handle>, OpenOptions)> {
        let _trace = fs_trace!(self.tag, "opendir", inode, _flags);
        if self.zero_message_opendir.load(Ordering::Relaxed) {
            Err(io::Error::from_raw_os_error(libc::ENOSYS))
        } else {
            self.do_open(inode, (libc::O_RDONLY | libc::O_DIRECTORY) as u32)
        }
    }

    fn releasedir(
        &self,
        _ctx: Context,
        inode: Inode,
        _flags: u32,
        handle: Handle,
    ) -> io::Result<()> {
        let _trace = fs_trace!(self.tag, "releasedir", inode, handle);
        if self.zero_message_opendir.load(Ordering::Relaxed) {
            Ok(())
        } else {
            self.do_release(inode, handle)
        }
    }

    fn mkdir(
        &self,
        ctx: Context,
        parent: Inode,
        name: &CStr,
        mode: u32,
        umask: u32,
        security_ctx: Option<&CStr>,
    ) -> io::Result<Entry> {
        let _trace = fs_trace!(self.tag, "mkdir", parent, name, mode, umask, security_ctx);
        let data = self.find_inode(parent)?;
        self.authorize_write_path(&data.path, name)?;

        let _ctx = security_ctx
            .filter(|ctx| *ctx != UNLABELED_CSTR)
            .map(|ctx| ScopedSecurityContext::new(&self.proc, ctx))
            .transpose()?;

        #[allow(unused_variables)]
        #[cfg(feature = "arc_quota")]
        let (uid, gid) = self.change_creds(&ctx, &data, name);
        #[cfg(feature = "fs_runtime_ugid_map")]
        let (uid, gid) = self.change_ugid_creds(&ctx, &data, name);
        #[cfg(not(feature = "fs_permission_translation"))]
        let (uid, gid) = (ctx.uid, ctx.gid);

        let (_uid, _gid) = set_creds(uid, gid)?;
        {
            let casefold_cache = self.lock_casefold_lookup_caches();
            let _scoped_umask = ScopedUmask::new(umask);

            // SAFETY: this doesn't modify any memory and we check the return value.
            syscall!(unsafe { libc::mkdirat(data.as_raw_descriptor(), name.as_ptr(), mode) })?;
            if let Some(mut c) = casefold_cache {
                c.insert(data.inode, name);
            }
        }
        self.do_lookup(&data, name)
    }

    fn rmdir(&self, _ctx: Context, parent: Inode, name: &CStr) -> io::Result<()> {
        let _trace = fs_trace!(self.tag, "rmdir", parent, name);
        let data = self.find_inode(parent)?;
        self.authorize_write_path(&data.path, name)?;
        let casefold_cache = self.lock_casefold_lookup_caches();
        // TODO(b/278691962): If ascii_casefold is enabled, we need to call
        // `get_case_unfolded_name()` to get the actual name to be unlinked.
        self.do_unlink(&data, name, libc::AT_REMOVEDIR)?;
        if let Some(mut c) = casefold_cache {
            c.remove(data.inode, name);
        }
        Ok(())
    }

    fn readdir(
        &self,
        _ctx: Context,
        inode: Inode,
        handle: Handle,
        size: u32,
        offset: u64,
    ) -> io::Result<Self::DirIter> {
        let _trace = fs_trace!(self.tag, "readdir", inode, handle, size, offset);
        let buf = vec![0; size as usize].into_boxed_slice();

        // Identify the absolute path of the directory being read.
        // This path is required to construct full paths for each directory entry
        // during filtering.
        let (parent_path, mut read_dir) = if self.zero_message_opendir.load(Ordering::Relaxed) {
            let data = self.find_inode(inode)?;
            let path = data.path.clone();
            let dir_guard = data.file.lock();
            let read_dir = ReadDir::new(&*dir_guard, offset as libc::off64_t, buf)?;
            (path, read_dir)
        } else {
            let data = self.find_handle(handle, inode)?;
            let inode_data = self.find_inode(data.inode)?;
            let path = inode_data.path.clone();
            let dir_guard = data.file.lock();
            let read_dir = ReadDir::new(&*dir_guard, offset as libc::off64_t, buf)?;
            (path, read_dir)
        };

        // If an allowlist is configured, inject the allowlist context into the ReadDir
        // iterator to enable directory entry filtering (hiding unauthorized files).
        if let Some(allowlist) = &self.allowlist {
            let allowlist_guard = allowlist
                .read()
                .expect("failed to acquire read lock on allowlist");
            let filter = allowlist_guard.get_read_dir_filter(&parent_path);
            read_dir = read_dir.with_filter(filter);
        }

        Ok(read_dir)
    }

    fn open(
        &self,
        _ctx: Context,
        inode: Inode,
        flags: u32,
    ) -> io::Result<(Option<Handle>, OpenOptions)> {
        if self.zero_message_open.load(Ordering::Relaxed) {
            let _trace = fs_trace!(self.tag, "open (zero-message)", inode, flags);
            Err(io::Error::from_raw_os_error(libc::ENOSYS))
        } else {
            let _trace = fs_trace!(self.tag, "open", inode, flags);
            self.do_open(inode, flags)
        }
    }

    fn release(
        &self,
        _ctx: Context,
        inode: Inode,
        _flags: u32,
        handle: Handle,
        _flush: bool,
        _flock_release: bool,
        _lock_owner: Option<u64>,
    ) -> io::Result<()> {
        if self.zero_message_open.load(Ordering::Relaxed) {
            let _trace = fs_trace!(self.tag, "release (zero-message)", inode, handle);
            Ok(())
        } else {
            let _trace = fs_trace!(self.tag, "release", inode, handle);
            self.do_release(inode, handle)
        }
    }

    fn chromeos_tmpfile(
        &self,
        ctx: Context,
        parent: Self::Inode,
        mode: u32,
        umask: u32,
        security_ctx: Option<&CStr>,
    ) -> io::Result<Entry> {
        let _trace = fs_trace!(
            self.tag,
            "chromeos_tempfile",
            parent,
            mode,
            umask,
            security_ctx
        );
        let data = self.find_inode(parent)?;

        let _ctx = security_ctx
            .filter(|ctx| *ctx != UNLABELED_CSTR)
            .map(|ctx| ScopedSecurityContext::new(&self.proc, ctx))
            .transpose()?;

        let tmpflags = libc::O_RDWR | libc::O_TMPFILE | libc::O_CLOEXEC | libc::O_NOFOLLOW;

        let current_dir = c".";

        #[allow(unused_variables)]
        #[cfg(feature = "arc_quota")]
        let (uid, gid) = self.change_creds(&ctx, &data, current_dir);
        #[cfg(feature = "fs_runtime_ugid_map")]
        let (uid, gid) = self.change_ugid_creds(&ctx, &data, current_dir);
        #[cfg(not(feature = "fs_permission_translation"))]
        let (uid, gid) = (ctx.uid, ctx.gid);

        let (_uid, _gid) = set_creds(uid, gid)?;

        let fd = {
            let _scoped_umask = ScopedUmask::new(umask);

            // SAFETY: this doesn't modify any memory and we check the return value.
            syscall!(unsafe {
                libc::openat64(
                    data.as_raw_descriptor(),
                    current_dir.as_ptr(),
                    tmpflags,
                    mode,
                )
            })?
        };
        // No need to add casefold_cache becuase we created an anonymous file.

        // SAFETY: safe because we just opened this fd.
        let tmpfile = unsafe { File::from_raw_descriptor(fd) };
        let st = stat(&tmpfile)?;
        let path = format!(
            "{}/{}",
            data.path.clone(),
            current_dir.to_str().unwrap_or("<non UTF-8 str>")
        );
        Ok(self.add_entry(tmpfile, st, tmpflags, path))
    }

    fn create(
        &self,
        ctx: Context,
        parent: Inode,
        name: &CStr,
        mode: u32,
        flags: u32,
        umask: u32,
        security_ctx: Option<&CStr>,
    ) -> io::Result<(Entry, Option<Handle>, OpenOptions)> {
        let _trace = fs_trace!(
            self.tag,
            "create",
            parent,
            name,
            mode,
            flags,
            umask,
            security_ctx
        );
        let data = self.find_inode(parent)?;
        let path = self.authorize_write_path(&data.path, name)?;

        let _ctx = security_ctx
            .filter(|ctx| *ctx != UNLABELED_CSTR)
            .map(|ctx| ScopedSecurityContext::new(&self.proc, ctx))
            .transpose()?;

        #[allow(unused_variables)]
        #[cfg(feature = "arc_quota")]
        let (uid, gid) = self.change_creds(&ctx, &data, name);
        #[cfg(feature = "fs_runtime_ugid_map")]
        let (uid, gid) = self.change_ugid_creds(&ctx, &data, name);
        #[cfg(not(feature = "fs_permission_translation"))]
        let (uid, gid) = (ctx.uid, ctx.gid);

        let (_uid, _gid) = set_creds(uid, gid)?;

        let flags = self.update_open_flags(flags as i32);
        // Mask out O_DIRECT. Also mask out O_PATH because we need to return a readable/writable
        // file descriptor for create.
        let create_flags = (flags | libc::O_CREAT | libc::O_CLOEXEC | libc::O_NOFOLLOW)
            & !(libc::O_DIRECT | libc::O_PATH);

        let (file, st) = {
            let _scoped_umask = ScopedUmask::new(umask);
            let casefold_cache = self.lock_casefold_lookup_caches();

            let resolve = RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_SYMLINKS;
            let (file, st) = if !self.policy.allow_special_files()
                && (create_flags & libc::O_EXCL) == 0
            {
                self.create_or_open_regular(&data, name, create_flags, mode, resolve)?
            } else {
                let file = self.open_relative(&data, name, create_flags, Some(mode), resolve)?;
                let st = stat(&file)?;
                self.policy.check_inode_usable(st.st_mode.into())?;
                (file, st)
            };

            if let Some(mut c) = casefold_cache {
                c.insert(parent, name);
            }
            (file, st)
        };

        if self.zero_message_open.load(Ordering::Relaxed) {
            let entry = self.add_entry(file, st, create_flags, path);
            Ok((entry, None, OpenOptions::KEEP_CACHE))
        } else {
            // Keep an O_PATH fd in InodeData and move the newly created fd directly into
            // HandleData so closing the handle drops the live open descriptor on the host
            // filesystem.
            let path_flags = libc::O_PATH | libc::O_CLOEXEC;
            let path_file = self.open_fd(file.as_raw_descriptor(), libc::O_PATH)?;
            let entry = self.add_entry(path_file, st, path_flags, path);
            let handle_flags = flags
                & !(libc::O_CREAT | libc::O_EXCL | libc::O_NOCTTY | libc::O_DIRECT | libc::O_PATH);
            let (handle, opts) = self.add_handle(entry.inode, OpenedFile::new(file, handle_flags));
            Ok((entry, handle, opts))
        }
    }

    fn unlink(&self, _ctx: Context, parent: Inode, name: &CStr) -> io::Result<()> {
        let _trace = fs_trace!(self.tag, "unlink", parent, name);
        let data = self.find_inode(parent)?;
        self.authorize_write_path(&data.path, name)?;
        let casefold_cache = self.lock_casefold_lookup_caches();
        // TODO(b/278691962): If ascii_casefold is enabled, we need to call
        // `get_case_unfolded_name()` to get the actual name to be unlinked.
        self.do_unlink(&data, name, 0)?;
        if let Some(mut c) = casefold_cache {
            c.remove(data.inode, name);
        }
        Ok(())
    }

    fn read<W: io::Write + ZeroCopyWriter>(
        &self,
        _ctx: Context,
        inode: Inode,
        handle: Handle,
        mut w: W,
        size: u32,
        offset: u64,
        _lock_owner: Option<u64>,
        _flags: u32,
    ) -> io::Result<usize> {
        if self.zero_message_open.load(Ordering::Relaxed) {
            let _trace = fs_trace!(self.tag, "read (zero-message)", inode, handle, size, offset);
            let data = self.find_inode(inode)?;

            let mut file = data.file.lock();
            self.upgrade_inode_file(&data, &mut file, libc::O_RDONLY)?;

            w.write_from(file.file_mut(), size as usize, offset)
        } else {
            let _trace = fs_trace!(self.tag, "read", inode, handle, size, offset);
            let data = self.find_handle(handle, inode)?;

            let mut f = data.file.lock();
            w.write_from(f.file_mut(), size as usize, offset)
        }
    }

    fn write<R: io::Read + ZeroCopyReader>(
        &self,
        _ctx: Context,
        inode: Inode,
        handle: Handle,
        mut r: R,
        size: u32,
        offset: u64,
        _lock_owner: Option<u64>,
        _delayed_write: bool,
        flags: u32,
    ) -> io::Result<usize> {
        // When the WRITE_KILL_PRIV flag is set, drop CAP_FSETID so that the kernel will
        // automatically clear the setuid and setgid bits for us.
        let _fsetid = if flags & WRITE_KILL_PRIV != 0 {
            Some(drop_cap_fsetid()?)
        } else {
            None
        };

        if self.zero_message_open.load(Ordering::Relaxed) {
            let _trace = fs_trace!(
                self.tag,
                "write (zero-message)",
                inode,
                handle,
                size,
                offset
            );

            let data = self.find_inode(inode)?;

            let mut file = data.file.lock();
            self.upgrade_inode_file(&data, &mut file, libc::O_WRONLY)?;

            r.read_to(file.file_mut(), size as usize, offset)
        } else {
            let _trace = fs_trace!(self.tag, "write", inode, handle, size, offset);

            let data = self.find_handle(handle, inode)?;

            let mut f = data.file.lock();
            r.read_to(f.file_mut(), size as usize, offset)
        }
    }

    fn getattr(
        &self,
        _ctx: Context,
        inode: Inode,
        _handle: Option<Handle>,
    ) -> io::Result<(libc::stat64, Duration)> {
        let _trace = fs_trace!(self.tag, "getattr", inode, _handle);

        let data = self.find_inode(inode)?;
        self.do_getattr(&data)
    }

    fn setattr(
        &self,
        _ctx: Context,
        inode: Inode,
        attr: libc::stat64,
        handle: Option<Handle>,
        valid: SetattrValid,
    ) -> io::Result<(libc::stat64, Duration)> {
        let _trace = fs_trace!(self.tag, "setattr", inode, handle);
        let inode_data = self.find_inode(inode)?;
        self.policy.check_inode_usable(inode_data.filetype)?;

        enum Data<'a> {
            Handle(MutexGuard<'a, OpenedFile>),
            ProcPath(CString),
        }

        // If we have a handle then use it otherwise get a new fd from the inode.
        let hd;
        let data = if let Some(handle) = handle.filter(|&h| h != 0) {
            hd = self.find_handle(handle, inode)?;
            Data::Handle(hd.file.lock())
        } else {
            let pathname = CString::new(format!("self/fd/{}", inode_data.as_raw_descriptor()))
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            Data::ProcPath(pathname)
        };

        if valid.contains(SetattrValid::MODE) {
            // SAFETY: this doesn't modify any memory and we check the return value.
            syscall!(unsafe {
                match data {
                    Data::Handle(ref fd) => libc::fchmod(fd.as_raw_descriptor(), attr.st_mode),
                    Data::ProcPath(ref p) => {
                        libc::fchmodat(self.proc.as_raw_descriptor(), p.as_ptr(), attr.st_mode, 0)
                    }
                }
            })?;
        }

        if valid.intersects(SetattrValid::UID | SetattrValid::GID) {
            let uid = if valid.contains(SetattrValid::UID) {
                attr.st_uid
            } else {
                // Cannot use -1 here because these are unsigned values.
                u32::MAX
            };
            let gid = if valid.contains(SetattrValid::GID) {
                attr.st_gid
            } else {
                // Cannot use -1 here because these are unsigned values.
                u32::MAX
            };

            // SAFETY: this doesn't modify any memory and we check the return value.
            syscall!(unsafe {
                libc::fchownat(
                    inode_data.as_raw_descriptor(),
                    EMPTY_CSTR.as_ptr(),
                    uid,
                    gid,
                    libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
                )
            })?;
        }

        if valid.contains(SetattrValid::SIZE) {
            syscall!(match data {
                Data::Handle(ref fd) => {
                    // SAFETY: this doesn't modify any memory and we check the return value.
                    unsafe { libc::ftruncate64(fd.as_raw_descriptor(), attr.st_size) }
                }
                _ => {
                    // There is no `ftruncateat` so we need to get a new fd and truncate it.
                    let f = self.open_inode(&inode_data, libc::O_NONBLOCK | libc::O_RDWR)?;
                    // SAFETY: this doesn't modify any memory and we check the return value.
                    unsafe { libc::ftruncate64(f.as_raw_descriptor(), attr.st_size) }
                }
            })?;
        }

        if valid.intersects(SetattrValid::ATIME | SetattrValid::MTIME) {
            let mut tvs = [
                libc::timespec {
                    tv_sec: 0,
                    tv_nsec: libc::UTIME_OMIT,
                },
                libc::timespec {
                    tv_sec: 0,
                    tv_nsec: libc::UTIME_OMIT,
                },
            ];

            if valid.contains(SetattrValid::ATIME_NOW) {
                tvs[0].tv_nsec = libc::UTIME_NOW;
            } else if valid.contains(SetattrValid::ATIME) {
                tvs[0].tv_sec = attr.st_atime;
                tvs[0].tv_nsec = attr.st_atime_nsec;
            }

            if valid.contains(SetattrValid::MTIME_NOW) {
                tvs[1].tv_nsec = libc::UTIME_NOW;
            } else if valid.contains(SetattrValid::MTIME) {
                tvs[1].tv_sec = attr.st_mtime;
                tvs[1].tv_nsec = attr.st_mtime_nsec;
            }

            // SAFETY: this doesn't modify any memory and we check the return value.
            syscall!(unsafe {
                match data {
                    Data::Handle(ref fd) => libc::futimens(fd.as_raw_descriptor(), tvs.as_ptr()),
                    Data::ProcPath(ref p) => {
                        libc::utimensat(self.proc.as_raw_descriptor(), p.as_ptr(), tvs.as_ptr(), 0)
                    }
                }
            })?;
        }

        self.do_getattr(&inode_data)
    }

    fn rename(
        &self,
        _ctx: Context,
        olddir: Inode,
        oldname: &CStr,
        newdir: Inode,
        newname: &CStr,
        flags: u32,
    ) -> io::Result<()> {
        let _trace = fs_trace!(self.tag, "rename", olddir, oldname, newdir, newname, flags);
        let old_inode = self.find_inode(olddir)?;
        let new_inode = self.find_inode(newdir)?;
        // Both old and new names must be writable.
        self.authorize_write_path(&old_inode.path, oldname)?;
        self.authorize_write_path(&new_inode.path, newname)?;
        {
            let casefold_cache = self.lock_casefold_lookup_caches();

            // SAFETY: this doesn't modify any memory and we check the return value.
            // TODO: Switch to libc::renameat2 once https://github.com/rust-lang/libc/pull/1508 lands
            // and we have glibc 2.28.
            syscall!(unsafe {
                libc::syscall(
                    libc::SYS_renameat2,
                    old_inode.as_raw_descriptor(),
                    oldname.as_ptr(),
                    new_inode.as_raw_descriptor(),
                    newname.as_ptr(),
                    flags,
                )
            })?;
            if let Some(mut c) = casefold_cache {
                c.remove(olddir, oldname);
                c.insert(newdir, newname);
            }
        }

        Ok(())
    }

    fn mknod(
        &self,
        ctx: Context,
        parent: Inode,
        name: &CStr,
        mode: u32,
        rdev: u32,
        umask: u32,
        security_ctx: Option<&CStr>,
    ) -> io::Result<Entry> {
        let _trace = fs_trace!(
            self.tag,
            "mknod",
            parent,
            name,
            mode,
            rdev,
            umask,
            security_ctx
        );
        self.policy.check_special_node_creation()?;
        let data = self.find_inode(parent)?;
        self.authorize_write_path(&data.path, name)?;

        let _ctx = security_ctx
            .filter(|ctx| *ctx != UNLABELED_CSTR)
            .map(|ctx| ScopedSecurityContext::new(&self.proc, ctx))
            .transpose()?;

        #[allow(unused_variables)]
        #[cfg(feature = "arc_quota")]
        let (uid, gid) = self.change_creds(&ctx, &data, name);
        #[cfg(feature = "fs_runtime_ugid_map")]
        let (uid, gid) = self.change_ugid_creds(&ctx, &data, name);
        #[cfg(not(feature = "fs_permission_translation"))]
        let (uid, gid) = (ctx.uid, ctx.gid);

        let (_uid, _gid) = set_creds(uid, gid)?;
        {
            let _scoped_umask = ScopedUmask::new(umask);
            let casefold_cache = self.lock_casefold_lookup_caches();

            // SAFETY: this doesn't modify any memory and we check the return value.
            syscall!(unsafe {
                libc::mknodat(
                    data.as_raw_descriptor(),
                    name.as_ptr(),
                    mode as libc::mode_t,
                    rdev as libc::dev_t,
                )
            })?;
            if let Some(mut c) = casefold_cache {
                c.insert(parent, name);
            }
        }

        self.do_lookup(&data, name)
    }

    fn link(
        &self,
        _ctx: Context,
        inode: Inode,
        newparent: Inode,
        newname: &CStr,
    ) -> io::Result<Entry> {
        let _trace = fs_trace!(self.tag, "link", inode, newparent, newname);
        self.policy.check_special_node_creation()?;
        let data = self.find_inode(inode)?;
        let new_inode = self.find_inode(newparent)?;
        self.authorize_write_path(&new_inode.path, newname)?;

        let path = CString::new(format!("self/fd/{}", data.as_raw_descriptor()))
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

        {
            let casefold_cache = self.lock_casefold_lookup_caches();
            // SAFETY: this doesn't modify any memory and we check the return value.
            syscall!(unsafe {
                libc::linkat(
                    self.proc.as_raw_descriptor(),
                    path.as_ptr(),
                    new_inode.as_raw_descriptor(),
                    newname.as_ptr(),
                    libc::AT_SYMLINK_FOLLOW,
                )
            })?;
            if let Some(mut c) = casefold_cache {
                c.insert(newparent, newname);
            }
        }

        self.do_lookup(&new_inode, newname)
    }

    fn symlink(
        &self,
        ctx: Context,
        linkname: &CStr,
        parent: Inode,
        name: &CStr,
        security_ctx: Option<&CStr>,
    ) -> io::Result<Entry> {
        let _trace = fs_trace!(self.tag, "symlink", parent, linkname, name, security_ctx);
        self.policy.check_special_node_creation()?;
        let data = self.find_inode(parent)?;
        self.authorize_write_path(&data.path, name)?;

        let _ctx = security_ctx
            .filter(|ctx| *ctx != UNLABELED_CSTR)
            .map(|ctx| ScopedSecurityContext::new(&self.proc, ctx))
            .transpose()?;

        #[allow(unused_variables)]
        #[cfg(feature = "arc_quota")]
        let (uid, gid) = self.change_creds(&ctx, &data, name);
        #[cfg(feature = "fs_runtime_ugid_map")]
        let (uid, gid) = self.change_ugid_creds(&ctx, &data, name);
        #[cfg(not(feature = "fs_permission_translation"))]
        let (uid, gid) = (ctx.uid, ctx.gid);

        let (_uid, _gid) = set_creds(uid, gid)?;
        {
            let casefold_cache = self.lock_casefold_lookup_caches();
            // SAFETY: this doesn't modify any memory and we check the return value.
            syscall!(unsafe {
                libc::symlinkat(linkname.as_ptr(), data.as_raw_descriptor(), name.as_ptr())
            })?;
            if let Some(mut c) = casefold_cache {
                c.insert(parent, name);
            }
        }

        self.do_lookup(&data, name)
    }

    fn readlink(&self, _ctx: Context, inode: Inode) -> io::Result<Vec<u8>> {
        let _trace = fs_trace!(self.tag, "readlink", inode);
        let data = self.find_inode(inode)?;
        self.policy.check_inode_usable(data.filetype)?;

        #[cfg(feature = "fs_runtime_ugid_map")]
        let root_dir = match &self.root_dir {
            RootDir::Path(root_dir) => root_dir,
            RootDir::Fd(_) => {
                // Without a root_dir path we cannot validate the symlink target; return a raw
                // OS error so FUSE replies with EINVAL rather than falling back to EIO.
                return Err(io::Error::from_raw_os_error(libc::EINVAL));
            }
        };

        let mut buf = vec![0; libc::PATH_MAX as usize];

        // SAFETY: this will only modify the contents of `buf` and we check the return value.
        let res = syscall!(unsafe {
            libc::readlinkat(
                data.as_raw_descriptor(),
                EMPTY_CSTR.as_ptr(),
                buf.as_mut_ptr() as *mut libc::c_char,
                buf.len(),
            )
        })?;

        buf.resize(res as usize, 0);

        #[cfg(feature = "fs_runtime_ugid_map")]
        {
            let link_target = Path::new(OsStr::from_bytes(&buf[..res as usize]));
            if !link_target.starts_with(root_dir) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Symbolic link points outside of root_dir",
                ));
            }
        }
        Ok(buf)
    }

    fn flush(
        &self,
        _ctx: Context,
        inode: Inode,
        handle: Handle,
        _lock_owner: u64,
    ) -> io::Result<()> {
        let _trace = fs_trace!(self.tag, "flush", inode, handle);
        let data: Arc<dyn AsRawDescriptor> = if self.zero_message_open.load(Ordering::Relaxed) {
            self.find_inode(inode)?
        } else {
            self.find_handle(handle, inode)?
        };

        // SAFETY:
        // Since this method is called whenever an fd is closed in the client, we can emulate that
        // behavior by doing the same thing (dup-ing the fd and then immediately closing it). Safe
        // because this doesn't modify any memory and we check the return values.
        unsafe {
            let newfd = syscall!(libc::fcntl(
                data.as_raw_descriptor(),
                libc::F_DUPFD_CLOEXEC,
                0
            ))?;

            syscall!(libc::close(newfd))?;
        }
        Ok(())
    }

    fn fsync(&self, _ctx: Context, inode: Inode, datasync: bool, handle: Handle) -> io::Result<()> {
        if self.zero_message_open.load(Ordering::Relaxed) {
            let _trace = fs_trace!(self.tag, "fsync (zero-message)", inode, datasync, handle);
            let data = self.find_inode(inode)?;
            self.do_fsync(&*data, datasync)
        } else {
            let _trace = fs_trace!(self.tag, "fsync", inode, datasync, handle);
            let data = self.find_handle(handle, inode)?;

            let file = data.file.lock();
            self.do_fsync(&*file, datasync)
        }
    }

    fn fsyncdir(
        &self,
        _ctx: Context,
        inode: Inode,
        datasync: bool,
        handle: Handle,
    ) -> io::Result<()> {
        if self.zero_message_opendir.load(Ordering::Relaxed) {
            let _trace = fs_trace!(self.tag, "fsyncdir (zero-message)", inode, datasync, handle);
            let data = self.find_inode(inode)?;
            self.do_fsync(&*data, datasync)
        } else {
            let _trace = fs_trace!(self.tag, "fsyncdir", inode, datasync, handle);
            let data = self.find_handle(handle, inode)?;

            let file = data.file.lock();
            self.do_fsync(&*file, datasync)
        }
    }

    fn access(&self, ctx: Context, inode: Inode, mask: u32) -> io::Result<()> {
        let _trace = fs_trace!(self.tag, "access", inode, mask);
        let data = self.find_inode(inode)?;

        let st = stat(&*data)?;
        let mode = mask as i32 & (libc::R_OK | libc::W_OK | libc::X_OK);

        if mode == libc::F_OK {
            // The file exists since we were able to call `stat(2)` on it.
            return Ok(());
        }

        if (mode & libc::R_OK) != 0 {
            if ctx.uid != 0
                && (st.st_uid != ctx.uid || st.st_mode & 0o400 == 0)
                && (st.st_gid != ctx.gid || st.st_mode & 0o040 == 0)
                && st.st_mode & 0o004 == 0
            {
                return Err(io::Error::from_raw_os_error(libc::EACCES));
            }
        }

        if (mode & libc::W_OK) != 0 {
            if ctx.uid != 0
                && (st.st_uid != ctx.uid || st.st_mode & 0o200 == 0)
                && (st.st_gid != ctx.gid || st.st_mode & 0o020 == 0)
                && st.st_mode & 0o002 == 0
            {
                return Err(io::Error::from_raw_os_error(libc::EACCES));
            }
        }

        // root can only execute something if it is executable by one of the owner, the group, or
        // everyone.
        if (mode & libc::X_OK) != 0 {
            if (ctx.uid != 0 || st.st_mode & 0o111 == 0)
                && (st.st_uid != ctx.uid || st.st_mode & 0o100 == 0)
                && (st.st_gid != ctx.gid || st.st_mode & 0o010 == 0)
                && st.st_mode & 0o001 == 0
            {
                return Err(io::Error::from_raw_os_error(libc::EACCES));
            }
        }

        Ok(())
    }

    fn setxattr(
        &self,
        _ctx: Context,
        inode: Inode,
        name: &CStr,
        value: &[u8],
        flags: u32,
    ) -> io::Result<()> {
        let _trace = fs_trace!(self.tag, "setxattr", inode, name, flags);
        // We can't allow the VM to set this xattr because an unprivileged process may use it to set
        // a privileged xattr.
        if self.cfg.rewrite_security_xattrs && name.to_bytes().starts_with(USER_VIRTIOFS_XATTR) {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        }

        let data = self.find_inode(inode)?;
        self.policy.check_inode_usable(data.filetype)?;
        let name = self.rewrite_xattr_name(name);

        #[cfg(feature = "arc_quota")]
        if self.skip_host_set_xattr(&data.path, &name.to_string_lossy()) {
            debug!(
                "ignore setxattr for path:{} xattr_name:{}",
                &data.path,
                &name.to_string_lossy()
            );
            return Ok(());
        }

        self.with_xattr_target(&data, |target| {
            let res = match target {
                XattrTarget::Fd(fd) => {
                    // SAFETY: this doesn't modify any memory and we check the return value.
                    unsafe {
                        libc::fsetxattr(
                            fd,
                            name.as_ptr(),
                            value.as_ptr() as *const libc::c_void,
                            value.len() as libc::size_t,
                            flags as c_int,
                        )
                    }
                }
                XattrTarget::Path(path) => {
                    // SAFETY: this doesn't modify any memory and we check the return value.
                    unsafe {
                        libc::setxattr(
                            path.as_ptr(),
                            name.as_ptr(),
                            value.as_ptr() as *const libc::c_void,
                            value.len() as libc::size_t,
                            flags as c_int,
                        )
                    }
                }
            };
            syscall!(res)?;
            Ok(())
        })
    }

    fn getxattr(
        &self,
        _ctx: Context,
        inode: Inode,
        name: &CStr,
        size: u32,
    ) -> io::Result<GetxattrReply> {
        let _trace = fs_trace!(self.tag, "getxattr", inode, name, size);
        // We don't allow the VM to set this xattr so we also pretend there is no value associated
        // with it.
        if self.cfg.rewrite_security_xattrs && name.to_bytes().starts_with(USER_VIRTIOFS_XATTR) {
            return Err(io::Error::from_raw_os_error(libc::ENODATA));
        }

        let data = self.find_inode(inode)?;
        self.policy.check_inode_usable(data.filetype)?;
        let name = self.rewrite_xattr_name(name);
        let mut buf = vec![0u8; size as usize];

        #[cfg(feature = "arc_quota")]
        let res = self.do_getxattr_with_filter(data, name, &mut buf)?;

        #[cfg(not(feature = "arc_quota"))]
        let res = self.do_getxattr(&data, &name, &mut buf[..])?;

        if size == 0 {
            Ok(GetxattrReply::Count(res as u32))
        } else {
            buf.truncate(res);
            Ok(GetxattrReply::Value(buf))
        }
    }

    fn listxattr(&self, _ctx: Context, inode: Inode, size: u32) -> io::Result<ListxattrReply> {
        let _trace = fs_trace!(self.tag, "listxattr", inode, size);
        let data = self.find_inode(inode)?;
        self.policy.check_inode_usable(data.filetype)?;

        let mut buf = vec![0u8; size as usize];

        let res = self.with_xattr_target(&data, |target| {
            let res = match target {
                XattrTarget::Fd(fd) => {
                    // SAFETY: this will only write to `buf` and we check the return value.
                    unsafe {
                        libc::flistxattr(
                            fd,
                            buf.as_mut_ptr() as *mut libc::c_char,
                            buf.len() as libc::size_t,
                        )
                    }
                }
                XattrTarget::Path(path) => {
                    // SAFETY: this will only write to `buf` and we check the return value.
                    unsafe {
                        libc::listxattr(
                            path.as_ptr(),
                            buf.as_mut_ptr() as *mut libc::c_char,
                            buf.len() as libc::size_t,
                        )
                    }
                }
            };
            Ok(syscall!(res)?)
        })?;

        if size == 0 {
            Ok(ListxattrReply::Count(res as u32))
        } else {
            buf.truncate(res as usize);

            if self.cfg.rewrite_security_xattrs {
                strip_xattr_prefix(&mut buf);
            }
            Ok(ListxattrReply::Names(buf))
        }
    }

    fn removexattr(&self, _ctx: Context, inode: Inode, name: &CStr) -> io::Result<()> {
        let _trace = fs_trace!(self.tag, "removexattr", inode, name);
        // We don't allow the VM to set this xattr so we also pretend there is no value associated
        // with it.
        if self.cfg.rewrite_security_xattrs && name.to_bytes().starts_with(USER_VIRTIOFS_XATTR) {
            return Err(io::Error::from_raw_os_error(libc::ENODATA));
        }

        let data = self.find_inode(inode)?;
        self.policy.check_inode_usable(data.filetype)?;
        let name = self.rewrite_xattr_name(name);

        self.with_xattr_target(&data, |target| {
            let res = match target {
                XattrTarget::Fd(fd) => {
                    // SAFETY: this doesn't modify any memory and we check the return value.
                    unsafe { libc::fremovexattr(fd, name.as_ptr()) }
                }
                XattrTarget::Path(path) => {
                    // SAFETY: this doesn't modify any memory and we check the return value.
                    unsafe { libc::removexattr(path.as_ptr(), name.as_ptr()) }
                }
            };
            syscall!(res)?;
            Ok(())
        })
    }

    fn fallocate(
        &self,
        _ctx: Context,
        inode: Inode,
        handle: Handle,
        mode: u32,
        offset: u64,
        length: u64,
    ) -> io::Result<()> {
        let _trace = fs_trace!(self.tag, "fallocate", inode, handle, mode, offset, length);

        let data: Arc<dyn AsRawDescriptor> = if self.zero_message_open.load(Ordering::Relaxed) {
            let data = self.find_inode(inode)?;

            {
                // fallocate needs a writable fd
                let mut file = data.file.lock();
                self.upgrade_inode_file(&data, &mut file, libc::O_WRONLY)?;
            }

            data
        } else {
            self.find_handle(handle, inode)?
        };

        let fd = data.as_raw_descriptor();
        // SAFETY: this doesn't modify any memory and we check the return value.
        syscall!(unsafe {
            libc::fallocate64(
                fd,
                mode as libc::c_int,
                offset as libc::off64_t,
                length as libc::off64_t,
            )
        })?;

        Ok(())
    }

    #[allow(clippy::unnecessary_cast)]
    fn ioctl<R: io::Read>(
        &self,
        ctx: Context,
        inode: Inode,
        handle: Handle,
        _flags: IoctlFlags,
        cmd: u32,
        _arg: u64,
        in_size: u32,
        out_size: u32,
        r: R,
    ) -> io::Result<IoctlReply> {
        let _trace = fs_trace!(self.tag, "ioctl", inode, handle, cmd, in_size, out_size);

        let cmd =
            IoctlCmd::from_raw(cmd).ok_or_else(|| io::Error::from_raw_os_error(libc::ENOTTY))?;
        if cmd.is_mutating() {
            self.policy.check_write()?;
        }

        match cmd {
            IoctlCmd::GetEncryptionPolicyEx => self.get_encryption_policy_ex(inode, handle, r),
            IoctlCmd::FsGetXattr => {
                if out_size < size_of::<fsxattr>() as u32 {
                    Err(io::Error::from_raw_os_error(libc::ENOMEM))
                } else {
                    self.get_fsxattr(inode, handle)
                }
            }
            IoctlCmd::FsSetXattr => {
                if in_size < size_of::<fsxattr>() as u32 {
                    Err(io::Error::from_raw_os_error(libc::EINVAL))
                } else {
                    self.set_fsxattr(ctx, inode, handle, r)
                }
            }
            IoctlCmd::GetFlags => {
                if out_size < size_of::<c_int>() as u32 {
                    Err(io::Error::from_raw_os_error(libc::ENOMEM))
                } else {
                    self.get_flags(inode, handle)
                }
            }
            IoctlCmd::SetFlags => {
                if in_size < size_of::<c_int>() as u32 {
                    Err(io::Error::from_raw_os_error(libc::ENOMEM))
                } else {
                    self.set_flags(ctx, inode, handle, r)
                }
            }
            IoctlCmd::EnableVerity => {
                if in_size < size_of::<fsverity_enable_arg>() as u32 {
                    Err(io::Error::from_raw_os_error(libc::ENOMEM))
                } else {
                    self.enable_verity(inode, handle, r)
                }
            }
            IoctlCmd::MeasureVerity => {
                if in_size < size_of::<fsverity_digest>() as u32
                    || out_size < size_of::<fsverity_digest>() as u32
                {
                    Err(io::Error::from_raw_os_error(libc::ENOMEM))
                } else {
                    self.measure_verity(inode, handle, r, out_size)
                }
            }
            // The following is ARCVM-specific ioctl
            // Refer go/remove-mount-passthrough-fuse for more design details
            #[cfg(feature = "arc_quota")]
            IoctlCmd::SetPermission => {
                if in_size != size_of::<FsPermissionDataBuffer>() as u32 {
                    Err(io::Error::from_raw_os_error(libc::EINVAL))
                } else {
                    Ok(self.set_permission_by_path(r))
                }
            }
            #[cfg(feature = "arc_quota")]
            IoctlCmd::SetPathXattr => {
                if in_size != size_of::<FsPathXattrDataBuffer>() as u32 {
                    Err(io::Error::from_raw_os_error(libc::EINVAL))
                } else {
                    Ok(self.set_xattr_by_path(r))
                }
            }
        }
    }

    fn copy_file_range(
        &self,
        ctx: Context,
        inode_src: Inode,
        handle_src: Handle,
        offset_src: u64,
        inode_dst: Inode,
        handle_dst: Handle,
        offset_dst: u64,
        length: u64,
        flags: u64,
    ) -> io::Result<usize> {
        let _trace = fs_trace!(
            self.tag,
            "copy_file_range",
            inode_src,
            handle_src,
            offset_src,
            inode_dst,
            handle_dst,
            offset_dst,
            length,
            flags
        );
        let dst_inode_data = self.find_inode(inode_dst)?;

        #[allow(unused_variables)]
        #[cfg(feature = "arc_quota")]
        let (uid, gid) = self.change_creds_for_path(&ctx, &dst_inode_data.path);
        #[cfg(feature = "fs_runtime_ugid_map")]
        let (uid, gid) = self.change_ugid_creds_for_path(&ctx, &dst_inode_data.path);
        #[cfg(not(feature = "fs_permission_translation"))]
        let (uid, gid) = (ctx.uid, ctx.gid);

        // We need to change credentials during a write so that the kernel will remove setuid or
        // setgid bits from the file if it was written to by someone other than the owner.
        let (_uid, _gid) = set_creds(uid, gid)?;
        let (src_data, dst_data): (Arc<dyn AsRawDescriptor>, Arc<dyn AsRawDescriptor>) =
            if self.zero_message_open.load(Ordering::Relaxed) {
                (self.find_inode(inode_src)?, dst_inode_data)
            } else {
                (
                    self.find_handle(handle_src, inode_src)?,
                    self.find_handle(handle_dst, inode_dst)?,
                )
            };

        let src = src_data.as_raw_descriptor();
        let dst = dst_data.as_raw_descriptor();

        Ok(syscall!(
            // SAFETY: this call is safe because it doesn't modify any memory and we
            // check the return value.
            unsafe {
                libc::syscall(
                    libc::SYS_copy_file_range,
                    src,
                    &offset_src,
                    dst,
                    &offset_dst,
                    length,
                    flags,
                )
            }
        )? as usize)
    }

    fn set_up_mapping<M: Mapper>(
        &self,
        _ctx: Context,
        inode: Self::Inode,
        _handle: Self::Handle,
        file_offset: u64,
        mem_offset: u64,
        size: usize,
        prot: u32,
        mapper: M,
    ) -> io::Result<()> {
        let _trace = fs_trace!(
            self.tag,
            "set_up_mapping",
            inode,
            file_offset,
            mem_offset,
            size,
            prot
        );
        if !self.cfg.use_dax {
            return Err(io::Error::from_raw_os_error(libc::ENOSYS));
        }

        let read = prot & libc::PROT_READ as u32 != 0;
        let write = prot & libc::PROT_WRITE as u32 != 0;
        let (mmap_flags, prot) = match (read, write) {
            (true, true) => (libc::O_RDWR, Protection::read_write()),
            (true, false) => (libc::O_RDONLY, Protection::read()),
            // Write-only is mapped to O_RDWR since mmap always requires an fd opened for reading.
            (false, true) => (libc::O_RDWR, Protection::write()),
            (false, false) => return Err(io::Error::from_raw_os_error(libc::EINVAL)),
        };

        let data = self.find_inode(inode)?;

        if self.zero_message_open.load(Ordering::Relaxed) {
            let mut file = data.file.lock();
            self.upgrade_inode_file(&data, &mut file, mmap_flags)?;
            mapper.map(mem_offset, size, file.file(), file_offset, prot)
        } else {
            let file = self.open_inode(&data, mmap_flags | libc::O_NONBLOCK)?;
            mapper.map(mem_offset, size, file.file(), file_offset, prot)
        }
    }

    fn remove_mapping<M: Mapper>(&self, msgs: &[RemoveMappingOne], mapper: M) -> io::Result<()> {
        let _trace = fs_trace!(self.tag, "remove_mapping", msgs);
        if !self.cfg.use_dax {
            return Err(io::Error::from_raw_os_error(libc::ENOSYS));
        }

        for RemoveMappingOne { moffset, len } in msgs {
            mapper.unmap(*moffset, *len)?;
        }
        Ok(())
    }

    fn atomic_open(
        &self,
        ctx: Context,
        parent: Self::Inode,
        name: &CStr,
        mode: u32,
        flags: u32,
        umask: u32,
        security_ctx: Option<&CStr>,
    ) -> io::Result<(Entry, Option<Self::Handle>, OpenOptions)> {
        validate_path_component(name)?;
        let _trace = fs_trace!(
            self.tag,
            "atomic_open",
            parent,
            name,
            mode,
            flags,
            umask,
            security_ctx
        );
        // Perform lookup but not create negative dentry
        let data = self.find_inode(parent)?;

        #[allow(unused_variables)]
        #[cfg(feature = "arc_quota")]
        let (uid, gid) = self.change_creds(&ctx, &data, name);
        #[cfg(feature = "fs_runtime_ugid_map")]
        let (uid, gid) = self.change_ugid_creds(&ctx, &data, name);
        #[cfg(not(feature = "fs_permission_translation"))]
        let (uid, gid) = (ctx.uid, ctx.gid);

        let (_uid, _gid) = set_creds(uid, gid)?;

        // This lookup serves two purposes:
        // 1. If the O_CREATE flag is not set, it retrieves the d_entry for the file.
        // 2. If the O_CREATE flag is set, it checks whether the file exists.
        let res = self.do_lookup_with_casefold_fallback(&data, name);

        if let Err(e) = res {
            if e.kind() == std::io::ErrorKind::NotFound && (flags as i32 & libc::O_CREAT) != 0 {
                // If the file did not exist & O_CREAT is set,
                // create file & set FILE_CREATED bits in open options
                //
                // `fuse::Server` lets `O_CREAT` through on a read-only file system because
                // opening a file that exists is allowed, so creating one is rejected here.
                self.policy.check_write()?;
                let (entry, handler, mut opts) =
                    self.create(ctx, parent, name, mode, flags, umask, security_ctx)?;
                opts |= OpenOptions::FILE_CREATED;
                return Ok((entry, handler, opts));
            } else if e.kind() == std::io::ErrorKind::NotFound
                && !self.cfg.negative_timeout.is_zero()
            {
                return Ok((
                    Entry::new_negative(self.cfg.negative_timeout),
                    None,
                    OpenOptions::empty(),
                ));
            }
            return Err(e);
        }

        // SAFETY: checked res is not error before
        let entry = res.unwrap();

        if (flags as i32 & (libc::O_CREAT | libc::O_EXCL)) == (libc::O_CREAT | libc::O_EXCL) {
            self.forget(ctx, entry.inode, 1);
            return Err(eexist());
        }

        if entry.attr.st_mode & libc::S_IFMT == libc::S_IFLNK && self.policy.allow_special_files() {
            return Ok((entry, None, OpenOptions::empty()));
        }

        let (handler, opts) = if self.zero_message_open.load(Ordering::Relaxed) {
            (None, OpenOptions::KEEP_CACHE)
        } else {
            let open_flags = flags & !((libc::O_CREAT | libc::O_EXCL | libc::O_NOCTTY) as u32);
            self.do_open(entry.inode, open_flags).inspect_err(|_e| {
                // Don't leak the entry.
                self.forget(ctx, entry.inode, 1);
            })?
        };
        Ok((entry, handler, opts))
    }
}

#[cfg(test)]
mod policy_tests;

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::path::Path;

    use named_lock::NamedLock;
    use tempfile::TempDir;

    use super::*;
    #[cfg(feature = "arc_quota")]
    use crate::arc_ioctl::FS_IOCTL_PATH_MAX_LEN;
    #[cfg(feature = "arc_quota")]
    use crate::arc_ioctl::FS_IOCTL_XATTR_NAME_MAX_LEN;
    #[cfg(feature = "arc_quota")]
    use crate::arc_ioctl::FS_IOCTL_XATTR_VALUE_MAX_LEN;

    pub(super) const UNITTEST_LOCK_NAME: &str = "passthroughfs_unittest_lock";

    #[test]
    fn test_passthrough_fs_allowlist() {
        let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
        let _guard = lock.lock().expect("acquire named lock");

        let temp_dir = TempDir::new().unwrap();
        create_test_data(
            &temp_dir,
            &["allowed", "blocked"],
            &["allowed/a.txt", "blocked/b.txt"],
        );

        let cfg = Default::default();
        let mut fs = PassthroughFs::new("tag", cfg).unwrap();

        let capable = FsOptions::empty();
        fs.init(capable).unwrap();

        let allowlist = Arc::new(RwLock::new(PathAllowlist::new()));
        fs.set_allowlist(Some(allowlist.clone()));

        let allowed_path = temp_dir
            .path()
            .join("allowed")
            .to_string_lossy()
            .into_owned();
        allowlist.write().unwrap().add_path(allowed_path);

        // 1. Verify Lookups of allowed paths succeed
        assert!(lookup(&fs, &temp_dir.path().join("allowed")).is_ok());
        assert!(lookup(&fs, &temp_dir.path().join("allowed/a.txt")).is_ok());

        // 2. Verify Lookups of blocked paths fail with NotFound (ENOENT)
        let blocked_err = lookup(&fs, &temp_dir.path().join("blocked"))
            .expect_err("blocked directory must not be accessible");
        assert_eq!(blocked_err.kind(), io::ErrorKind::NotFound);

        let blocked_file_err = lookup(&fs, &temp_dir.path().join("blocked/b.txt"))
            .expect_err("blocked file must not be accessible");
        assert_eq!(blocked_file_err.kind(), io::ErrorKind::NotFound);

        // 3. Verify Write/Creation of allowed paths succeed
        assert!(create(&fs, &temp_dir.path().join("allowed/new_file.txt")).is_ok());

        // 4. Verify Write/Creation inside a blocked directory fails with NotFound (because the
        //    parent directory cannot be resolved/looked up)
        let blocked_dir_write_err = create(&fs, &temp_dir.path().join("blocked/new_file.txt"))
            .expect_err("parent directory must not be lookupable");
        assert_eq!(blocked_dir_write_err.kind(), io::ErrorKind::NotFound);

        // 5. Verify Write/Creation directly in the ancestor directory (root/temp_dir) fails with
        //    PermissionDenied (EACCES)
        // (the parent directory lookup succeeds because ancestors are allowed, but the write itself
        // is blocked)
        let ancestor_write_err = create(&fs, &temp_dir.path().join("new_file_in_ancestor.txt"))
            .expect_err("ancestor directory must not be writable");
        assert_eq!(ancestor_write_err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn test_passthrough_fs_revocation() {
        let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
        let _guard = lock.lock().expect("acquire named lock");

        let temp_dir = TempDir::new().unwrap();
        create_test_data(&temp_dir, &["allowed"], &["allowed/a.txt"]);

        // Write some data to the file
        let file_path = temp_dir.path().join("allowed/a.txt");
        std::fs::write(&file_path, b"hello revocation").unwrap();

        let cfg = Default::default();
        let mut fs = PassthroughFs::new("tag", cfg).unwrap();

        let capable = FsOptions::empty();
        fs.init(capable).unwrap();

        let allowlist = Arc::new(RwLock::new(PathAllowlist::new()));
        fs.set_allowlist(Some(allowlist.clone()));

        let allowed_path = temp_dir
            .path()
            .join("allowed")
            .to_string_lossy()
            .into_owned();
        allowlist.write().unwrap().add_path(allowed_path.clone());

        // 1. Lookup & Open allowed file to get Inode and Handle
        let inode = lookup(&fs, &file_path).expect("lookup failed");
        let ctx = get_context();
        let (handle, _) = fs
            .open(ctx, inode, libc::O_RDONLY as u32)
            .expect("open failed");
        let handle = handle.expect("no handle returned");

        // 2. Remove path from allowlist
        allowlist.write().unwrap().remove_path(&allowed_path);

        // 3. Verify that reading from the already open handle still succeeds
        struct DummyWriter {
            data: Vec<u8>,
        }
        impl io::Write for DummyWriter {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.data.extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        impl ZeroCopyWriter for DummyWriter {
            fn write_from(&mut self, f: &mut File, count: usize, off: u64) -> io::Result<usize> {
                use std::os::unix::fs::FileExt;
                let mut buf = vec![0; count];
                let n = f.read_at(&mut buf, off)?;
                self.data.extend_from_slice(&buf[..n]);
                Ok(n)
            }
        }

        let mut writer = DummyWriter { data: Vec::new() };
        let read_bytes = fs
            .read(
                ctx,
                inode,
                handle,
                &mut writer,
                16,
                0,
                None,
                libc::O_RDONLY as u32,
            )
            .expect("read failed");

        assert_eq!(read_bytes, 16);
        assert_eq!(writer.data, b"hello revocation");

        // 4. Verify that new lookup of the file now fails
        let lookup_res = lookup(&fs, &file_path);
        assert!(lookup_res.is_err());
        assert_eq!(lookup_res.unwrap_err().kind(), io::ErrorKind::NotFound);
    }

    // Create an instance of `Context` with valid uid, gid, and pid.
    // The correct ids are necessary for test cases where new files are created.
    pub(super) fn get_context() -> Context {
        // SAFETY: both calls take no parameters and only return an integer value. The kernel also
        // guarantees that they can never fail.
        let uid = unsafe { libc::syscall(SYS_GETEUID) as libc::uid_t };
        // SAFETY: both calls take no parameters and only return an integer value. The kernel also
        // guarantees that they can never fail.
        let gid = unsafe { libc::syscall(SYS_GETEGID) as libc::gid_t };
        let pid = std::process::id() as libc::pid_t;
        Context { uid, gid, pid }
    }

    /// Creates the given directories and files under `temp_dir`.
    fn create_test_data(temp_dir: &TempDir, dirs: &[&str], files: &[&str]) {
        let path = temp_dir.path();

        for d in dirs {
            std::fs::create_dir_all(path.join(d)).unwrap();
        }

        for f in files {
            File::create(path.join(f)).unwrap();
        }
    }

    /// Looks up the given `path` in `fs`.
    fn lookup(fs: &PassthroughFs, path: &Path) -> io::Result<Inode> {
        let mut inode = 1;
        let ctx = get_context();
        for name in path.iter().filter(|&name| name != "/") {
            let name = CString::new(name.to_str().unwrap()).unwrap();
            let ent = match fs.lookup(ctx, inode, &name) {
                Ok(ent) => ent,
                Err(e) => {
                    return Err(e);
                }
            };
            inode = ent.inode;
        }
        Ok(inode)
    }

    /// Looks up the given `path` in `fs`.
    #[cfg(feature = "arc_quota")]
    fn lookup_ent(fs: &PassthroughFs, path: &Path) -> io::Result<Entry> {
        let mut inode = 1;
        let ctx = get_context();
        let mut entry = Entry::new_negative(Duration::from_secs(10));
        for name in path.iter().filter(|&name| name != "/") {
            let name = CString::new(name.to_str().unwrap()).unwrap();
            entry = match fs.lookup(ctx, inode, &name) {
                Ok(ent) => ent,
                Err(e) => {
                    return Err(e);
                }
            };
            inode = entry.inode;
        }
        Ok(entry)
    }

    /// Creates a file at the given `path`.
    fn create(fs: &PassthroughFs, path: &Path) -> io::Result<Entry> {
        let parent = path.parent().unwrap();
        let filename = CString::new(path.file_name().unwrap().to_str().unwrap()).unwrap();
        let parent_inode = lookup(fs, parent)?;
        let ctx = get_context();
        let security_ctx = None;
        fs.create(
            ctx,
            parent_inode,
            &filename,
            0o666,
            libc::O_RDWR as u32,
            0,
            security_ctx,
        )
        .map(|(entry, _, _)| entry)
    }

    /// Removes a file at the given `path`.
    fn unlink(fs: &PassthroughFs, path: &Path) -> io::Result<()> {
        let parent = path.parent().unwrap();
        let filename = CString::new(path.file_name().unwrap().to_str().unwrap()).unwrap();
        let parent_inode = lookup(fs, parent)?;
        let ctx = get_context();
        fs.unlink(ctx, parent_inode, &filename)
    }

    /// Forgets cache.
    fn forget(fs: &PassthroughFs, path: &Path) -> io::Result<()> {
        let ctx = get_context();
        let inode = lookup(fs, path)?;
        // Pass `u64::MAX` to ensure that the refcount goes to 0 and we forget inode.
        fs.forget(ctx, inode, u64::MAX);
        Ok(())
    }

    /// Looks up and open the given `path` in `fs`.
    fn atomic_open(
        fs: &PassthroughFs,
        path: &Path,
        mode: u32,
        flags: u32,
        umask: u32,
        security_ctx: Option<&CStr>,
    ) -> io::Result<(Entry, Option<Handle>, OpenOptions)> {
        let mut inode = 1;
        let ctx = get_context();

        let path_vec: Vec<_> = path.iter().filter(|&name| name != "/").collect();
        let vec_len = path_vec.len();

        // Do lookup before util (vec_len-1)-th pathname, this operation is to simulate
        // the behavior of VFS, since when VFS call atomic_open only at last look up.
        for name in &path_vec[0..vec_len - 1] {
            let name = CString::new(name.to_str().unwrap()).unwrap();
            let ent = fs.lookup(ctx, inode, &name)?;
            inode = ent.inode;
        }

        let name = CString::new(path_vec[vec_len - 1].to_str().unwrap()).unwrap();

        fs.atomic_open(ctx, inode, &name, mode, flags, umask, security_ctx)
    }

    fn symlink(
        fs: &PassthroughFs,
        linkname: &Path,
        path: &Path,
        security_ctx: Option<&CStr>,
    ) -> io::Result<Entry> {
        let parent = path.parent().unwrap();
        let filename = CString::new(path.file_name().unwrap().to_str().unwrap()).unwrap();
        let parent_inode = lookup(fs, parent)?;
        let ctx = get_context();
        let linkname = CString::new(linkname.to_str().unwrap()).unwrap();
        fs.symlink(ctx, &linkname, parent_inode, &filename, security_ctx)
    }

    // In this ioctl inode,handle,flags,arg and out_size is irrelavant, set to empty value.
    #[cfg(feature = "arc_quota")]
    fn fs_ioc_setpermission<R: io::Read>(
        fs: &PassthroughFs,
        in_size: u32,
        r: R,
    ) -> io::Result<IoctlReply> {
        let ctx = get_context();
        fs.ioctl(
            ctx,
            0,
            0,
            IoctlFlags::empty(),
            FS_IOC_SETPERMISSION as u32,
            0,
            in_size,
            0,
            r,
        )
    }

    // In this ioctl inode,handle,flags,arg and out_size is irrelavant, set to empty value.
    #[cfg(feature = "arc_quota")]
    fn fs_ioc_setpathxattr<R: io::Read>(
        fs: &PassthroughFs,
        in_size: u32,
        r: R,
    ) -> io::Result<IoctlReply> {
        let ctx = get_context();
        fs.ioctl(
            ctx,
            0,
            0,
            IoctlFlags::empty(),
            FS_IOC_SETPATHXATTR as u32,
            0,
            in_size,
            0,
            r,
        )
    }

    #[test]
    fn rewrite_xattr_names() {
        // Since PassthroughFs may executes process-wide operations such as `fchdir`, acquire
        // `NamedLock` before starting each unit test creating a `PassthroughFs` instance.
        let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
        let _guard = lock.lock().expect("acquire named lock");

        let cfg = Config {
            rewrite_security_xattrs: true,
            ..Default::default()
        };

        let p = PassthroughFs::new("tag", cfg).expect("Failed to create PassthroughFs");

        // Selinux shouldn't get overwritten.
        let selinux = c"security.selinux";
        assert_eq!(p.rewrite_xattr_name(selinux).to_bytes(), selinux.to_bytes());

        // user, trusted, and system should not be changed either.
        let user = c"user.foobar";
        assert_eq!(p.rewrite_xattr_name(user).to_bytes(), user.to_bytes());
        let trusted = c"trusted.foobar";
        assert_eq!(p.rewrite_xattr_name(trusted).to_bytes(), trusted.to_bytes());
        let system = c"system.foobar";
        assert_eq!(p.rewrite_xattr_name(system).to_bytes(), system.to_bytes());

        // sehash should be re-written.
        let sehash = c"security.sehash";
        assert_eq!(
            p.rewrite_xattr_name(sehash).to_bytes(),
            b"user.virtiofs.security.sehash"
        );
    }

    #[test]
    fn strip_xattr_names() {
        let only_nuls = b"\0\0\0\0\0";
        let mut actual = only_nuls.to_vec();
        strip_xattr_prefix(&mut actual);
        assert_eq!(&actual[..], &only_nuls[..]);

        let no_nuls = b"security.sehashuser.virtiofs";
        let mut actual = no_nuls.to_vec();
        strip_xattr_prefix(&mut actual);
        assert_eq!(&actual[..], &no_nuls[..]);

        let empty = b"";
        let mut actual = empty.to_vec();
        strip_xattr_prefix(&mut actual);
        assert_eq!(&actual[..], &empty[..]);

        let no_strippable_names = b"security.selinux\0user.foobar\0system.test\0";
        let mut actual = no_strippable_names.to_vec();
        strip_xattr_prefix(&mut actual);
        assert_eq!(&actual[..], &no_strippable_names[..]);

        let only_strippable_names = b"user.virtiofs.security.sehash\0user.virtiofs.security.wat\0";
        let mut actual = only_strippable_names.to_vec();
        strip_xattr_prefix(&mut actual);
        assert_eq!(&actual[..], b"security.sehash\0security.wat\0");

        let mixed_names = b"user.virtiofs.security.sehash\0security.selinux\0user.virtiofs.security.wat\0user.foobar\0";
        let mut actual = mixed_names.to_vec();
        strip_xattr_prefix(&mut actual);
        let expected = b"security.sehash\0security.selinux\0security.wat\0user.foobar\0";
        assert_eq!(&actual[..], &expected[..]);

        let no_nul_with_prefix = b"user.virtiofs.security.sehash";
        let mut actual = no_nul_with_prefix.to_vec();
        strip_xattr_prefix(&mut actual);
        assert_eq!(&actual[..], b"security.sehash");
    }

    #[test]
    fn lookup_files() {
        // Since PassthroughFs may executes process-wide operations such as `fchdir`, acquire
        // `NamedLock` before starting each unit test creating a `PassthroughFs` instance.
        let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
        let _guard = lock.lock().expect("acquire named lock");

        let temp_dir = TempDir::new().unwrap();
        create_test_data(&temp_dir, &["dir"], &["a.txt", "dir/b.txt"]);

        let cfg = Default::default();
        let fs = PassthroughFs::new("tag", cfg).unwrap();

        let capable = FsOptions::empty();
        fs.init(capable).unwrap();

        assert!(lookup(&fs, &temp_dir.path().join("a.txt")).is_ok());
        assert!(lookup(&fs, &temp_dir.path().join("dir")).is_ok());
        assert!(lookup(&fs, &temp_dir.path().join("dir/b.txt")).is_ok());

        assert_eq!(
            lookup(&fs, &temp_dir.path().join("nonexistent-file"))
                .expect_err("file must not exist")
                .kind(),
            io::ErrorKind::NotFound
        );
        // "A.txt" is different from "a.txt".
        assert_eq!(
            lookup(&fs, &temp_dir.path().join("A.txt"))
                .expect_err("file must not exist")
                .kind(),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn lookup_files_ascii_casefold() {
        // Since PassthroughFs may executes process-wide operations such as `fchdir`, acquire
        // `NamedLock` before starting each unit test creating a `PassthroughFs` instance.
        let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
        let _guard = lock.lock().expect("acquire named lock");

        let temp_dir = TempDir::new().unwrap();
        create_test_data(&temp_dir, &["dir"], &["a.txt", "dir/b.txt"]);

        let cfg = Config {
            ascii_casefold: true,
            ..Default::default()
        };
        let fs = PassthroughFs::new("tag", cfg).unwrap();

        let capable = FsOptions::empty();
        fs.init(capable).unwrap();

        // Ensure that "A.txt" is equated with "a.txt".
        let a_inode = lookup(&fs, &temp_dir.path().join("a.txt")).expect("a.txt must be found");
        assert_eq!(
            lookup(&fs, &temp_dir.path().join("A.txt")).expect("A.txt must exist"),
            a_inode
        );

        let dir_inode = lookup(&fs, &temp_dir.path().join("dir")).expect("dir must be found");
        assert_eq!(
            lookup(&fs, &temp_dir.path().join("DiR")).expect("DiR must exist"),
            dir_inode
        );

        let b_inode =
            lookup(&fs, &temp_dir.path().join("dir/b.txt")).expect("dir/b.txt must be found");
        assert_eq!(
            lookup(&fs, &temp_dir.path().join("dIr/B.TxT")).expect("dIr/B.TxT must exist"),
            b_inode
        );

        assert_eq!(
            lookup(&fs, &temp_dir.path().join("nonexistent-file"))
                .expect_err("file must not exist")
                .kind(),
            io::ErrorKind::NotFound
        );
    }

    fn test_create_and_remove(ascii_casefold: bool) {
        // Since PassthroughFs may executes process-wide operations such as `fchdir`, acquire
        // `NamedLock` before starting each unit test creating a `PassthroughFs` instance.
        let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
        let _guard = lock.lock().expect("acquire named lock");

        let temp_dir = TempDir::new().unwrap();
        let timeout = Duration::from_millis(10);
        let cfg = Config {
            timeout,
            cache_policy: CachePolicy::Auto,
            ascii_casefold,
            ..Default::default()
        };
        let fs = PassthroughFs::new("tag", cfg).unwrap();

        let capable = FsOptions::empty();
        fs.init(capable).unwrap();

        // Create a.txt and b.txt.
        let a_path = temp_dir.path().join("a.txt");
        let b_path = temp_dir.path().join("b.txt");
        let a_entry = create(&fs, &a_path).expect("create a.txt");
        let b_entry = create(&fs, &b_path).expect("create b.txt");
        assert_eq!(
            a_entry.inode,
            lookup(&fs, &a_path).expect("lookup a.txt"),
            "Created file 'a.txt' must be looked up"
        );
        assert_eq!(
            b_entry.inode,
            lookup(&fs, &b_path).expect("lookup b.txt"),
            "Created file 'b.txt' must be looked up"
        );

        // Remove a.txt only
        unlink(&fs, &a_path).expect("Remove");
        assert_eq!(
            lookup(&fs, &a_path)
                .expect_err("file must not exist")
                .kind(),
            io::ErrorKind::NotFound,
            "a.txt must be removed"
        );
        // "A.TXT" must not be found regardless of whether casefold is enabled or not.
        let upper_a_path = temp_dir.path().join("A.TXT");
        assert_eq!(
            lookup(&fs, &upper_a_path)
                .expect_err("file must not exist")
                .kind(),
            io::ErrorKind::NotFound,
            "A.txt must be removed"
        );

        // Check if the host file system doesn't have a.txt but does b.txt.
        assert!(!a_path.exists(), "a.txt must be removed");
        assert!(b_path.exists(), "b.txt must exist");
    }

    #[test]
    fn create_and_remove() {
        test_create_and_remove(false /* casefold */);
    }

    #[test]
    fn create_and_remove_casefold() {
        test_create_and_remove(true /* casefold */);
    }

    fn test_create_and_forget(ascii_casefold: bool) {
        // Since PassthroughFs may executes process-wide operations such as `fchdir`, acquire
        // `NamedLock` before starting each unit test creating a `PassthroughFs` instance.
        let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
        let _guard = lock.lock().expect("acquire named lock");

        let temp_dir = TempDir::new().unwrap();
        let timeout = Duration::from_millis(10);
        let cfg = Config {
            timeout,
            cache_policy: CachePolicy::Auto,
            ascii_casefold,
            ..Default::default()
        };
        let fs = PassthroughFs::new("tag", cfg).unwrap();

        let capable = FsOptions::empty();
        fs.init(capable).unwrap();

        // Create a.txt.
        let a_path = temp_dir.path().join("a.txt");
        let a_entry = create(&fs, &a_path).expect("create a.txt");
        assert_eq!(
            a_entry.inode,
            lookup(&fs, &a_path).expect("lookup a.txt"),
            "Created file 'a.txt' must be looked up"
        );

        // Forget a.txt's inode from PassthroughFs's internal cache.
        forget(&fs, &a_path).expect("forget a.txt");

        if ascii_casefold {
            let upper_a_path = temp_dir.path().join("A.TXT");
            let new_a_inode = lookup(&fs, &upper_a_path).expect("lookup a.txt");
            assert_ne!(
                a_entry.inode, new_a_inode,
                "inode must be changed after forget()"
            );
            assert_eq!(
                new_a_inode,
                lookup(&fs, &a_path).expect("lookup a.txt"),
                "inode must be same for a.txt and A.TXT"
            );
        } else {
            assert_ne!(
                a_entry.inode,
                lookup(&fs, &a_path).expect("lookup a.txt"),
                "inode must be changed after forget()"
            );
        }
    }

    #[test]
    fn create_and_forget() {
        test_create_and_forget(false /* ascii_casefold */);
    }

    #[test]
    fn create_and_forget_casefold() {
        test_create_and_forget(true /* ascii_casefold */);
    }

    #[test]
    fn casefold_lookup_cache() {
        let temp_dir = TempDir::new().unwrap();
        // Prepare `a.txt` before starting the test.
        create_test_data(&temp_dir, &[], &["a.txt"]);

        let cfg = Config {
            ascii_casefold: true,
            ..Default::default()
        };
        let fs = PassthroughFs::new("tag", cfg).unwrap();

        let capable = FsOptions::empty();
        fs.init(capable).unwrap();

        let parent = lookup(&fs, temp_dir.path()).expect("lookup temp_dir");

        // Since `a.txt` exists, "A.TXT" must exist.
        let large_a_path = temp_dir.path().join("A.TXT");
        // Looking up "A.TXT" must create a CasefoldCache entry.
        lookup(&fs, &large_a_path).expect("A.TXT must exist");
        assert!(fs.exists_in_casefold_cache(parent, &CString::new("A.TXT").unwrap()));

        // Create b.txt.
        let b_path = temp_dir.path().join("b.txt");
        create(&fs, &b_path).expect("create b.txt");
        // Then, b.txt must exists in the cache.
        assert!(fs.exists_in_casefold_cache(parent, &CString::new("B.TXT").unwrap()));
        // When removing b.txt, it must be removed from the cache as well.
        unlink(&fs, &b_path).expect("remove b.txt");
        assert!(!fs.exists_in_casefold_cache(parent, &CString::new("B.TXT").unwrap()));
    }

    #[test]
    fn lookup_negative_cache() {
        let temp_dir = TempDir::new().unwrap();
        // Prepare `a.txt` before starting the test.
        create_test_data(&temp_dir, &[], &[]);

        let cfg = Config {
            negative_timeout: Duration::from_secs(5),
            ..Default::default()
        };
        let fs = PassthroughFs::new("tag", cfg).unwrap();

        let capable = FsOptions::empty();
        fs.init(capable).unwrap();

        let a_path = temp_dir.path().join("a.txt");
        // a.txt hasn't existed yet.
        // Since negative_timeout is enabled, success with inode=0 is expected.
        assert_eq!(
            0,
            lookup(&fs, &a_path).expect("lookup a.txt"),
            "Entry with inode=0 is expected for non-existing file 'a.txt'"
        );
        // Create a.txt
        let a_entry = create(&fs, &a_path).expect("create a.txt");
        assert_eq!(
            a_entry.inode,
            lookup(&fs, &a_path).expect("lookup a.txt"),
            "Created file 'a.txt' must be looked up"
        );
        // Remove a.txt
        unlink(&fs, &a_path).expect("Remove");
        assert_eq!(
            0,
            lookup(&fs, &a_path).expect("lookup a.txt"),
            "Entry with inode=0 is expected for the removed file 'a.txt'"
        );
    }
    #[test]
    fn test_atomic_open_existing_file() {
        atomic_open_existing_file(false);
    }

    #[test]
    fn test_atomic_open_existing_file_zero_message() {
        atomic_open_existing_file(true);
    }

    fn atomic_open_existing_file(zero_message_open: bool) {
        // Since PassthroughFs may executes process-wide operations such as `fchdir`, acquire
        // `NamedLock` before starting each unit test creating a `PassthroughFs` instance.
        let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
        let _guard = lock.lock().expect("acquire named lock");

        let temp_dir = TempDir::new().unwrap();
        create_test_data(&temp_dir, &["dir"], &["a.txt", "dir/b.txt", "dir/c.txt"]);

        let cache_policy = match zero_message_open {
            true => CachePolicy::Always,
            false => CachePolicy::Auto,
        };

        let cfg = Config {
            cache_policy,
            ..Default::default()
        };
        let fs = PassthroughFs::new("tag", cfg).unwrap();

        let capable = FsOptions::ZERO_MESSAGE_OPEN;
        fs.init(capable).unwrap();

        // atomic_open with flag O_RDWR, should return positive dentry and file handler
        let res = atomic_open(
            &fs,
            &temp_dir.path().join("a.txt"),
            0o666,
            libc::O_RDWR as u32,
            0,
            None,
        );
        assert!(res.is_ok());
        let (entry, handler, open_options) = res.unwrap();
        assert_ne!(entry.inode, 0);

        if zero_message_open {
            assert!(handler.is_none());
            assert_eq!(open_options, OpenOptions::KEEP_CACHE);
        } else {
            assert!(handler.is_some());
            assert_ne!(
                open_options & OpenOptions::FILE_CREATED,
                OpenOptions::FILE_CREATED
            );
        }

        // atomic_open with flag O_RDWR |  O_CREATE, should return positive dentry and file handler
        let res = atomic_open(
            &fs,
            &temp_dir.path().join("dir/b.txt"),
            0o666,
            (libc::O_RDWR | libc::O_CREAT) as u32,
            0,
            None,
        );
        assert!(res.is_ok());
        let (entry, handler, open_options) = res.unwrap();
        assert_ne!(entry.inode, 0);

        if zero_message_open {
            assert!(handler.is_none());
            assert_eq!(open_options, OpenOptions::KEEP_CACHE);
        } else {
            assert!(handler.is_some());
            assert_ne!(
                open_options & OpenOptions::FILE_CREATED,
                OpenOptions::FILE_CREATED
            );
        }

        // atomic_open with flag O_RDWR | O_CREATE | O_EXCL, should return positive dentry and file
        // handler
        let res = atomic_open(
            &fs,
            &temp_dir.path().join("dir/c.txt"),
            0o666,
            (libc::O_RDWR | libc::O_CREAT | libc::O_EXCL) as u32,
            0,
            None,
        );
        assert!(res.is_err());
        let err_kind = res.unwrap_err().kind();
        assert_eq!(err_kind, io::ErrorKind::AlreadyExists);
    }

    #[test]
    fn test_atomic_open_non_existing_file() {
        atomic_open_non_existing_file(false);
    }

    #[test]
    fn test_atomic_open_non_existing_file_zero_message() {
        atomic_open_non_existing_file(true);
    }

    fn atomic_open_non_existing_file(zero_message_open: bool) {
        // Since PassthroughFs may executes process-wide operations such as `fchdir`, acquire
        // `NamedLock` before starting each unit test creating a `PassthroughFs` instance.
        let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
        let _guard = lock.lock().expect("acquire named lock");

        let temp_dir = TempDir::new().unwrap();

        let cache_policy = match zero_message_open {
            true => CachePolicy::Always,
            false => CachePolicy::Auto,
        };

        let cfg = Config {
            cache_policy,
            ..Default::default()
        };
        let fs = PassthroughFs::new("tag", cfg).unwrap();

        let capable = FsOptions::ZERO_MESSAGE_OPEN;
        fs.init(capable).unwrap();

        // atomic_open with flag O_RDWR, should return NO_EXIST error
        let res = atomic_open(
            &fs,
            &temp_dir.path().join("a.txt"),
            0o666,
            libc::O_RDWR as u32,
            0,
            None,
        );
        assert!(res.is_err());
        let err_kind = res.unwrap_err().kind();
        assert_eq!(err_kind, io::ErrorKind::NotFound);

        // atomic_open with flag O_RDWR | O_CREATE, should return positive dentry and file handler
        let res = atomic_open(
            &fs,
            &temp_dir.path().join("b.txt"),
            0o666,
            (libc::O_RDWR | libc::O_CREAT) as u32,
            0,
            None,
        );
        assert!(res.is_ok());
        let (entry, handler, open_options) = res.unwrap();
        assert_ne!(entry.inode, 0);

        if zero_message_open {
            assert!(handler.is_none());
            assert_eq!(
                open_options & OpenOptions::KEEP_CACHE,
                OpenOptions::KEEP_CACHE
            );
        } else {
            assert!(handler.is_some());
        }
        assert_eq!(
            open_options & OpenOptions::FILE_CREATED,
            OpenOptions::FILE_CREATED
        );
    }

    #[test]
    fn atomic_open_symbol_link() {
        // Since PassthroughFs may executes process-wide operations such as `fchdir`, acquire
        // `NamedLock` before starting each unit test creating a `PassthroughFs` instance.
        let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
        let _guard = lock.lock().expect("acquire named lock");

        let temp_dir = TempDir::new().unwrap();
        create_test_data(&temp_dir, &["dir"], &["a.txt"]);

        let cfg = Default::default();
        let fs = PassthroughFs::new("tag", cfg).unwrap();

        let capable = FsOptions::empty();
        fs.init(capable).unwrap();

        // atomic open the link destination file
        let res_dst = atomic_open(
            &fs,
            &temp_dir.path().join("a.txt"),
            0o666,
            libc::O_RDWR as u32,
            0,
            None,
        );
        assert!(res_dst.is_ok());
        let (entry_dst, handler_dst, _) = res_dst.unwrap();
        assert_ne!(entry_dst.inode, 0);
        assert!(handler_dst.is_some());

        // create depth 1 symbol link
        let sym1_res = symlink(
            &fs,
            &temp_dir.path().join("a.txt"),
            &temp_dir.path().join("blink"),
            None,
        );
        assert!(sym1_res.is_ok());
        let sym1_entry = sym1_res.unwrap();
        assert_ne!(sym1_entry.inode, 0);

        // atomic_open symbol link, should return dentry with no handler
        let res = atomic_open(
            &fs,
            &temp_dir.path().join("blink"),
            0o666,
            libc::O_RDWR as u32,
            0,
            None,
        );
        assert!(res.is_ok());
        let (entry, handler, open_options) = res.unwrap();
        assert_eq!(entry.inode, sym1_entry.inode);
        assert!(handler.is_none());
        assert_eq!(open_options, OpenOptions::empty());

        // delete link destination
        unlink(&fs, &temp_dir.path().join("a.txt")).expect("Remove");
        assert_eq!(
            lookup(&fs, &temp_dir.path().join("a.txt"))
                .expect_err("file must not exist")
                .kind(),
            io::ErrorKind::NotFound,
            "a.txt must be removed"
        );

        // after link destination removed, should still return valid dentry
        let res = atomic_open(
            &fs,
            &temp_dir.path().join("blink"),
            0o666,
            libc::O_RDWR as u32,
            0,
            None,
        );
        assert!(res.is_ok());
        let (entry, handler, open_options) = res.unwrap();
        assert_eq!(entry.inode, sym1_entry.inode);
        assert!(handler.is_none());
        assert_eq!(open_options, OpenOptions::empty());
    }

    #[test]
    #[cfg(feature = "arc_quota")]
    fn set_permission_ioctl_valid_data() {
        // Since PassthroughFs may executes process-wide operations such as `fchdir`, acquire
        // `NamedLock` before starting each unit test creating a `PassthroughFs` instance.
        let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
        let _guard = lock.lock().expect("acquire named lock");

        let cfg = Config {
            max_dynamic_perm: 1,
            ..Default::default()
        };
        let p = PassthroughFs::new("tag", cfg).expect("Failed to create PassthroughFs");

        let perm_path_string = String::from("/test");
        let fs_permission_data_buffer = FsPermissionDataBuffer {
            guest_uid: 1,
            guest_gid: 2,
            host_uid: 3,
            host_gid: 4,
            umask: 5,
            pad: 0,
            perm_path: {
                let mut perm_path: [u8; FS_IOCTL_PATH_MAX_LEN] = [0; FS_IOCTL_PATH_MAX_LEN];
                perm_path[..perm_path_string.len()].copy_from_slice(perm_path_string.as_bytes());
                perm_path
            },
        };
        let r = std::io::Cursor::new(fs_permission_data_buffer.as_bytes());

        let res = fs_ioc_setpermission(
            &p,
            mem::size_of_val(&fs_permission_data_buffer) as u32,
            r.clone(),
        )
        .expect("valid input should get IoctlReply");
        assert!(matches!(res, IoctlReply::Done(Ok(data)) if data.is_empty()));

        let read_guard = p
            .permission_paths
            .read()
            .expect("read permission_paths failed");
        let permission_data = read_guard
            .first()
            .expect("permission path should not be empty");

        // Check expected data item is added to permission_paths.
        let expected_data = PermissionData {
            guest_uid: 1,
            guest_gid: 2,
            host_uid: 3,
            host_gid: 4,
            umask: 5,
            perm_path: perm_path_string,
        };
        assert_eq!(*permission_data, expected_data);

        // Second ioctl should not succeed since max_dynamic_perm is set to 1
        let res = fs_ioc_setpermission(
            &p,
            mem::size_of_val(&fs_permission_data_buffer) as u32,
            r.clone(),
        )
        .expect("valid input should get IoctlReply");
        assert!(
            matches!(res, IoctlReply::Done(Err(err)) if err.raw_os_error().is_some_and(|errno| {
                errno == libc::EPERM
            }))
        );
    }

    #[test]
    #[cfg(feature = "arc_quota")]
    fn set_permission_ioctl_invalid_data() {
        // Since PassthroughFs may executes process-wide operations such as `fchdir`, acquire
        // `NamedLock` before starting each unit test creating a `PassthroughFs` instance.
        let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
        let _guard = lock.lock().expect("acquire named lock");

        let cfg = Config {
            max_dynamic_perm: 1,
            ..Default::default()
        };
        let p = PassthroughFs::new("tag", cfg).expect("Failed to create PassthroughFs");

        // The perm_path is not valid since it does not start with /.
        let perm_path_string = String::from("test");
        let fs_permission_data_buffer = FsPermissionDataBuffer {
            guest_uid: 1,
            guest_gid: 2,
            host_uid: 3,
            host_gid: 4,
            umask: 5,
            pad: 0,
            perm_path: {
                let mut perm_path: [u8; FS_IOCTL_PATH_MAX_LEN] = [0; FS_IOCTL_PATH_MAX_LEN];
                perm_path[..perm_path_string.len()].copy_from_slice(perm_path_string.as_bytes());
                perm_path
            },
        };

        let r = std::io::Cursor::new(fs_permission_data_buffer.as_bytes());
        // In this ioctl inode,handle,flags,arg and out_size is irrelavant, set to empty value.
        // This call is supposed to get EINVAL ioctlReply, since the perm_path is invalid.
        let res = fs_ioc_setpermission(&p, mem::size_of_val(&fs_permission_data_buffer) as u32, r)
            .expect("invalid perm_path should get IoctlReply");
        assert!(
            matches!(res, IoctlReply::Done(Err(err)) if err.raw_os_error().is_some_and(|errno| {
                errno == libc::EINVAL
            }))
        );

        let fake_data_buffer: [u8; 128] = [0; 128];
        let r = std::io::Cursor::new(fake_data_buffer.as_bytes());

        // This call is supposed to get EINVAL ioctlReply, since the in_size is not the size of
        // struct FsPermissionDataBuffer.
        let res = fs_ioc_setpermission(&p, mem::size_of_val(&fake_data_buffer) as u32, r)
            .expect_err("invalid in_size should get Error");
        assert!(res
            .raw_os_error()
            .is_some_and(|errno| { errno == libc::EINVAL }));
    }

    #[test]
    #[cfg(feature = "arc_quota")]
    fn permission_data_path_matching() {
        let ctx = get_context();
        let temp_dir = TempDir::new().unwrap();
        // Prepare `a.txt` before starting the test.
        create_test_data(&temp_dir, &["dir"], &["a.txt", "dir/a.txt"]);

        let cfg = Config {
            max_dynamic_perm: 1,
            ..Default::default()
        };
        let fs = PassthroughFs::new("tag", cfg).unwrap();

        let capable = FsOptions::empty();
        fs.init(capable).unwrap();

        const BY_PATH_UID: u32 = 655360;
        const BY_PATH_GID: u32 = 655361;
        const BY_PATH_UMASK: u32 = 0o007;

        let dir_path = temp_dir.path().join("dir");
        let permission_data = PermissionData {
            guest_uid: BY_PATH_UID,
            guest_gid: BY_PATH_GID,
            host_uid: ctx.uid,
            host_gid: ctx.gid,
            umask: BY_PATH_UMASK,
            perm_path: dir_path.to_string_lossy().into_owned(),
        };
        fs.permission_paths
            .write()
            .expect("permission_path lock must be acquired")
            .push(permission_data);

        // a_path is the path with out set permission by path
        let a_path = temp_dir.path().join("a.txt");
        let in_dir_a_path = dir_path.join("a.txt");

        // a.txt should not be set with guest_uid/guest_uid/umask by path
        let a_entry = lookup_ent(&fs, &a_path).expect("a.txt must exist");
        assert_ne!(a_entry.attr.st_uid, BY_PATH_UID);
        assert_ne!(a_entry.attr.st_gid, BY_PATH_GID);

        // a.txt in dir should be set guest_uid/guest_uid/umask by path
        let in_dir_a_entry = lookup_ent(&fs, &in_dir_a_path).expect("dir/a.txt must exist");
        assert_eq!(in_dir_a_entry.attr.st_uid, BY_PATH_UID);
        assert_eq!(in_dir_a_entry.attr.st_gid, BY_PATH_GID);
        assert_eq!(in_dir_a_entry.attr.st_mode & 0o777, !BY_PATH_UMASK & 0o777);

        // Create dir/b.txt.
        let in_dir_b_path = dir_path.join("b.txt");
        create(&fs, &in_dir_b_path).expect("create b.txt");

        // newly created b.txt in dir should be set guest_uid/guest_uid/umask by path
        let in_dir_b_entry = lookup_ent(&fs, &in_dir_a_path).expect("dir/b.txt must exist");
        assert_eq!(in_dir_b_entry.attr.st_uid, BY_PATH_UID);
        assert_eq!(in_dir_b_entry.attr.st_gid, BY_PATH_GID);
        assert_eq!(in_dir_b_entry.attr.st_mode & 0o777, !BY_PATH_UMASK & 0o777);
    }

    #[test]
    #[cfg(feature = "fs_permission_translation")]
    fn test_copy_file_range_path_mapping() {
        let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
        let _guard = lock.lock().expect("acquire named lock");

        let real_ctx = get_context();
        let temp_dir = TempDir::new().unwrap();
        let dir_path = temp_dir.path().join("dir");
        create_test_data(&temp_dir, &["dir"], &["src.txt", "dir/dst.txt"]);

        let cfg = Config {
            ..Default::default()
        };
        let fs = PassthroughFs::new("tag", cfg).unwrap();
        fs.init(FsOptions::empty()).unwrap();

        // Use a fake UID in the context that would normally fail set_creds()
        let mut fake_ctx = real_ctx;
        fake_ctx.uid = 9999;
        fake_ctx.gid = 9999;

        // Create mapping: mapping the fake guest UID to the REAL host UID.
        // If the mapping works, copy_file_range will use real_ctx.uid and succeed.
        // If the mapping is ignored, it will use fake_ctx.uid (9999) and set_creds will fail with
        // EPERM.
        let permission_data = PermissionData {
            guest_uid: fake_ctx.uid,
            guest_gid: fake_ctx.gid,
            host_uid: real_ctx.uid,
            host_gid: real_ctx.gid,
            umask: 0,
            perm_path: dir_path.to_string_lossy().into_owned(),
        };
        fs.permission_paths.write().unwrap().push(permission_data);

        let src_path = temp_dir.path().join("src.txt");
        let dst_path = dir_path.join("dst.txt");

        std::fs::write(&src_path, b"hello world").unwrap();

        let src_inode = lookup(&fs, &src_path).unwrap();
        let dst_inode = lookup(&fs, &dst_path).unwrap();

        // Open files to get handles.
        // Note: we use real_ctx here to ensure file handles are opened successfully.
        // The copy_file_range call itself will use fake_ctx.
        let (src_handle, _) = fs
            .open(real_ctx, src_inode, libc::O_RDONLY as u32)
            .expect("open src");
        let (dst_handle, _) = fs
            .open(real_ctx, dst_inode, libc::O_WRONLY as u32)
            .expect("open dst");

        let src_handle = src_handle.unwrap();
        let dst_handle = dst_handle.unwrap();

        // Execute copy_file_range with fake_ctx.
        // This will only succeed if change_creds_for_path correctly translates 9999 -> real_uid.
        let result = fs.copy_file_range(
            fake_ctx, src_inode, src_handle, 0, dst_inode, dst_handle, 0, 5, 0,
        );

        assert!(
            result.is_ok(),
            "copy_file_range failed: {:?}. Mapping might not be applied.",
            result.err()
        );
        assert_eq!(result.unwrap(), 5);

        let content = std::fs::read(&dst_path).unwrap();
        assert_eq!(&content[0..5], b"hello");
    }

    #[test]
    #[cfg(feature = "arc_quota")]
    fn set_path_xattr_ioctl_valid_data() {
        // Since PassthroughFs may executes process-wide operations such as `fchdir`, acquire
        // `NamedLock` before starting each unit test creating a `PassthroughFs` instance.
        let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
        let _guard = lock.lock().expect("acquire named lock");

        let cfg: Config = Config {
            max_dynamic_xattr: 1,
            ..Default::default()
        };
        let p = PassthroughFs::new("tag", cfg).expect("Failed to create PassthroughFs");

        let path_string = String::from("/test");
        let xattr_name_string = String::from("test_name");
        let xattr_value_string = String::from("test_value");
        let fs_path_xattr_data_buffer = FsPathXattrDataBuffer {
            path: {
                let mut path: [u8; FS_IOCTL_PATH_MAX_LEN] = [0; FS_IOCTL_PATH_MAX_LEN];
                path[..path_string.len()].copy_from_slice(path_string.as_bytes());
                path
            },
            xattr_name: {
                let mut xattr_name: [u8; FS_IOCTL_XATTR_NAME_MAX_LEN] =
                    [0; FS_IOCTL_XATTR_NAME_MAX_LEN];
                xattr_name[..xattr_name_string.len()].copy_from_slice(xattr_name_string.as_bytes());
                xattr_name
            },
            xattr_value: {
                let mut xattr_value: [u8; FS_IOCTL_XATTR_VALUE_MAX_LEN] =
                    [0; FS_IOCTL_XATTR_VALUE_MAX_LEN];
                xattr_value[..xattr_value_string.len()]
                    .copy_from_slice(xattr_value_string.as_bytes());
                xattr_value
            },
        };
        let r = std::io::Cursor::new(fs_path_xattr_data_buffer.as_bytes());

        let res = fs_ioc_setpathxattr(
            &p,
            mem::size_of_val(&fs_path_xattr_data_buffer) as u32,
            r.clone(),
        )
        .expect("valid input should get IoctlReply");
        assert!(matches!(res, IoctlReply::Done(Ok(data)) if data.is_empty()));

        let read_guard = p.xattr_paths.read().expect("read xattr_paths failed");
        let xattr_data = read_guard.first().expect("xattr_paths should not be empty");

        // Check expected data item is added to permission_paths.
        let expected_data = XattrData {
            xattr_path: path_string,
            xattr_name: xattr_name_string,
            xattr_value: xattr_value_string,
        };
        assert_eq!(*xattr_data, expected_data);

        // Second ioctl should not succeed since max_dynamic_perm is set to 1
        let res = fs_ioc_setpathxattr(
            &p,
            mem::size_of_val(&fs_path_xattr_data_buffer) as u32,
            r.clone(),
        )
        .expect("valid input should get IoctlReply");
        assert!(
            matches!(res, IoctlReply::Done(Err(err)) if err.raw_os_error().is_some_and(|errno| {
                errno == libc::EPERM
            }))
        );
    }
    #[test]
    #[cfg(feature = "arc_quota")]
    fn set_path_xattr_ioctl_invalid_data() {
        // Since PassthroughFs may executes process-wide operations such as `fchdir`, acquire
        // `NamedLock` before starting each unit test creating a `PassthroughFs` instance.
        let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
        let _guard = lock.lock().expect("acquire named lock");

        let cfg: Config = Config {
            max_dynamic_xattr: 1,
            ..Default::default()
        };
        let p = PassthroughFs::new("tag", cfg).expect("Failed to create PassthroughFs");

        let path_string = String::from("test");
        let xattr_name_string = String::from("test_name");
        let xattr_value_string = String::from("test_value");
        let fs_path_xattr_data_buffer = FsPathXattrDataBuffer {
            path: {
                let mut path: [u8; FS_IOCTL_PATH_MAX_LEN] = [0; FS_IOCTL_PATH_MAX_LEN];
                path[..path_string.len()].copy_from_slice(path_string.as_bytes());
                path
            },
            xattr_name: {
                let mut xattr_name: [u8; FS_IOCTL_XATTR_NAME_MAX_LEN] =
                    [0; FS_IOCTL_XATTR_NAME_MAX_LEN];
                xattr_name[..xattr_name_string.len()].copy_from_slice(xattr_name_string.as_bytes());
                xattr_name
            },
            xattr_value: {
                let mut xattr_value: [u8; FS_IOCTL_XATTR_VALUE_MAX_LEN] =
                    [0; FS_IOCTL_XATTR_VALUE_MAX_LEN];
                xattr_value[..xattr_value_string.len()]
                    .copy_from_slice(xattr_value_string.as_bytes());
                xattr_value
            },
        };
        let r = std::io::Cursor::new(fs_path_xattr_data_buffer.as_bytes());

        // This call is supposed to get EINVAL ioctlReply, since the perm_path is invalid.
        let res = fs_ioc_setpathxattr(
            &p,
            mem::size_of_val(&fs_path_xattr_data_buffer) as u32,
            r.clone(),
        )
        .expect("valid input should get IoctlReply");
        assert!(
            matches!(res, IoctlReply::Done(Err(err)) if err.raw_os_error().is_some_and(|errno| {
                errno == libc::EINVAL
            }))
        );

        let fake_data_buffer: [u8; 128] = [0; 128];
        let r = std::io::Cursor::new(fake_data_buffer.as_bytes());
        // This call is supposed to get EINVAL ioctlReply, since the in_size is not the size of
        // struct FsPathXattrDataBuffer.
        let res = fs_ioc_setpathxattr(&p, mem::size_of_val(&fake_data_buffer) as u32, r.clone())
            .expect_err("valid input should get IoctlReply");
        assert!(res
            .raw_os_error()
            .is_some_and(|errno| { errno == libc::EINVAL }));
    }

    #[test]
    #[cfg(feature = "arc_quota")]
    fn xattr_data_path_matching() {
        let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
        let _guard = lock.lock().expect("acquire named lock");
        let ctx = get_context();
        let temp_dir = TempDir::new().unwrap();
        // Prepare `a.txt` before starting the test.
        create_test_data(&temp_dir, &["dir"], &["a.txt", "dir/a.txt"]);

        let cfg = Config {
            max_dynamic_xattr: 1,
            ..Default::default()
        };
        let fs = PassthroughFs::new("tag", cfg).unwrap();

        let capable = FsOptions::empty();
        fs.init(capable).unwrap();

        let dir_path = temp_dir.path().join("dir");
        let xattr_name_string = String::from("test_name");
        let xattr_name_cstring = CString::new(xattr_name_string.clone()).expect("create c string");
        let xattr_value_string = String::from("test_value");
        let xattr_value_bytes = xattr_value_string.clone().into_bytes();

        let xattr_data = XattrData {
            xattr_name: xattr_name_string,
            xattr_value: xattr_value_string,
            xattr_path: dir_path.to_string_lossy().into_owned(),
        };
        fs.xattr_paths
            .write()
            .expect("xattr_paths lock must be acquired")
            .push(xattr_data);

        // a_path is the path with out set xattr by path
        let a_path: std::path::PathBuf = temp_dir.path().join("a.txt");
        let in_dir_a_path = dir_path.join("a.txt");

        let a_node = lookup(&fs, a_path.as_path()).expect("lookup a node");
        // a.txt should not be set with xattr by path
        assert!(fs
            .getxattr(
                ctx,
                a_node,
                &xattr_name_cstring,
                xattr_value_bytes.len() as u32
            )
            .is_err());

        let in_dir_a_node = lookup(&fs, in_dir_a_path.as_path()).expect("lookup in dir a node");
        // a.txt in dir should be set xattr by path
        let in_dir_a_reply = fs
            .getxattr(
                ctx,
                in_dir_a_node,
                &xattr_name_cstring,
                xattr_value_bytes.len() as u32,
            )
            .expect("Getxattr should success");
        assert!(matches!(in_dir_a_reply, GetxattrReply::Value(v) if v == xattr_value_bytes));
        // Create dir/b.txt.
        let in_dir_b_path = dir_path.join("b.txt");
        create(&fs, &in_dir_b_path).expect("create b.txt");

        // newly created b.txt in dir should be set xattr by path
        let in_dir_b_node = lookup(&fs, in_dir_a_path.as_path()).expect("lookup in dir b node");
        let in_dir_b_reply = fs
            .getxattr(
                ctx,
                in_dir_b_node,
                &xattr_name_cstring,
                xattr_value_bytes.len() as u32,
            )
            .expect("Getxattr should success");
        assert!(matches!(in_dir_b_reply, GetxattrReply::Value(v) if v == xattr_value_bytes));
    }

    /// Creates and open a new file by atomic_open with O_APPEND flag.
    /// We check O_APPEND is properly handled, depending on writeback cache is enabled or not.
    fn atomic_open_create_o_append(writeback: bool) {
        // Since PassthroughFs may executes process-wide operations such as `fchdir`, acquire
        // `NamedLock` before starting each unit test creating a `PassthroughFs` instance.
        let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
        let _guard = lock.lock().expect("acquire named lock");

        let temp_dir = TempDir::new().unwrap();

        let cfg = Config {
            cache_policy: CachePolicy::Always,
            writeback,
            ..Default::default()
        };
        let fs = PassthroughFs::new("tag", cfg).unwrap();

        let capable = FsOptions::ZERO_MESSAGE_OPEN | FsOptions::WRITEBACK_CACHE;
        fs.init(capable).unwrap();

        let (entry, _, _) = atomic_open(
            &fs,
            &temp_dir.path().join("a.txt"),
            0o666,
            (libc::O_RDWR | libc::O_CREAT | libc::O_APPEND) as u32,
            0,
            None,
        )
        .expect("atomic_open");
        assert_ne!(entry.inode, 0);

        let inodes = fs.inodes.lock();
        let data = inodes.get(&entry.inode).unwrap();
        let flags = data.file.lock().open_flags;
        if writeback {
            // When writeback is enabled, O_APPEND must be handled by the guest kernel.
            // So, it must be cleared.
            assert_eq!(flags & libc::O_APPEND, 0);
        } else {
            // Without writeback cache, O_APPEND must not be cleared.
            assert_eq!(flags & libc::O_APPEND, libc::O_APPEND);
        }
    }

    #[test]
    fn test_atomic_open_create_o_append_no_writeback() {
        atomic_open_create_o_append(false);
    }

    #[test]
    fn test_atomic_open_create_o_append_writeback() {
        atomic_open_create_o_append(true);
    }

    #[test]
    fn test_lookup_dotdot_escape() {
        let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
        let _guard = lock.lock().expect("acquire named lock");
        let temp_dir = TempDir::new().unwrap();
        let root_path = temp_dir.path().join("root");
        std::fs::create_dir(&root_path).unwrap();

        // Create a secret file in the parent of root
        let secret_file = temp_dir.path().join("secret.txt");
        std::fs::write(&secret_file, "top secret").unwrap();

        let cfg = Config {
            ..Default::default()
        };
        let mut fs = PassthroughFs::new("tag", cfg).unwrap();
        fs.set_root_dir(root_path.to_str().unwrap().to_string())
            .unwrap();
        fs.init(FsOptions::empty()).unwrap();
        let ctx = get_context();

        // 1. Lookup ".." from root (inode 1)
        let dotdot = c"..";
        let res = fs.lookup(ctx, 1, dotdot);
        assert!(res.is_err(), "Lookup .. should be blocked!");
    }

    #[test]
    fn test_lookup_slash_escape() {
        let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
        let _guard = lock.lock().expect("acquire named lock");
        let temp_dir = TempDir::new().unwrap();
        let root_path = temp_dir.path().join("root");
        std::fs::create_dir(&root_path).unwrap();

        let cfg = Config {
            ..Default::default()
        };
        let mut fs = PassthroughFs::new("tag", cfg).unwrap();
        fs.set_root_dir(root_path.to_str().unwrap().to_string())
            .unwrap();
        fs.init(FsOptions::empty()).unwrap();
        let ctx = get_context();

        let slash = c"/";
        let res = fs.lookup(ctx, 1, slash);
        assert!(res.is_err(), "Lookup / should be blocked!");
    }

    #[test]
    fn test_passthrough_fs_create_validation() {
        let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
        let _guard = lock.lock().expect("acquire named lock");

        let temp_dir = TempDir::new().unwrap();
        create_test_data(&temp_dir, &["allowed"], &[]);

        let cfg = Default::default();
        let mut fs = PassthroughFs::new("tag", cfg).unwrap();
        fs.init(FsOptions::empty()).unwrap();

        let allowlist = Arc::new(RwLock::new(PathAllowlist::new()));
        fs.set_allowlist(Some(allowlist.clone()));

        allowlist.write().unwrap().add_path(
            temp_dir
                .path()
                .join("allowed")
                .to_string_lossy()
                .into_owned(),
        );

        let allowed_inode = lookup(&fs, &temp_dir.path().join("allowed")).unwrap();
        let ctx = get_context();

        // Creation with a name containing '..' should fail with EINVAL
        let invalid_name = CString::new("..").unwrap();
        let res = fs.create(
            ctx,
            allowed_inode,
            &invalid_name,
            0o666,
            libc::O_RDWR as u32,
            0,
            None,
        );
        assert!(res.is_err());
        assert_eq!(res.unwrap_err().raw_os_error().unwrap(), libc::EINVAL);
    }

    #[test]
    fn test_passthrough_fs_rename_validation() {
        let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
        let _guard = lock.lock().expect("acquire named lock");

        let temp_dir = TempDir::new().unwrap();
        create_test_data(&temp_dir, &["allowed"], &["allowed/a.txt"]);

        let cfg = Default::default();
        let fs = PassthroughFs::new("tag", cfg).unwrap();
        fs.init(FsOptions::empty()).unwrap();

        let allowed_inode = lookup(&fs, &temp_dir.path().join("allowed")).unwrap();
        let ctx = get_context();

        // Rename with '..' in newname should fail with EINVAL
        let oldname = CString::new("a.txt").unwrap();
        let invalid_newname = CString::new("../blocked.txt").unwrap();

        let res = fs.rename(
            ctx,
            allowed_inode,
            &oldname,
            allowed_inode,
            &invalid_newname,
            0,
        );
        assert!(res.is_err());
        assert_eq!(res.unwrap_err().raw_os_error().unwrap(), libc::EINVAL);
    }

    #[test]
    fn test_passthrough_fs_symlink_authorization() {
        let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
        let _guard = lock.lock().expect("acquire named lock");

        let temp_dir = TempDir::new().unwrap();
        create_test_data(&temp_dir, &["allowed"], &[]);

        let cfg = Default::default();
        let mut fs = PassthroughFs::new("tag", cfg).unwrap();
        fs.init(FsOptions::empty()).unwrap();

        let allowlist = Arc::new(RwLock::new(PathAllowlist::new()));
        fs.set_allowlist(Some(allowlist.clone()));

        allowlist.write().unwrap().add_path(
            temp_dir
                .path()
                .join("allowed")
                .to_string_lossy()
                .into_owned(),
        );

        // Get Inode of the shared root (which is an ancestor, hence not writable)
        let root_inode = lookup(&fs, temp_dir.path()).unwrap();
        let ctx = get_context();

        // Symlink creation in the shared root (not writable) should fail with EACCES
        let linkname = CString::new("allowed/a.txt").unwrap();
        let symlink_name = CString::new("malicious_link").unwrap();

        let res = fs.symlink(ctx, &linkname, root_inode, &symlink_name, None);
        assert!(res.is_err());
        assert_eq!(res.unwrap_err().raw_os_error().unwrap(), libc::EACCES);
    }

    #[test]
    fn test_passthrough_fs_link_authorization() {
        let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
        let _guard = lock.lock().expect("acquire named lock");

        let temp_dir = TempDir::new().unwrap();
        create_test_data(&temp_dir, &["allowed"], &["allowed/a.txt"]);

        let cfg = Default::default();
        let mut fs = PassthroughFs::new("tag", cfg).unwrap();
        fs.init(FsOptions::empty()).unwrap();

        let allowlist = Arc::new(RwLock::new(PathAllowlist::new()));
        fs.set_allowlist(Some(allowlist.clone()));

        allowlist.write().unwrap().add_path(
            temp_dir
                .path()
                .join("allowed")
                .to_string_lossy()
                .into_owned(),
        );

        let file_inode = lookup(&fs, &temp_dir.path().join("allowed/a.txt")).unwrap();
        let root_inode = lookup(&fs, temp_dir.path()).unwrap(); // Directory not writable
        let ctx = get_context();

        // Hardlink creation in a non-writable directory should fail with EACCES
        let link_name = CString::new("malicious_hardlink").unwrap();
        let res = fs.link(ctx, file_inode, root_inode, &link_name);
        assert!(res.is_err());
        assert_eq!(res.unwrap_err().raw_os_error().unwrap(), libc::EACCES);
    }

    #[test]
    fn test_passthrough_fs_mknod_authorization() {
        let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
        let _guard = lock.lock().expect("acquire named lock");

        let temp_dir = TempDir::new().unwrap();
        create_test_data(&temp_dir, &["allowed"], &[]);

        let cfg = Default::default();
        let mut fs = PassthroughFs::new("tag", cfg).unwrap();
        fs.init(FsOptions::empty()).unwrap();

        let allowlist = Arc::new(RwLock::new(PathAllowlist::new()));
        fs.set_allowlist(Some(allowlist.clone()));

        allowlist.write().unwrap().add_path(
            temp_dir
                .path()
                .join("allowed")
                .to_string_lossy()
                .into_owned(),
        );

        let root_inode = lookup(&fs, temp_dir.path()).unwrap(); // Directory not writable
        let ctx = get_context();

        // mknod creation in a non-writable directory should fail with EACCES
        let name = CString::new("malicious_fifo").unwrap();
        let res = fs.mknod(ctx, root_inode, &name, 0o666 | libc::S_IFIFO, 0, 0, None);
        assert!(res.is_err());
        assert_eq!(res.unwrap_err().raw_os_error().unwrap(), libc::EACCES);
    }

    #[test]
    fn test_passthrough_fs_non_utf8_bypass() {
        let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
        let _guard = lock.lock().expect("acquire named lock");

        let temp_dir = TempDir::new().unwrap();
        let cfg = Default::default();
        let mut fs = PassthroughFs::new("tag", cfg).unwrap();
        fs.init(FsOptions::empty()).unwrap();

        let allowlist = Arc::new(RwLock::new(PathAllowlist::new()));
        fs.set_allowlist(Some(allowlist.clone()));

        // Register the fallback string path in allowlist
        let bypass_path = temp_dir
            .path()
            .join("<non UTF-8 path>")
            .to_string_lossy()
            .into_owned();
        allowlist.write().unwrap().add_path(bypass_path);

        let root_inode = lookup(&fs, temp_dir.path()).unwrap();
        let ctx = get_context();

        // SAFETY: The vector [0xff] does not contain any interior null bytes, which satisfies
        // CString's safety invariant.
        let non_utf8_name = unsafe { CString::from_vec_unchecked(vec![0xff]) };
        let res = fs.create(
            ctx,
            root_inode,
            &non_utf8_name,
            0o666,
            libc::O_RDWR as u32,
            0,
            None,
        );

        // We expect it to be blocked by allowlist (EACCES) because the root directory itself is not
        // writable. However, due to the unwrap_or("<non UTF-8 path>") bug, it will match
        // the registered bypass path and bypass the allowlist check.
        assert!(res.is_err(), "Should fail because root is not writable");
        assert_eq!(
            res.unwrap_err().raw_os_error().unwrap(),
            libc::EILSEQ,
            "Should fail with EILSEQ for non-UTF8 name"
        );
    }

    fn open_dir_descriptor(path: &Path, flags: i32) -> SafeDescriptor {
        let c_path = CString::new(path.to_str().unwrap()).unwrap();
        // SAFETY: `c_path` is NUL-terminated and we check the return value.
        let raw_fd = syscall!(unsafe {
            libc::openat64(libc::AT_FDCWD, c_path.as_ptr(), flags | libc::O_CLOEXEC)
        })
        .unwrap();
        // SAFETY: `raw_fd` was just opened above.
        unsafe { SafeDescriptor::from_raw_descriptor(raw_fd) }
    }

    fn read_file_via_fs(fs: &PassthroughFs, ctx: Context, name: &CStr) -> Vec<u8> {
        use std::io::Read;

        let entry = fs.lookup(ctx, ROOT_ID, name).unwrap();
        let (handle, _) = fs.open(ctx, entry.inode, libc::O_RDONLY as u32).unwrap();
        let handle = handle.unwrap();
        let mut buf = Vec::new();
        {
            let hd = fs.find_handle(handle, entry.inode).unwrap();
            let mut file = hd.file.lock();
            file.file_mut().read_to_end(&mut buf).unwrap();
        }
        fs.release(ctx, entry.inode, 0, handle, false, false, None)
            .unwrap();
        buf
    }

    #[test]
    fn root_dir_fd_serves_renamed_directory_and_reinit() {
        let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
        let _guard = lock.lock().expect("acquire named lock");

        let temp_dir = TempDir::new().unwrap();
        let shared = temp_dir.path().join("shared");
        let moved = temp_dir.path().join("moved");
        let decoy = temp_dir.path().join("decoy");
        std::fs::create_dir(&shared).unwrap();
        std::fs::create_dir(&decoy).unwrap();
        std::fs::write(shared.join("hello.txt"), b"original").unwrap();
        std::fs::write(decoy.join("hello.txt"), b"decoy").unwrap();

        let dir_fd = open_dir_descriptor(&shared, libc::O_RDONLY | libc::O_DIRECTORY);
        let expected_fd = dir_fd.as_raw_descriptor();

        let mut fs = PassthroughFs::new("tag", Default::default()).unwrap();
        fs.set_root_dir_fd(dir_fd).unwrap();
        assert!(fs.keep_rds().contains(&expected_fd));

        // Replace the original path with a decoy directory before `init()`.
        std::fs::rename(&shared, &moved).unwrap();
        std::fs::rename(&decoy, &shared).unwrap();

        let ctx = get_context();
        fs.init(FsOptions::empty()).unwrap();
        assert_eq!(read_file_via_fs(&fs, ctx, c"hello.txt"), b"original");
        assert!(fs.lookup(ctx, ROOT_ID, c"..").is_err());

        // Verify `destroy()` followed by a second `init()` still serves the original directory.
        fs.destroy();
        fs.init(FsOptions::empty()).unwrap();
        assert_eq!(read_file_via_fs(&fs, ctx, c"hello.txt"), b"original");
    }

    #[test]
    fn root_dir_fd_supports_o_path_directory() {
        let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
        let _guard = lock.lock().expect("acquire named lock");

        let temp_dir = TempDir::new().unwrap();
        std::fs::write(temp_dir.path().join("hello.txt"), b"o_path_ok").unwrap();

        let dir_fd = open_dir_descriptor(temp_dir.path(), libc::O_PATH | libc::O_DIRECTORY);
        let mut fs = PassthroughFs::new("tag", Default::default()).unwrap();
        fs.set_root_dir_fd(dir_fd).unwrap();

        let ctx = get_context();
        fs.init(FsOptions::empty()).unwrap();
        assert_eq!(read_file_via_fs(&fs, ctx, c"hello.txt"), b"o_path_ok");

        let (dir_handle, _) = fs
            .opendir(ctx, ROOT_ID, (libc::O_RDONLY | libc::O_DIRECTORY) as u32)
            .unwrap();
        fs.releasedir(ctx, ROOT_ID, 0, dir_handle.unwrap()).unwrap();
    }

    #[test]
    fn root_dir_fd_rejects_non_directory() {
        let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
        let _guard = lock.lock().expect("acquire named lock");

        let temp_dir = TempDir::new().unwrap();
        let file_path = temp_dir.path().join("regular.txt");
        std::fs::write(&file_path, b"not a dir").unwrap();

        let target_dir = temp_dir.path().join("target_dir");
        std::fs::create_dir(&target_dir).unwrap();
        let symlink_path = temp_dir.path().join("dir_link");
        std::os::unix::fs::symlink(&target_dir, &symlink_path).unwrap();

        let mut fs = PassthroughFs::new("tag", Default::default()).unwrap();

        let file_fd = open_dir_descriptor(&file_path, libc::O_RDONLY);
        assert_eq!(
            fs.set_root_dir_fd(file_fd).unwrap_err().raw_os_error(),
            Some(libc::ENOTDIR)
        );

        let symlink_fd = open_dir_descriptor(&symlink_path, libc::O_PATH | libc::O_NOFOLLOW);
        assert_eq!(
            fs.set_root_dir_fd(symlink_fd).unwrap_err().raw_os_error(),
            Some(libc::ENOTDIR)
        );
    }

    #[cfg(feature = "fs_runtime_ugid_map")]
    #[test]
    fn root_dir_fd_readlink_fails_closed_with_ugid_map() {
        let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
        let _guard = lock.lock().expect("acquire named lock");

        let temp_dir = TempDir::new().unwrap();
        std::fs::write(temp_dir.path().join("hello.txt"), b"data").unwrap();
        std::os::unix::fs::symlink("hello.txt", temp_dir.path().join("sym")).unwrap();

        let ctx = get_context();

        let dir_fd = open_dir_descriptor(temp_dir.path(), libc::O_RDONLY | libc::O_DIRECTORY);
        let mut fs = PassthroughFs::new("tag", Default::default()).unwrap();
        fs.set_root_dir_fd(dir_fd).unwrap();
        fs.init(FsOptions::empty()).unwrap();
        let entry = fs.lookup(ctx, ROOT_ID, c"sym").unwrap();
        let err = fs.readlink(ctx, entry.inode).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EINVAL));

        // Restricted policy takes precedence and returns EPERM.
        let dir_fd = open_dir_descriptor(temp_dir.path(), libc::O_RDONLY | libc::O_DIRECTORY);
        let restricted_cfg = Config {
            policy: crate::config::SharePolicy::Restricted,
            ..Default::default()
        };
        let mut fs = PassthroughFs::new("tag", restricted_cfg).unwrap();
        fs.set_root_dir_fd(dir_fd).unwrap();
        fs.init(FsOptions::empty()).unwrap();
        let entry = fs.lookup(ctx, ROOT_ID, c"sym").unwrap();
        let err = fs.readlink(ctx, entry.inode).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EPERM));
    }

    fn fd_getfl(fd: RawDescriptor) -> libc::c_int {
        // SAFETY: fcntl(F_GETFL) does not modify memory and we check the return value.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        assert!(
            flags >= 0,
            "fcntl(F_GETFL) failed: {}",
            io::Error::last_os_error()
        );
        flags
    }

    #[test]
    fn lookup_uses_o_path_based_on_zero_message_options() {
        let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
        let _guard = lock.lock().expect("acquire named lock");

        let temp_dir = TempDir::new().unwrap();
        create_test_data(&temp_dir, &["subdir"], &["file.txt"]);
        let symlink_path = temp_dir.path().join("link");
        std::os::unix::fs::symlink("file.txt", &symlink_path).unwrap();

        let cases = [
            (
                CachePolicy::Never,
                crate::config::SharePolicy::Passthrough,
                FsOptions::ZERO_MESSAGE_OPEN | FsOptions::ZERO_MESSAGE_OPENDIR,
                true,
                true,
            ),
            (
                CachePolicy::Auto,
                crate::config::SharePolicy::Passthrough,
                FsOptions::empty(),
                true,
                true,
            ),
            (
                CachePolicy::Auto,
                crate::config::SharePolicy::Passthrough,
                FsOptions::ZERO_MESSAGE_OPEN | FsOptions::ZERO_MESSAGE_OPENDIR,
                true,
                true,
            ),
            (
                CachePolicy::Always,
                crate::config::SharePolicy::Restricted,
                FsOptions::ZERO_MESSAGE_OPEN | FsOptions::ZERO_MESSAGE_OPENDIR,
                true,
                true,
            ),
            (
                CachePolicy::Always,
                crate::config::SharePolicy::Passthrough,
                FsOptions::ZERO_MESSAGE_OPEN,
                false,
                true,
            ),
            (
                CachePolicy::Always,
                crate::config::SharePolicy::Passthrough,
                FsOptions::ZERO_MESSAGE_OPENDIR,
                true,
                false,
            ),
            (
                CachePolicy::Always,
                crate::config::SharePolicy::Passthrough,
                FsOptions::ZERO_MESSAGE_OPEN | FsOptions::ZERO_MESSAGE_OPENDIR,
                false,
                false,
            ),
        ];

        for (cache_policy, policy, capable, expect_file_o_path, expect_dir_o_path) in cases {
            let cfg = Config {
                cache_policy: cache_policy.clone(),
                policy,
                ..Default::default()
            };
            let fs = PassthroughFs::new("tag", cfg).unwrap();
            fs.init(capable).unwrap();

            // ROOT_ID must always remain non-O_PATH (used by with_proc_chdir).
            assert_eq!(
                fd_getfl(fs.find_inode(ROOT_ID).unwrap().as_raw_descriptor()) & libc::O_PATH,
                0
            );

            let file_inode = lookup(&fs, &temp_dir.path().join("file.txt")).unwrap();
            let dir_inode = lookup(&fs, &temp_dir.path().join("subdir")).unwrap();
            let link_inode = lookup(&fs, &symlink_path).unwrap();

            for (label, inode, expect_o_path) in [
                ("file", file_inode, expect_file_o_path),
                ("dir", dir_inode, expect_dir_o_path),
                ("symlink", link_inode, true),
            ] {
                let data = fs.find_inode(inode).unwrap();
                let guard = data.file.lock();
                assert_eq!(
                    (guard.open_flags & libc::O_PATH) != 0,
                    expect_o_path,
                    "open_flags mismatch for {label} ({cache_policy:?}, {policy:?}, {capable:?})"
                );
                assert_eq!(
                    (fd_getfl(guard.as_raw_descriptor()) & libc::O_PATH) != 0,
                    expect_o_path,
                    "F_GETFL mismatch for {label} ({cache_policy:?}, {policy:?}, {capable:?})"
                );
            }
        }
    }

    #[test]
    fn create_keeps_o_path_inode_and_moves_fd_to_handle() {
        let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
        let _guard = lock.lock().expect("acquire named lock");

        let temp_dir = TempDir::new().unwrap();
        let cfg = Config {
            cache_policy: CachePolicy::Auto,
            ..Default::default()
        };
        let fs = PassthroughFs::new("tag", cfg).unwrap();
        fs.init(FsOptions::ZERO_MESSAGE_OPEN | FsOptions::ZERO_MESSAGE_OPENDIR)
            .unwrap();

        let parent_inode = lookup(&fs, temp_dir.path()).unwrap();
        let ctx = get_context();

        // Standard mode file: InodeData gets O_PATH, HandleData gets the live writable fd.
        let name = CString::new("created.txt").unwrap();
        let (entry, handle, _) = fs
            .create(
                ctx,
                parent_inode,
                &name,
                0o644,
                (libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_DIRECT) as u32,
                0,
                None,
            )
            .unwrap();
        let handle = handle.expect("expected handle when zero_message_open is disabled");

        {
            let inode_data = fs.find_inode(entry.inode).unwrap();
            let guard = inode_data.file.lock();
            assert_ne!(guard.open_flags & libc::O_PATH, 0);
            assert_ne!(fd_getfl(guard.as_raw_descriptor()) & libc::O_PATH, 0);
        }
        {
            let handle_data = fs.find_handle(handle, entry.inode).unwrap();
            let mut guard = handle_data.file.lock();
            assert_eq!(
                guard.open_flags
                    & (libc::O_CREAT
                        | libc::O_EXCL
                        | libc::O_NOCTTY
                        | libc::O_DIRECT
                        | libc::O_PATH),
                0
            );
            let fl = fd_getfl(guard.as_raw_descriptor());
            assert_eq!(fl & libc::O_PATH, 0);
            assert_eq!(fl & libc::O_ACCMODE, libc::O_RDWR);
            guard.file_mut().write_all(b"hello").unwrap();
        }

        fs.do_release(entry.inode, handle).unwrap();
        assert!(fs.find_handle(handle, entry.inode).is_err());

        // Cached inode remains usable for getattr and subsequent open.
        let (st, _) = fs.getattr(ctx, entry.inode, None).unwrap();
        assert_eq!(st.st_size, 5);
        let (reopened, _) = fs.do_open(entry.inode, libc::O_RDONLY as u32).unwrap();
        fs.do_release(entry.inode, reopened.unwrap()).unwrap();
        assert_eq!(
            std::fs::read(temp_dir.path().join("created.txt")).unwrap(),
            b"hello"
        );

        // Creating without O_EXCL on an already-cached inode reuses the inode entry cleanly.
        let (re_entry, re_handle, _) = fs
            .create(
                ctx,
                parent_inode,
                &name,
                0o644,
                libc::O_RDWR as u32,
                0,
                None,
            )
            .unwrap();
        assert_eq!(re_entry.inode, entry.inode);
        fs.do_release(re_entry.inode, re_handle.unwrap()).unwrap();

        // Mode 0o000 file: succeeds without EACCES because the created fd is moved directly and
        // stays writable through HandleData.
        let name_zero = CString::new("mode000.txt").unwrap();
        let (entry_zero, handle_zero, _) = fs
            .create(
                ctx,
                parent_inode,
                &name_zero,
                0o000,
                libc::O_RDWR as u32,
                0,
                None,
            )
            .unwrap();
        let handle_zero = handle_zero.unwrap();
        {
            let inode_data = fs.find_inode(entry_zero.inode).unwrap();
            assert_ne!(fd_getfl(inode_data.as_raw_descriptor()) & libc::O_PATH, 0);
        }
        {
            let handle_data = fs.find_handle(handle_zero, entry_zero.inode).unwrap();
            let mut guard = handle_data.file.lock();
            assert_eq!(fd_getfl(guard.as_raw_descriptor()) & libc::O_PATH, 0);
            guard.file_mut().write_all(b"mode0").unwrap();
        }
        fs.do_release(entry_zero.inode, handle_zero).unwrap();

        // CachePolicy::Never returns OpenOptions::DIRECT_IO for newly created handles.
        let never_cfg = Config {
            cache_policy: CachePolicy::Never,
            ..Default::default()
        };
        let never_fs = PassthroughFs::new("tag", never_cfg).unwrap();
        never_fs.init(FsOptions::empty()).unwrap();
        let never_parent = lookup(&never_fs, temp_dir.path()).unwrap();
        let never_name = CString::new("never_cache.txt").unwrap();
        let (never_entry, never_handle, never_opts) = never_fs
            .create(
                ctx,
                never_parent,
                &never_name,
                0o644,
                libc::O_RDWR as u32,
                0,
                None,
            )
            .unwrap();
        assert!(never_opts.contains(OpenOptions::DIRECT_IO));
        never_fs
            .do_release(never_entry.inode, never_handle.unwrap())
            .unwrap();
    }

    #[test]
    fn xattr_on_o_path_regular_file_and_dir() {
        let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
        let _guard = lock.lock().expect("acquire named lock");

        let temp_dir = TempDir::new().unwrap();
        create_test_data(&temp_dir, &["subdir"], &["file.txt"]);

        let cfg = Config {
            cache_policy: CachePolicy::Auto,
            ..Default::default()
        };
        let fs = PassthroughFs::new("tag", cfg).unwrap();
        fs.init(FsOptions::empty()).unwrap();

        let ctx = get_context();
        let attr_name = CString::new("user.crosvm_test").unwrap();
        let attr_val = b"o_path_value";

        for path in [
            temp_dir.path().join("file.txt"),
            temp_dir.path().join("subdir"),
        ] {
            let inode = lookup(&fs, &path).unwrap();
            assert_ne!(
                fd_getfl(fs.find_inode(inode).unwrap().as_raw_descriptor()) & libc::O_PATH,
                0
            );

            match fs.setxattr(ctx, inode, &attr_name, attr_val, 0) {
                Ok(()) => {}
                Err(e) if e.raw_os_error() == Some(libc::EOPNOTSUPP) => return,
                Err(e) => panic!("setxattr failed on {path:?}: {e}"),
            }

            match fs.getxattr(ctx, inode, &attr_name, 0).unwrap() {
                GetxattrReply::Count(n) => assert_eq!(n as usize, attr_val.len()),
                GetxattrReply::Value(_) => panic!("expected getxattr count reply for size=0"),
            }
            match fs.getxattr(ctx, inode, &attr_name, 64).unwrap() {
                GetxattrReply::Value(v) => assert_eq!(v, attr_val),
                GetxattrReply::Count(n) => panic!("unexpected getxattr count reply: {n}"),
            }
            match fs.listxattr(ctx, inode, 0).unwrap() {
                ListxattrReply::Count(n) => assert!(n as usize > attr_name.as_bytes().len()),
                ListxattrReply::Names(_) => panic!("expected listxattr count reply for size=0"),
            }
            match fs.listxattr(ctx, inode, 256).unwrap() {
                ListxattrReply::Names(names) => {
                    assert!(names.split(|&b| b == 0).any(|n| n == attr_name.to_bytes()));
                }
                ListxattrReply::Count(n) => panic!("unexpected listxattr count reply: {n}"),
            }
            fs.removexattr(ctx, inode, &attr_name).unwrap();
            assert_eq!(
                fs.getxattr(ctx, inode, &attr_name, 64)
                    .err()
                    .and_then(|e| e.raw_os_error()),
                Some(libc::ENODATA)
            );
        }
    }

    #[test]
    fn enable_verity_preserves_o_path_inode() {
        let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
        let _guard = lock.lock().expect("acquire named lock");

        let temp_dir = TempDir::new().unwrap();
        let cfg = Config {
            cache_policy: CachePolicy::Auto,
            ..Default::default()
        };
        let fs = PassthroughFs::new("tag", cfg).unwrap();
        fs.init(FsOptions::empty()).unwrap();

        let parent_inode = lookup(&fs, temp_dir.path()).unwrap();
        let ctx = get_context();
        let name = CString::new("verity.txt").unwrap();
        let (entry, handle, _) = fs
            .create(
                ctx,
                parent_inode,
                &name,
                0o644,
                libc::O_RDWR as u32,
                0,
                None,
            )
            .unwrap();
        let handle = handle.unwrap();

        let arg = vec![0u8; size_of::<fsverity_enable_arg>()];
        // The underlying host FS may reject FS_IOC_ENABLE_VERITY inside IoctlReply::Done, but
        // enable_verity itself must succeed in downgrading HandleData to O_RDONLY while keeping
        // InodeData on O_PATH.
        let reply = fs
            .enable_verity(entry.inode, handle, io::Cursor::new(arg))
            .expect("enable_verity should reach the ioctl without outer error");
        assert!(matches!(reply, IoctlReply::Done(_)));

        let inode_data = fs.find_inode(entry.inode).unwrap();
        let guard = inode_data.file.lock();
        assert_ne!(guard.open_flags & libc::O_PATH, 0);
        assert_ne!(fd_getfl(guard.as_raw_descriptor()) & libc::O_PATH, 0);
        drop(guard);

        let handle_data = fs.find_handle(handle, entry.inode).unwrap();
        assert_eq!(
            fd_getfl(handle_data.as_raw_descriptor()) & libc::O_ACCMODE,
            libc::O_RDONLY
        );

        fs.do_release(entry.inode, handle).unwrap();
    }

    #[test]
    fn enable_verity_unexpected_access_mode_returns_einval() {
        let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
        let _guard = lock.lock().expect("acquire named lock");

        let temp_dir = TempDir::new().unwrap();
        let cfg = Config {
            cache_policy: CachePolicy::Always,
            ..Default::default()
        };
        let fs = PassthroughFs::new("tag", cfg).unwrap();
        fs.init(FsOptions::ZERO_MESSAGE_OPEN).unwrap();

        let parent = lookup(&fs, temp_dir.path()).unwrap();
        let ctx = get_context();
        let name = CString::new("verity_accmode3.txt").unwrap();
        let (entry, handle, _) = fs
            .create(ctx, parent, &name, 0o644, libc::O_ACCMODE as u32, 0, None)
            .unwrap();
        assert!(handle.is_none());

        let arg = vec![0u8; size_of::<fsverity_enable_arg>()];
        let err = fs
            .enable_verity(entry.inode, 0, io::Cursor::new(arg))
            .err()
            .and_then(|e| e.raw_os_error());
        assert_eq!(err, Some(libc::EINVAL));
    }

    #[test]
    fn directory_ioctl_uses_handle_when_only_zero_message_open_enabled() {
        let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
        let _guard = lock.lock().expect("acquire named lock");

        let temp_dir = TempDir::new().unwrap();
        create_test_data(&temp_dir, &["subdir"], &[]);

        let cfg = Config {
            cache_policy: CachePolicy::Always,
            ..Default::default()
        };
        let fs = PassthroughFs::new("tag", cfg).unwrap();
        fs.init(FsOptions::ZERO_MESSAGE_OPEN | FsOptions::HAS_IOCTL_DIR)
            .unwrap();

        let dir_inode = lookup(&fs, &temp_dir.path().join("subdir")).unwrap();
        assert_ne!(
            fd_getfl(fs.find_inode(dir_inode).unwrap().as_raw_descriptor()) & libc::O_PATH,
            0
        );

        let ctx = get_context();
        // Passing handle=0 must fail with EBADF because directories require a handle.
        assert_eq!(
            fs.ioctl(
                ctx,
                dir_inode,
                0,
                IoctlFlags::DIR,
                FS_IOC_FSGETXATTR as u32,
                0,
                0,
                size_of::<fsxattr>() as u32,
                io::empty(),
            )
            .err()
            .and_then(|e| e.raw_os_error()),
            Some(libc::EBADF)
        );

        let (dir_handle, _) = fs
            .opendir(ctx, dir_inode, (libc::O_RDONLY | libc::O_DIRECTORY) as u32)
            .unwrap();
        let dir_handle = dir_handle.expect("expected dir handle when zero_message_opendir=false");

        // FS_IOC_FSGETXATTR may return ENOTTY/EOPNOTSUPP on tmpfs, but it must use the open
        // directory handle rather than the O_PATH inode (which would fail with EBADF).
        let reply = fs
            .ioctl(
                ctx,
                dir_inode,
                dir_handle,
                IoctlFlags::DIR,
                FS_IOC_FSGETXATTR as u32,
                0,
                0,
                size_of::<fsxattr>() as u32,
                io::empty(),
            )
            .unwrap();
        match reply {
            IoctlReply::Done(Ok(_)) => {}
            IoctlReply::Done(Err(e)) => assert_ne!(
                e.raw_os_error(),
                Some(libc::EBADF),
                "directory ioctl unexpectedly fell back to O_PATH inode"
            ),
            IoctlReply::Retry { .. } => panic!("unexpected IoctlReply::Retry"),
        }

        fs.releasedir(ctx, dir_inode, 0, dir_handle).unwrap();
    }

    #[test]
    fn directory_ioctl_uses_inode_when_only_zero_message_opendir_enabled() {
        let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
        let _guard = lock.lock().expect("acquire named lock");

        let temp_dir = TempDir::new().unwrap();
        create_test_data(&temp_dir, &["subdir"], &["file.txt"]);

        let cfg = Config {
            cache_policy: CachePolicy::Always,
            ..Default::default()
        };
        let fs = PassthroughFs::new("tag", cfg).unwrap();
        fs.init(FsOptions::ZERO_MESSAGE_OPENDIR | FsOptions::HAS_IOCTL_DIR)
            .unwrap();

        let dir_inode = lookup(&fs, &temp_dir.path().join("subdir")).unwrap();
        let file_inode = lookup(&fs, &temp_dir.path().join("file.txt")).unwrap();
        assert_eq!(
            fd_getfl(fs.find_inode(dir_inode).unwrap().as_raw_descriptor()) & libc::O_PATH,
            0
        );
        assert_ne!(
            fd_getfl(fs.find_inode(file_inode).unwrap().as_raw_descriptor()) & libc::O_PATH,
            0
        );

        let ctx = get_context();
        // Directory ioctl with handle=0 must use the live directory inode, not EBADF.
        let reply = fs
            .ioctl(
                ctx,
                dir_inode,
                0,
                IoctlFlags::DIR,
                FS_IOC_FSGETXATTR as u32,
                0,
                0,
                size_of::<fsxattr>() as u32,
                io::empty(),
            )
            .unwrap();
        match reply {
            IoctlReply::Done(Ok(_)) => {}
            IoctlReply::Done(Err(e)) => assert_ne!(
                e.raw_os_error(),
                Some(libc::EBADF),
                "directory ioctl should have used live directory inode"
            ),
            IoctlReply::Retry { .. } => panic!("unexpected IoctlReply::Retry"),
        }

        // Regular file ioctl with handle=0 must still require a handle.
        assert_eq!(
            fs.ioctl(
                ctx,
                file_inode,
                0,
                IoctlFlags::empty(),
                FS_IOC_FSGETXATTR as u32,
                0,
                0,
                size_of::<fsxattr>() as u32,
                io::empty(),
            )
            .err()
            .and_then(|e| e.raw_os_error()),
            Some(libc::EBADF)
        );
    }

    #[test]
    fn casefold_preserves_o_path_and_handles_non_o_path_dir() {
        let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
        let _guard = lock.lock().expect("acquire named lock");

        let temp_dir = TempDir::new().unwrap();
        create_test_data(&temp_dir, &["SubDir"], &["SubDir/CamelFile.txt"]);

        for (cache_policy, capable, expect_dir_o_path) in [
            (CachePolicy::Auto, FsOptions::empty(), true),
            (CachePolicy::Always, FsOptions::ZERO_MESSAGE_OPENDIR, false),
        ] {
            let cfg = Config {
                cache_policy,
                ascii_casefold: true,
                ..Default::default()
            };
            let fs = PassthroughFs::new("tag", cfg).unwrap();
            fs.init(capable).unwrap();

            let dir_inode = lookup(&fs, &temp_dir.path().join("SubDir")).unwrap();
            assert_eq!(
                (fd_getfl(fs.find_inode(dir_inode).unwrap().as_raw_descriptor()) & libc::O_PATH)
                    != 0,
                expect_dir_o_path
            );

            let ctx = get_context();
            let entry = fs.lookup(ctx, dir_inode, c"camelfile.txt").unwrap();
            assert!(entry.inode > ROOT_ID);
            // Directory inode's O_PATH status must remain unchanged after casefold cache miss.
            assert_eq!(
                (fd_getfl(fs.find_inode(dir_inode).unwrap().as_raw_descriptor()) & libc::O_PATH)
                    != 0,
                expect_dir_o_path
            );
        }
    }

    #[test]
    fn xattr_returns_error_when_root_inode_forgotten() {
        let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
        let _guard = lock.lock().expect("acquire named lock");

        let temp_dir = TempDir::new().unwrap();
        create_test_data(&temp_dir, &[], &["file.txt"]);

        let cfg = Config {
            cache_policy: CachePolicy::Auto,
            ..Default::default()
        };
        let fs = PassthroughFs::new("tag", cfg).unwrap();
        fs.init(FsOptions::empty()).unwrap();

        let inode = lookup(&fs, &temp_dir.path().join("file.txt")).unwrap();
        let ctx = get_context();
        let attr_name = CString::new("user.crosvm_test").unwrap();

        // Evict ROOT_ID (initialized with refcount 2) and ensure O_PATH xattr handlers return an
        // error instead of panicking.
        fs.forget(ctx, ROOT_ID, 2);
        assert_eq!(
            fs.getxattr(ctx, inode, &attr_name, 64)
                .err()
                .and_then(|e| e.raw_os_error()),
            Some(libc::EBADF)
        );
        assert_eq!(
            fs.setxattr(ctx, inode, &attr_name, b"v", 0)
                .err()
                .and_then(|e| e.raw_os_error()),
            Some(libc::EBADF)
        );
        assert_eq!(
            fs.listxattr(ctx, inode, 64)
                .err()
                .and_then(|e| e.raw_os_error()),
            Some(libc::EBADF)
        );
        assert_eq!(
            fs.removexattr(ctx, inode, &attr_name)
                .err()
                .and_then(|e| e.raw_os_error()),
            Some(libc::EBADF)
        );
    }

    #[test]
    fn xattr_non_o_path_succeeds_when_root_inode_forgotten() {
        let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
        let _guard = lock.lock().expect("acquire named lock");

        let temp_dir = TempDir::new().unwrap();
        create_test_data(&temp_dir, &[], &["file.txt"]);

        let cfg = Config {
            cache_policy: CachePolicy::Always,
            ..Default::default()
        };
        let fs = PassthroughFs::new("tag", cfg).unwrap();
        fs.init(FsOptions::ZERO_MESSAGE_OPEN).unwrap();

        let inode = lookup(&fs, &temp_dir.path().join("file.txt")).unwrap();
        assert_eq!(
            fd_getfl(fs.find_inode(inode).unwrap().as_raw_descriptor()) & libc::O_PATH,
            0
        );

        let ctx = get_context();
        let attr_name = CString::new("user.crosvm_test").unwrap();
        let attr_val = b"non_o_path_value";

        // Even after ROOT_ID is forgotten, non-O_PATH inodes must continue using f*xattr directly
        // without depending on ROOT_ID.
        fs.forget(ctx, ROOT_ID, 2);

        match fs.setxattr(ctx, inode, &attr_name, attr_val, 0) {
            Ok(()) => {}
            Err(e) if e.raw_os_error() == Some(libc::EOPNOTSUPP) => return,
            Err(e) => panic!("setxattr failed unexpectedly after forgetting ROOT_ID: {e}"),
        }
        match fs.getxattr(ctx, inode, &attr_name, 64).unwrap() {
            GetxattrReply::Value(v) => assert_eq!(v, attr_val),
            GetxattrReply::Count(n) => panic!("unexpected getxattr count reply: {n}"),
        }
        match fs.listxattr(ctx, inode, 256).unwrap() {
            ListxattrReply::Names(names) => {
                assert!(names.split(|&b| b == 0).any(|n| n == attr_name.to_bytes()));
            }
            ListxattrReply::Count(n) => panic!("unexpected listxattr count reply: {n}"),
        }
        fs.removexattr(ctx, inode, &attr_name).unwrap();
    }

    #[test]
    fn with_proc_chdir_fails_closed_and_handles_unsearchable_root() {
        use std::os::unix::fs::PermissionsExt;

        let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
        let _guard = lock.lock().expect("acquire named lock");

        let temp_dir = TempDir::new().unwrap();
        let root_dir = temp_dir.path().join("root");
        std::fs::create_dir(&root_dir).unwrap();
        std::fs::write(root_dir.join("file.txt"), b"hello").unwrap();

        // 1. If `fchdir(self.proc)` fails, `with_proc_chdir` must fail closed without calling `f`.
        let mut fs = PassthroughFs::new("tag", Config::default()).unwrap();
        fs.set_root_dir(root_dir.to_str().unwrap().to_string())
            .unwrap();
        fs.init(FsOptions::empty()).unwrap();
        fs.proc = File::open(root_dir.join("file.txt")).unwrap();
        let root = fs.find_inode(ROOT_ID).unwrap();
        let mut called = false;
        let err = fs
            .with_proc_chdir(&root, || {
                called = true;
                Ok(())
            })
            .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ENOTDIR));
        assert!(!called, "closure must not run when fchdir(/proc) fails");

        // 2. If `fchdir(root)` fails after running `f` (e.g. guest `chmod 0000 /`), do not panic.
        let orig_cwd = std::env::current_dir().unwrap();
        struct RestoreGuard {
            root_dir: std::path::PathBuf,
            orig_cwd: std::path::PathBuf,
        }
        impl Drop for RestoreGuard {
            fn drop(&mut self) {
                let _ = std::fs::set_permissions(
                    &self.root_dir,
                    std::fs::Permissions::from_mode(0o755),
                );
                let _ = std::env::set_current_dir(&self.orig_cwd);
            }
        }
        let _restore = RestoreGuard {
            root_dir: root_dir.clone(),
            orig_cwd,
        };

        let mut fs2 = PassthroughFs::new("tag", Config::default()).unwrap();
        fs2.set_root_dir(root_dir.to_str().unwrap().to_string())
            .unwrap();
        fs2.init(FsOptions::empty()).unwrap();
        let ctx = get_context();
        let entry = fs2.lookup(ctx, ROOT_ID, c"file.txt").unwrap();
        assert_ne!(
            fd_getfl(fs2.find_inode(entry.inode).unwrap().as_raw_descriptor()) & libc::O_PATH,
            0
        );

        std::fs::set_permissions(&root_dir, std::fs::Permissions::from_mode(0o000)).unwrap();
        let res = fs2.getxattr(ctx, entry.inode, c"user.nonexistent", 64);
        match res {
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(libc::ENODATA) | Some(libc::EOPNOTSUPP) | Some(libc::EACCES)
                ) => {}
            Err(e) => panic!("unexpected getxattr error: {e}"),
        }
    }

    #[test]
    fn zero_message_open_upgrades_o_path_regular_file() {
        use std::cell::Cell;
        use std::os::unix::fs::FileExt;
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::io::AsRawFd;
        use std::rc::Rc;

        struct TestWriter(Vec<u8>);
        impl io::Write for TestWriter {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0.extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        impl ZeroCopyWriter for TestWriter {
            fn write_from(&mut self, f: &mut File, count: usize, off: u64) -> io::Result<usize> {
                let mut buf = vec![0; count];
                let n = f.read_at(&mut buf, off)?;
                self.0.extend_from_slice(&buf[..n]);
                Ok(n)
            }
        }

        struct TestReader<'a>(&'a [u8]);
        impl io::Read for TestReader<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let n = buf.len().min(self.0.len());
                buf[..n].copy_from_slice(&self.0[..n]);
                self.0 = &self.0[n..];
                Ok(n)
            }
        }
        impl ZeroCopyReader for TestReader<'_> {
            fn read_to(&mut self, f: &mut File, count: usize, off: u64) -> io::Result<usize> {
                let n = count.min(self.0.len());
                let written = f.write_at(&self.0[..n], off)?;
                self.0 = &self.0[written..];
                Ok(written)
            }
        }

        struct TestMapper {
            last_flags: Rc<Cell<Option<libc::c_int>>>,
        }
        impl Mapper for TestMapper {
            fn map(
                &self,
                _mem_offset: u64,
                _size: usize,
                fd: &dyn AsRawFd,
                _file_offset: u64,
                _prot: Protection,
            ) -> io::Result<()> {
                self.last_flags.set(Some(fd_getfl(fd.as_raw_fd())));
                Ok(())
            }
            fn unmap(&self, _offset: u64, _size: u64) -> io::Result<()> {
                Ok(())
            }
        }

        let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
        let _guard = lock.lock().expect("acquire named lock");

        let temp_dir = TempDir::new().unwrap();
        let file_path = temp_dir.path().join("file.txt");
        std::fs::write(&file_path, b"hello world").unwrap();

        let cfg = Config {
            cache_policy: CachePolicy::Always,
            use_dax: true,
            ..Default::default()
        };
        let fs = PassthroughFs::new("tag", cfg).unwrap();
        fs.init(FsOptions::ZERO_MESSAGE_OPEN).unwrap();
        let ctx = get_context();

        // Exercise the real EACCES lookup fallback when unprivileged, then make the file
        // accessible again.
        // SAFETY: geteuid takes no arguments and cannot fail.
        if unsafe { libc::geteuid() } != 0 {
            std::fs::set_permissions(&file_path, std::fs::Permissions::from_mode(0o000)).unwrap();
        }
        let inode = lookup(&fs, &file_path).unwrap();
        std::fs::set_permissions(&file_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let reset_to_o_path = |inode: Inode| {
            let data = fs.find_inode(inode).unwrap();
            let mut file = data.file.lock();
            let path_file = fs
                .open_fd(file.as_raw_descriptor(), libc::O_PATH)
                .expect("open O_PATH fd");
            *file = OpenedFile::new(path_file, libc::O_PATH | libc::O_CLOEXEC | libc::O_NOFOLLOW);
        };

        // 1. read() upgrades an O_PATH regular file to O_RDONLY.
        // SAFETY: geteuid takes no arguments and cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            reset_to_o_path(inode);
        } else {
            assert_ne!(
                fd_getfl(fs.find_inode(inode).unwrap().as_raw_descriptor()) & libc::O_PATH,
                0
            );
        }
        let mut writer = TestWriter(Vec::new());
        let n = fs
            .read(ctx, inode, 0, &mut writer, 11, 0, None, 0)
            .expect("read on O_PATH regular file after chmod");
        assert_eq!(n, 11);
        assert_eq!(writer.0, b"hello world");
        {
            let data = fs.find_inode(inode).unwrap();
            let file = data.file.lock();
            assert_eq!(file.open_flags & libc::O_PATH, 0);
            assert_eq!(file.open_flags & libc::O_ACCMODE, libc::O_RDONLY);
            let kflags = fd_getfl(file.as_raw_descriptor());
            assert_eq!(kflags & libc::O_PATH, 0);
            assert_eq!(kflags & libc::O_ACCMODE, libc::O_RDONLY);
        }

        // 2. write() upgrades an O_PATH regular file to O_WRONLY (allowing mode 0200 files) and
        // clears O_PATH; a subsequent read() upgrades O_WRONLY to O_RDWR.
        reset_to_o_path(inode);
        // SAFETY: geteuid takes no arguments and cannot fail.
        if unsafe { libc::geteuid() } != 0 {
            std::fs::set_permissions(&file_path, std::fs::Permissions::from_mode(0o200)).unwrap();
        }
        let mut reader = TestReader(b"HELLO");
        let n = fs
            .write(ctx, inode, 0, &mut reader, 5, 0, None, false, 0)
            .expect("write on O_PATH regular file");
        assert_eq!(n, 5);
        std::fs::set_permissions(&file_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(std::fs::read(&file_path).unwrap(), b"HELLO world");
        {
            let data = fs.find_inode(inode).unwrap();
            let file = data.file.lock();
            assert_eq!(file.open_flags & libc::O_PATH, 0);
            assert_eq!(file.open_flags & libc::O_ACCMODE, libc::O_WRONLY);
            let kflags = fd_getfl(file.as_raw_descriptor());
            assert_eq!(kflags & libc::O_PATH, 0);
            assert_eq!(kflags & libc::O_ACCMODE, libc::O_WRONLY);
        }
        let mut writer = TestWriter(Vec::new());
        let n = fs
            .read(ctx, inode, 0, &mut writer, 11, 0, None, 0)
            .expect("read after O_WRONLY upgrade");
        assert_eq!(n, 11);
        assert_eq!(writer.0, b"HELLO world");
        {
            let data = fs.find_inode(inode).unwrap();
            let file = data.file.lock();
            assert_eq!(file.open_flags & libc::O_PATH, 0);
            assert_eq!(file.open_flags & libc::O_ACCMODE, libc::O_RDWR);
            let kflags = fd_getfl(file.as_raw_descriptor());
            assert_eq!(kflags & libc::O_PATH, 0);
            assert_eq!(kflags & libc::O_ACCMODE, libc::O_RDWR);
        }

        // 3. fallocate() upgrades an O_PATH regular file to O_WRONLY and clears O_PATH.
        reset_to_o_path(inode);
        match fs.fallocate(ctx, inode, 0, 0, 0, 32) {
            Ok(()) => {}
            Err(e) if e.raw_os_error() == Some(libc::EOPNOTSUPP) => {}
            Err(e) => panic!("unexpected fallocate error: {e}"),
        }
        {
            let data = fs.find_inode(inode).unwrap();
            let file = data.file.lock();
            assert_eq!(file.open_flags & libc::O_PATH, 0);
            assert_eq!(file.open_flags & libc::O_ACCMODE, libc::O_WRONLY);
        }

        // 4. set_up_mapping(PROT_READ) upgrades an O_PATH regular file to O_RDONLY.
        reset_to_o_path(inode);
        let mapped_flags = Rc::new(Cell::new(None));
        let mapper = TestMapper {
            last_flags: Rc::clone(&mapped_flags),
        };
        fs.set_up_mapping(ctx, inode, 0, 0, 0, 4096, libc::PROT_READ as u32, mapper)
            .expect("PROT_READ mapping on O_PATH regular file");
        let kflags = mapped_flags.get().expect("mapper.map was not called");
        assert_eq!(kflags & libc::O_PATH, 0);
        assert_eq!(kflags & libc::O_ACCMODE, libc::O_RDONLY);
        {
            let data = fs.find_inode(inode).unwrap();
            let file = data.file.lock();
            assert_eq!(file.open_flags & libc::O_PATH, 0);
            assert_eq!(file.open_flags & libc::O_ACCMODE, libc::O_RDONLY);
        }

        // 5. set_up_mapping(PROT_READ | PROT_WRITE) upgrades an O_PATH regular file to O_RDWR.
        reset_to_o_path(inode);
        let mapped_flags = Rc::new(Cell::new(None));
        let mapper = TestMapper {
            last_flags: Rc::clone(&mapped_flags),
        };
        fs.set_up_mapping(
            ctx,
            inode,
            0,
            0,
            0,
            4096,
            (libc::PROT_READ | libc::PROT_WRITE) as u32,
            mapper,
        )
        .expect("PROT_READ|PROT_WRITE mapping on O_PATH regular file");
        let kflags = mapped_flags.get().expect("mapper.map was not called");
        assert_eq!(kflags & libc::O_PATH, 0);
        assert_eq!(kflags & libc::O_ACCMODE, libc::O_RDWR);
        {
            let data = fs.find_inode(inode).unwrap();
            let file = data.file.lock();
            assert_eq!(file.open_flags & libc::O_PATH, 0);
            assert_eq!(file.open_flags & libc::O_ACCMODE, libc::O_RDWR);
        }

        // 6. enable_verity() with zero_message_open=true upgrades an O_PATH regular file to
        // O_RDONLY so FS_IOC_ENABLE_VERITY does not fail with EBADF on the O_PATH fd.
        reset_to_o_path(inode);
        let arg = vec![0u8; size_of::<fsverity_enable_arg>()];
        let reply = fs
            .enable_verity(inode, 0, io::Cursor::new(arg))
            .expect("enable_verity should return IoctlReply::Done");
        match reply {
            IoctlReply::Done(Ok(_)) => {}
            IoctlReply::Done(Err(e)) => {
                assert_ne!(e.raw_os_error(), Some(libc::EBADF));
            }
            IoctlReply::Retry { .. } => panic!("unexpected IoctlReply::Retry"),
        }
        {
            let data = fs.find_inode(inode).unwrap();
            let file = data.file.lock();
            assert_eq!(file.open_flags & libc::O_PATH, 0);
            assert_eq!(file.open_flags & libc::O_ACCMODE, libc::O_RDONLY);
        }
    }

    #[test]
    fn zero_message_open_rejects_o_path_upgrade_on_non_regular_inodes() {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::io::AsRawFd;

        struct PanicWriter;
        impl io::Write for PanicWriter {
            fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
                unreachable!("must fail before write")
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        impl ZeroCopyWriter for PanicWriter {
            fn write_from(&mut self, _f: &mut File, _count: usize, _off: u64) -> io::Result<usize> {
                unreachable!("must fail before write_from")
            }
        }

        struct PanicReader;
        impl io::Read for PanicReader {
            fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
                unreachable!("must fail before read")
            }
        }
        impl ZeroCopyReader for PanicReader {
            fn read_to(&mut self, _f: &mut File, _count: usize, _off: u64) -> io::Result<usize> {
                unreachable!("must fail before read_to")
            }
        }

        struct PanicMapper;
        impl Mapper for PanicMapper {
            fn map(
                &self,
                _mem_offset: u64,
                _size: usize,
                _fd: &dyn AsRawFd,
                _file_offset: u64,
                _prot: Protection,
            ) -> io::Result<()> {
                unreachable!("must fail before map")
            }
            fn unmap(&self, _offset: u64, _size: u64) -> io::Result<()> {
                Ok(())
            }
        }

        let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
        let _guard = lock.lock().expect("acquire named lock");

        let temp_dir = TempDir::new().unwrap();
        create_test_data(&temp_dir, &["subdir"], &[]);
        let fifo_path = temp_dir.path().join("pipe");
        let fifo_cstr = CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
        // SAFETY: `fifo_cstr` is a valid NUL-terminated path and we check the return value.
        assert_eq!(unsafe { libc::mkfifo(fifo_cstr.as_ptr(), 0o600) }, 0);

        let cfg = Config {
            cache_policy: CachePolicy::Always,
            use_dax: true,
            ..Default::default()
        };
        let fs = PassthroughFs::new("tag", cfg).unwrap();
        // Enable ZERO_MESSAGE_OPEN only so both the FIFO and the directory keep O_PATH inodes.
        fs.init(FsOptions::ZERO_MESSAGE_OPEN).unwrap();
        let ctx = get_context();

        let fifo_inode = lookup(&fs, &fifo_path).unwrap();
        let dir_inode = lookup(&fs, &temp_dir.path().join("subdir")).unwrap();

        for inode in [fifo_inode, dir_inode] {
            assert_eq!(
                fs.read(ctx, inode, 0, PanicWriter, 16, 0, None, 0)
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::EBADF)
            );
            assert_eq!(
                fs.write(ctx, inode, 0, PanicReader, 16, 0, None, false, 0)
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::EBADF)
            );
            assert_eq!(
                fs.fallocate(ctx, inode, 0, 0, 0, 16)
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::EBADF)
            );
            assert_eq!(
                fs.set_up_mapping(
                    ctx,
                    inode,
                    0,
                    0,
                    0,
                    4096,
                    libc::PROT_READ as u32,
                    PanicMapper
                )
                .unwrap_err()
                .raw_os_error(),
                Some(libc::EBADF)
            );
            assert_eq!(
                fs.set_up_mapping(
                    ctx,
                    inode,
                    0,
                    0,
                    0,
                    4096,
                    (libc::PROT_READ | libc::PROT_WRITE) as u32,
                    PanicMapper,
                )
                .unwrap_err()
                .raw_os_error(),
                Some(libc::EBADF)
            );

            // InodeData must remain O_PATH.
            let data = fs.find_inode(inode).unwrap();
            let file = data.file.lock();
            assert_ne!(file.open_flags & libc::O_PATH, 0);
            assert_ne!(fd_getfl(file.as_raw_descriptor()) & libc::O_PATH, 0);
        }
    }

    #[test]
    fn casefold_atomic_open_on_o_path_dir() {
        let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
        let _guard = lock.lock().expect("acquire named lock");

        // At default credentials, restore_default_creds() should be a no-op.
        let (gid, uid) = restore_default_creds().unwrap();
        assert!(gid.is_none());
        assert!(uid.is_none());

        let temp_dir = TempDir::new().unwrap();
        create_test_data(&temp_dir, &["SubDir"], &["SubDir/ExistingFile.txt"]);

        let cfg = Config {
            ascii_casefold: true,
            cache_policy: CachePolicy::Auto,
            ..Default::default()
        };
        let fs = PassthroughFs::new("tag", cfg).unwrap();
        fs.init(FsOptions::empty()).unwrap();
        let ctx = get_context();

        let dir_inode = lookup(&fs, &temp_dir.path().join("SubDir")).unwrap();
        assert_ne!(
            fd_getfl(fs.find_inode(dir_inode).unwrap().as_raw_descriptor()) & libc::O_PATH,
            0
        );

        // Creating a missing file via atomic_open triggers a casefold cache miss on the O_PATH
        // parent directory and must fall through to O_CREAT cleanly.
        let (created, handle, opts) = fs
            .atomic_open(
                ctx,
                dir_inode,
                c"newfile.txt",
                0o644,
                (libc::O_CREAT | libc::O_RDWR) as u32,
                0,
                None,
            )
            .unwrap();
        assert!(opts.contains(OpenOptions::FILE_CREATED));
        fs.do_release(created.inode, handle.unwrap()).unwrap();
        assert!(temp_dir.path().join("SubDir/newfile.txt").exists());

        // Case-insensitive atomic_open of an existing file also succeeds while preserving O_PATH.
        let (existing, handle, opts) = fs
            .atomic_open(
                ctx,
                dir_inode,
                c"existingfile.txt",
                0o644,
                libc::O_RDONLY as u32,
                0,
                None,
            )
            .unwrap();
        assert!(!opts.contains(OpenOptions::FILE_CREATED));
        fs.do_release(existing.inode, handle.unwrap()).unwrap();
        assert_ne!(
            fd_getfl(fs.find_inode(dir_inode).unwrap().as_raw_descriptor()) & libc::O_PATH,
            0
        );
    }
}

#[cfg(test)]
#[cfg(feature = "arc_quota")]
mod quota_tests;
