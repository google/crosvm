// Copyright 2026 The ChromiumOS Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Tests for the policy checks of `PassthroughFs`.
//!
//! `fuse::Server` rejects most requests that modify a read-only file system, and its own tests
//! cover that. The tests here cover what `PassthroughFs` has to check by itself, and a few
//! requests that are sent through a real `Server` to check that the two fit together.

use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::path::PathBuf;

use fuse::sys::InHeader;
use fuse::sys::InitIn;
use fuse::sys::InitOut;
use fuse::sys::IoctlIn;
use fuse::sys::IoctlOut;
use fuse::sys::Opcode;
use fuse::sys::OpenIn;
use fuse::sys::OpenOut;
use fuse::sys::OutHeader;
use fuse::sys::KERNEL_MINOR_VERSION;
use fuse::sys::KERNEL_VERSION;
use fuse::Reader;
use fuse::Server;
use fuse::Writer;
use named_lock::NamedLock;
use tempfile::TempDir;

use super::tests::get_context;
use super::tests::UNITTEST_LOCK_NAME;
use super::*;
use crate::config::SharePolicy;

const FILE_CONTENT: &[u8] = b"data";

/// A shared directory that contains `hello.txt` and `subdir`.
struct Share {
    dir: TempDir,
}

impl Share {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        std::fs::create_dir(dir.path().join("subdir")).unwrap();
        std::fs::write(dir.path().join("hello.txt"), FILE_CONTENT).unwrap();
        Share { dir }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn new_fs(&self, cfg: Config) -> PassthroughFs {
        let mut fs = PassthroughFs::new("tag", cfg).unwrap();
        fs.set_root_dir(self.dir.path().to_str().unwrap().to_string())
            .unwrap();
        fs
    }

    /// Serves the directory without a `Server`, offering `capable` to `init`.
    fn serve(&self, cfg: Config, capable: FsOptions) -> PassthroughFs {
        let fs = self.new_fs(cfg);
        fs.init(capable).unwrap();
        fs
    }

    /// Serves the directory through a `Server` and sends `FUSE_INIT` with the `offered` options.
    /// Returns the server and the options that it enabled.
    fn serve_with_server(
        &self,
        cfg: Config,
        offered: FsOptions,
    ) -> (Server<PassthroughFs>, FsOptions) {
        let server = Server::new(self.new_fs(cfg));
        let body = InitIn {
            major: KERNEL_VERSION,
            minor: KERNEL_MINOR_VERSION,
            max_readahead: 0,
            flags: offered.bits() as u32,
        };
        let (errno, reply) = request(&server, Opcode::Init, ROOT_ID, body.as_bytes());
        assert_eq!(errno, 0);
        let (out, _) = InitOut::read_from_prefix(&reply).unwrap();
        (server, FsOptions::from_bits_truncate(u64::from(out.flags)))
    }
}

fn read_only_cfg() -> Config {
    Config {
        read_only: true,
        ..Default::default()
    }
}

fn restricted_cfg() -> Config {
    Config {
        policy: SharePolicy::Restricted,
        ..Default::default()
    }
}

/// Creates a FIFO at `path`. Returns `false` if SELinux does not let the test do that, which is
/// the case when it runs as the shell user on Android.
fn make_fifo(path: &Path) -> bool {
    let c_path = CString::new(path.to_str().unwrap()).unwrap();
    // SAFETY: `c_path` is a valid NUL-terminated string and the return value is checked.
    if unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) } == 0 {
        return true;
    }
    let err = io::Error::last_os_error();
    if cfg!(target_os = "android") && err.raw_os_error() == Some(libc::EACCES) {
        return false;
    }
    panic!("mkfifo failed: {err}");
}

/// Binds a Unix socket at `path`. Returns `None` in the case that `make_fifo` returns `false`.
fn bind_socket(path: &Path) -> Option<UnixListener> {
    match UnixListener::bind(path) {
        Ok(listener) => Some(listener),
        Err(e) if cfg!(target_os = "android") && e.raw_os_error() == Some(libc::EACCES) => None,
        Err(e) => panic!("bind failed: {e}"),
    }
}

/// Returns the errno that `res` failed with, or `None` if it succeeded.
fn errno<T>(res: io::Result<T>) -> Option<i32> {
    res.err().and_then(|e| e.raw_os_error())
}

fn refcount(fs: &PassthroughFs, inode: Inode) -> u64 {
    fs.find_inode(inode)
        .unwrap()
        .refcount
        .load(Ordering::Relaxed)
}

struct TestReader(io::Cursor<Vec<u8>>);

impl io::Read for TestReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl Reader for TestReader {}

impl ZeroCopyReader for TestReader {
    fn read_to(&mut self, _f: &mut File, _count: usize, _off: u64) -> io::Result<usize> {
        Err(io::Error::from_raw_os_error(libc::ENOSYS))
    }
}

#[derive(Default)]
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

impl Writer for TestWriter {
    type ClosureWriter = Self;

    fn write_at<F>(&mut self, _offset: usize, f: F) -> io::Result<usize>
    where
        F: Fn(&mut Self::ClosureWriter) -> io::Result<usize>,
    {
        f(self)
    }

    fn has_sufficient_buffer(&self, _size: u32) -> bool {
        true
    }
}

impl ZeroCopyWriter for TestWriter {
    fn write_from(&mut self, _f: &mut File, _count: usize, _off: u64) -> io::Result<usize> {
        Err(io::Error::from_raw_os_error(libc::ENOSYS))
    }
}

struct TestMapper;

impl Mapper for TestMapper {
    fn map(
        &self,
        _mem_offset: u64,
        _size: usize,
        _fd: &dyn std::os::unix::io::AsRawFd,
        _file_offset: u64,
        _prot: Protection,
    ) -> io::Result<()> {
        Ok(())
    }

    fn unmap(&self, _offset: u64, _size: u64) -> io::Result<()> {
        Ok(())
    }
}

/// Sends one request to `server` on behalf of the current user. Returns the errno of the reply,
/// which is 0 on success, and the reply without its header.
fn request(
    server: &Server<PassthroughFs>,
    opcode: Opcode,
    nodeid: u64,
    body: &[u8],
) -> (i32, Vec<u8>) {
    let ctx = get_context();
    let header = InHeader {
        len: (size_of::<InHeader>() + body.len()) as u32,
        opcode: opcode as u32,
        unique: 1,
        nodeid,
        uid: ctx.uid,
        gid: ctx.gid,
        pid: ctx.pid as u32,
        ..Default::default()
    };
    let mut message = header.as_bytes().to_vec();
    message.extend_from_slice(body);

    let mut w = TestWriter::default();
    server
        .handle_message(TestReader(io::Cursor::new(message)), &mut w, TestMapper)
        .unwrap();
    let (out, payload) = OutHeader::read_from_prefix(&w.0).unwrap();
    (-out.error, payload.to_vec())
}

#[test]
fn read_only_is_reported_to_server() {
    let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
    let _guard = lock.lock().expect("acquire named lock");

    let share = Share::new();
    assert!(!share.new_fs(Config::default()).is_read_only());
    assert!(share.new_fs(read_only_cfg()).is_read_only());
}

#[test]
fn server_rejects_writes_to_read_only_share() {
    let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
    let _guard = lock.lock().expect("acquire named lock");

    let share = Share::new();
    let (server, _) = share.serve_with_server(read_only_cfg(), FsOptions::empty());
    let (errno, _) = request(&server, Opcode::Unlink, ROOT_ID, b"hello.txt\0");
    assert_eq!(errno, libc::EROFS);
    assert_eq!(
        std::fs::read(share.path("hello.txt")).unwrap(),
        FILE_CONTENT
    );

    // The same request removes the file from a writable share.
    let share = Share::new();
    let (server, _) = share.serve_with_server(Config::default(), FsOptions::empty());
    let (errno, _) = request(&server, Opcode::Unlink, ROOT_ID, b"hello.txt\0");
    assert_eq!(errno, 0);
    assert!(!share.path("hello.txt").exists());
}

/// Checks that a `cache=always` share with `cfg` does not use `ZERO_MESSAGE_OPEN` and
/// `ZERO_MESSAGE_OPENDIR`, and that a directory ioctl works on it.
///
/// Without `ZERO_MESSAGE_OPENDIR`, every opened directory gets a handle so directory ioctls
/// dispatch through `find_handle` rather than falling back to the directory's inode.
fn check_always_cache_dir_ioctl_has_handle(cfg: Config) {
    let zero_message = FsOptions::ZERO_MESSAGE_OPEN | FsOptions::ZERO_MESSAGE_OPENDIR;
    let offered = zero_message | FsOptions::HAS_IOCTL_DIR;

    // An ordinary share with `cache=always` uses both options.
    let share = Share::new();
    let default_cfg = Config {
        cache_policy: CachePolicy::Always,
        ..Default::default()
    };
    let (_, enabled) = share.serve_with_server(default_cfg, offered);
    assert!(enabled.contains(zero_message));

    let cfg = Config {
        cache_policy: CachePolicy::Always,
        ..cfg
    };
    let (server, enabled) = share.serve_with_server(cfg, offered);
    assert!(!enabled.intersects(zero_message));

    let body = OpenIn {
        flags: (libc::O_RDONLY | libc::O_DIRECTORY) as u32,
        ..Default::default()
    };
    let (errno, reply) = request(&server, Opcode::Opendir, ROOT_ID, body.as_bytes());
    assert_eq!(errno, 0);
    let (opened, _) = OpenOut::read_from_prefix(&reply).unwrap();

    let body = IoctlIn {
        fh: opened.fh,
        flags: IoctlFlags::DIR.bits(),
        cmd: FS_IOC_FSGETXATTR as u32,
        arg: 0,
        in_size: 0,
        out_size: size_of::<fsxattr>() as u32,
    };
    let (errno, reply) = request(&server, Opcode::Ioctl, ROOT_ID, body.as_bytes());
    assert_eq!(errno, 0);
    // The host file system may not support the ioctl, but the handle has to be found.
    let (out, _) = IoctlOut::read_from_prefix(&reply).unwrap();
    assert_ne!(out.result, -libc::EBADF);
}

#[test]
fn read_only_always_cache_dir_ioctl_has_handle() {
    let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
    let _guard = lock.lock().expect("acquire named lock");

    check_always_cache_dir_ioctl_has_handle(read_only_cfg());
}

#[test]
fn restricted_always_cache_dir_ioctl_has_handle() {
    let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
    let _guard = lock.lock().expect("acquire named lock");

    check_always_cache_dir_ioctl_has_handle(restricted_cfg());
}

#[test]
fn read_only_open_checks_flags() {
    let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
    let _guard = lock.lock().expect("acquire named lock");

    let share = Share::new();
    let fs = share.serve(read_only_cfg(), FsOptions::empty());
    let ctx = get_context();
    let entry = fs.lookup(ctx, ROOT_ID, c"hello.txt").unwrap();

    let (handle, _) = fs.open(ctx, entry.inode, libc::O_RDONLY as u32).unwrap();
    fs.release(ctx, entry.inode, 0, handle.unwrap(), false, false, None)
        .unwrap();

    for flags in [
        libc::O_WRONLY,
        libc::O_RDWR,
        libc::O_ACCMODE,
        libc::O_RDONLY | libc::O_TRUNC,
        libc::O_RDONLY | libc::O_CREAT,
    ] {
        assert_eq!(
            errno(fs.open(ctx, entry.inode, flags as u32)),
            Some(libc::EROFS),
            "flags {flags:#x}"
        );
    }
    assert_eq!(
        std::fs::read(share.path("hello.txt")).unwrap(),
        FILE_CONTENT
    );
}

#[test]
fn read_only_atomic_open_existing_file() {
    let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
    let _guard = lock.lock().expect("acquire named lock");

    let share = Share::new();
    let fs = share.serve(read_only_cfg(), FsOptions::empty());
    let ctx = get_context();
    let atomic_open =
        |flags: i32| fs.atomic_open(ctx, ROOT_ID, c"hello.txt", 0o644, flags as u32, 0, None);

    // `O_CREAT` does not create anything when the file exists, so this is a read-only open.
    let (entry, handle, _) = atomic_open(libc::O_RDONLY | libc::O_CREAT).unwrap();
    fs.release(ctx, entry.inode, 0, handle.unwrap(), false, false, None)
        .unwrap();

    let refcount_before = refcount(&fs, entry.inode);
    for flags in [
        libc::O_WRONLY,
        libc::O_RDWR,
        libc::O_ACCMODE,
        libc::O_RDONLY | libc::O_TRUNC,
    ] {
        assert_eq!(
            errno(atomic_open(flags)),
            Some(libc::EROFS),
            "flags {flags:#x}"
        );
    }
    assert_eq!(
        errno(atomic_open(libc::O_RDONLY | libc::O_CREAT | libc::O_EXCL)),
        Some(libc::EEXIST)
    );
    // The guest does not send `FUSE_FORGET` for a failed request.
    assert_eq!(refcount(&fs, entry.inode), refcount_before);
    assert_eq!(
        std::fs::read(share.path("hello.txt")).unwrap(),
        FILE_CONTENT
    );
}

#[test]
fn read_only_atomic_open_does_not_create() {
    let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
    let _guard = lock.lock().expect("acquire named lock");

    let share = Share::new();
    let fs = share.serve(read_only_cfg(), FsOptions::empty());
    let ctx = get_context();

    for flags in [libc::O_RDONLY | libc::O_CREAT, libc::O_RDWR | libc::O_CREAT] {
        assert_eq!(
            errno(fs.atomic_open(ctx, ROOT_ID, c"new.txt", 0o644, flags as u32, 0, None)),
            Some(libc::EROFS),
            "flags {flags:#x}"
        );
    }
    assert!(!share.path("new.txt").exists());
}

#[test]
fn read_only_atomic_open_precedes_allowlist() {
    let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
    let _guard = lock.lock().expect("acquire named lock");

    let ctx = get_context();
    let flags = (libc::O_RDWR | libc::O_CREAT) as u32;

    // An empty allowlist does not allow creating a file.
    let share = Share::new();
    let mut fs = share.serve(Config::default(), FsOptions::empty());
    fs.set_allowlist(Some(Arc::new(RwLock::new(PathAllowlist::new()))));
    assert_eq!(
        errno(fs.atomic_open(ctx, ROOT_ID, c"new.txt", 0o644, flags, 0, None)),
        Some(libc::EACCES)
    );

    // A read-only share reports `EROFS` no matter what the allowlist says.
    let mut fs = share.serve(read_only_cfg(), FsOptions::empty());
    fs.set_allowlist(Some(Arc::new(RwLock::new(PathAllowlist::new()))));
    assert_eq!(
        errno(fs.atomic_open(ctx, ROOT_ID, c"new.txt", 0o644, flags, 0, None)),
        Some(libc::EROFS)
    );
    assert!(!share.path("new.txt").exists());
}

#[test]
fn ioctl_cmd_classification() {
    let cases = [
        (
            FS_IOC_GET_ENCRYPTION_POLICY_EX,
            IoctlCmd::GetEncryptionPolicyEx,
            false,
        ),
        (FS_IOC_FSGETXATTR, IoctlCmd::FsGetXattr, false),
        (FS_IOC_FSSETXATTR, IoctlCmd::FsSetXattr, true),
        (FS_IOC32_GETFLAGS, IoctlCmd::GetFlags, false),
        (FS_IOC64_GETFLAGS, IoctlCmd::GetFlags, false),
        (FS_IOC32_SETFLAGS, IoctlCmd::SetFlags, true),
        (FS_IOC64_SETFLAGS, IoctlCmd::SetFlags, true),
        (FS_IOC_ENABLE_VERITY, IoctlCmd::EnableVerity, true),
        (FS_IOC_MEASURE_VERITY, IoctlCmd::MeasureVerity, false),
        #[cfg(feature = "arc_quota")]
        (FS_IOC_SETPERMISSION, IoctlCmd::SetPermission, true),
        #[cfg(feature = "arc_quota")]
        (FS_IOC_SETPATHXATTR, IoctlCmd::SetPathXattr, true),
    ];
    for (raw, cmd, mutating) in cases {
        assert_eq!(IoctlCmd::from_raw(raw as u32), Some(cmd), "{raw:#x}");
        assert_eq!(cmd.is_mutating(), mutating, "{cmd:?}");
    }
    assert_eq!(IoctlCmd::from_raw(0xdead_beef), None);
}

#[test]
fn read_only_rejects_mutating_ioctls() {
    let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
    let _guard = lock.lock().expect("acquire named lock");

    let share = Share::new();
    let fs = share.serve(read_only_cfg(), FsOptions::empty());
    let ctx = get_context();
    let entry = fs.lookup(ctx, ROOT_ID, c"hello.txt").unwrap();
    let (handle, _) = fs.open(ctx, entry.inode, libc::O_RDONLY as u32).unwrap();
    let handle = handle.unwrap();
    let ioctl = |cmd: u32, out_size: u32| {
        fs.ioctl(
            ctx,
            entry.inode,
            handle,
            IoctlFlags::empty(),
            cmd,
            0,
            0,
            out_size,
            io::empty(),
        )
    };

    for cmd in [
        FS_IOC_FSSETXATTR,
        FS_IOC32_SETFLAGS,
        FS_IOC64_SETFLAGS,
        FS_IOC_ENABLE_VERITY,
    ] {
        assert_eq!(
            errno(ioctl(cmd as u32, 0)),
            Some(libc::EROFS),
            "cmd {cmd:#x}"
        );
    }
    assert_eq!(errno(ioctl(0xdead_beef, 0)), Some(libc::ENOTTY));
    // A query is passed on to the host file system, whether or not that supports it.
    assert!(ioctl(FS_IOC_FSGETXATTR as u32, size_of::<fsxattr>() as u32).is_ok());

    fs.release(ctx, entry.inode, 0, handle, false, false, None)
        .unwrap();
}

#[test]
fn opendir_ignores_guest_flags() {
    let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
    let _guard = lock.lock().expect("acquire named lock");

    let share = Share::new();
    let fs = share.serve(Config::default(), FsOptions::empty());
    let ctx = get_context();

    // With these flags the host would create an unnamed file in the directory.
    let (handle, _) = fs
        .opendir(ctx, ROOT_ID, (libc::O_TMPFILE | libc::O_RDWR) as u32)
        .unwrap();
    let handle = handle.expect("opendir must return a handle");
    {
        let data = fs.find_handle(handle, ROOT_ID).unwrap();
        let file = data.file.lock();
        assert_eq!(FileFlags::from_file(&*file).unwrap(), FileFlags::Read);
        let st = stat(&*file).unwrap();
        assert_eq!(st.st_mode & libc::S_IFMT, libc::S_IFDIR);
    }
    fs.releasedir(ctx, ROOT_ID, 0, handle).unwrap();
}

#[test]
fn open_rejects_creat_and_tmpfile() {
    let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
    let _guard = lock.lock().expect("acquire named lock");

    let share = Share::new();
    let fs = share.serve(Config::default(), FsOptions::empty());
    let ctx = get_context();
    let dir = fs.lookup(ctx, ROOT_ID, c"subdir").unwrap();
    let file = fs.lookup(ctx, ROOT_ID, c"hello.txt").unwrap();

    // `FUSE_OPEN` only opens what a lookup found, so neither flag has a meaning for it.
    assert_eq!(
        errno(fs.open(ctx, dir.inode, (libc::O_TMPFILE | libc::O_RDWR) as u32)),
        Some(libc::EINVAL)
    );
    assert_eq!(
        errno(fs.open(ctx, file.inode, (libc::O_RDWR | libc::O_CREAT) as u32)),
        Some(libc::EINVAL)
    );

    let refcount_before = refcount(&fs, dir.inode);
    assert_eq!(
        errno(fs.atomic_open(
            ctx,
            ROOT_ID,
            c"subdir",
            0o644,
            (libc::O_TMPFILE | libc::O_RDWR) as u32,
            0,
            None
        )),
        Some(libc::EINVAL)
    );
    assert_eq!(refcount(&fs, dir.inode), refcount_before);

    // Ordinary opens of a writable share are not affected.
    let (handle, _) = fs.open(ctx, file.inode, libc::O_RDWR as u32).unwrap();
    fs.release(ctx, file.inode, 0, handle.unwrap(), false, false, None)
        .unwrap();
    let (entry, handle, _) = fs
        .atomic_open(
            ctx,
            ROOT_ID,
            c"hello.txt",
            0o644,
            (libc::O_RDWR | libc::O_CREAT) as u32,
            0,
            None,
        )
        .unwrap();
    fs.release(ctx, entry.inode, 0, handle.unwrap(), false, false, None)
        .unwrap();
}

#[test]
fn passthrough_policy_allows_links_and_special_nodes() {
    let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
    let _guard = lock.lock().expect("acquire named lock");

    let share = Share::new();
    let fs = share.serve(Config::default(), FsOptions::empty());
    let ctx = get_context();
    let file = fs.lookup(ctx, ROOT_ID, c"hello.txt").unwrap();

    // SELinux does not let the shell user on Android create hard links and FIFOs; see
    // `make_fifo`. What matters here is that the policy does not reject them.
    let allowed = |res: io::Result<Entry>| match res {
        Ok(_) => {}
        Err(e) if cfg!(target_os = "android") && e.raw_os_error() == Some(libc::EACCES) => {}
        Err(e) => panic!("rejected: {e}"),
    };
    fs.symlink(ctx, c"hello.txt", ROOT_ID, c"sym", None)
        .unwrap();
    allowed(fs.link(ctx, file.inode, ROOT_ID, c"hard"));
    fs.mknod(ctx, ROOT_ID, c"node", 0o600 | libc::S_IFREG, 0, 0, None)
        .unwrap();
    allowed(fs.mknod(ctx, ROOT_ID, c"fifo", 0o600 | libc::S_IFIFO, 0, 0, None));
}

#[test]
fn restricted_rejects_links_and_special_nodes() {
    let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
    let _guard = lock.lock().expect("acquire named lock");

    let share = Share::new();
    let fs = share.serve(restricted_cfg(), FsOptions::empty());
    let ctx = get_context();
    let file = fs.lookup(ctx, ROOT_ID, c"hello.txt").unwrap();

    assert_eq!(
        errno(fs.symlink(ctx, c"hello.txt", ROOT_ID, c"sym", None)),
        Some(libc::EPERM)
    );
    assert_eq!(
        errno(fs.link(ctx, file.inode, ROOT_ID, c"hard")),
        Some(libc::EPERM)
    );
    for mode in [libc::S_IFIFO, libc::S_IFREG] {
        assert_eq!(
            errno(fs.mknod(ctx, ROOT_ID, c"node", 0o600 | mode, 0, 0, None)),
            Some(libc::EPERM),
            "mode {mode:#o}"
        );
    }
    for name in ["sym", "hard", "node"] {
        assert!(share.path(name).symlink_metadata().is_err(), "{name}");
    }

    // Regular files and directories can still be created.
    let (entry, handle, _) = fs
        .create(
            ctx,
            ROOT_ID,
            c"regular.txt",
            0o644,
            libc::O_RDWR as u32,
            0,
            None,
        )
        .unwrap();
    fs.release(ctx, entry.inode, 0, handle.unwrap(), false, false, None)
        .unwrap();
    fs.mkdir(ctx, ROOT_ID, c"newdir", 0o755, 0, None).unwrap();
}

// The policy forbids these for the whole share, so the answer does not depend on the allowlist or
// on whether the request makes sense.
#[test]
fn restricted_rejects_special_nodes_before_other_checks() {
    let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
    let _guard = lock.lock().expect("acquire named lock");

    const NO_SUCH_INODE: Inode = 0xdead_beef;
    let ctx = get_context();
    // Returns the errno of `symlink`, `link` and `mknod` in `parent`.
    let attempt = |fs: &PassthroughFs, inode: Inode, parent: Inode, name: &CStr| {
        [
            errno(fs.symlink(ctx, c"hello.txt", parent, name, None)),
            errno(fs.link(ctx, inode, parent, name)),
            errno(fs.mknod(ctx, parent, name, 0o600 | libc::S_IFREG, 0, 0, None)),
        ]
    };

    // On an ordinary share an empty allowlist does not allow creating anything, and a request
    // that names an unknown inode or has a `/` in the name is rejected as such.
    let share = Share::new();
    let mut fs = share.serve(Config::default(), FsOptions::empty());
    // An empty allowlist hides the file as well, so it is looked up first.
    let file = fs.lookup(ctx, ROOT_ID, c"hello.txt").unwrap().inode;
    fs.set_allowlist(Some(Arc::new(RwLock::new(PathAllowlist::new()))));
    assert_eq!(attempt(&fs, file, ROOT_ID, c"new"), [Some(libc::EACCES); 3]);
    assert_eq!(
        attempt(&fs, NO_SUCH_INODE, NO_SUCH_INODE, c"new"),
        [Some(libc::EBADF); 3]
    );
    assert_eq!(attempt(&fs, file, ROOT_ID, c"a/b"), [Some(libc::EINVAL); 3]);

    // On a restricted share all of them are `EPERM`.
    let mut fs = share.serve(restricted_cfg(), FsOptions::empty());
    let file = fs.lookup(ctx, ROOT_ID, c"hello.txt").unwrap().inode;
    fs.set_allowlist(Some(Arc::new(RwLock::new(PathAllowlist::new()))));
    assert_eq!(attempt(&fs, file, ROOT_ID, c"new"), [Some(libc::EPERM); 3]);
    assert_eq!(
        attempt(&fs, NO_SUCH_INODE, NO_SUCH_INODE, c"new"),
        [Some(libc::EPERM); 3]
    );
    assert_eq!(attempt(&fs, file, ROOT_ID, c"a/b"), [Some(libc::EPERM); 3]);
    assert!(share.path("new").symlink_metadata().is_err());
}

// `atomic_open` reports a name that exists as `EEXIST` when it is asked to create it exclusively,
// whatever the name is and whatever the policy says about it.
#[test]
fn atomic_open_excl_reports_existing_names() {
    let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
    let _guard = lock.lock().expect("acquire named lock");

    let share = Share::new();
    std::os::unix::fs::symlink("hello.txt", share.path("sym")).unwrap();
    std::os::unix::fs::symlink("missing.txt", share.path("dangling")).unwrap();
    let mut names = vec![c"hello.txt", c"subdir", c"sym", c"dangling"];
    if make_fifo(&share.path("fifo")) {
        names.push(c"fifo");
    }
    let _listener = bind_socket(&share.path("sock"));
    if _listener.is_some() {
        names.push(c"sock");
    }

    let excl = libc::O_RDWR | libc::O_CREAT | libc::O_EXCL;
    let read_only_restricted = Config {
        read_only: true,
        ..restricted_cfg()
    };
    for cfg in [Config::default(), restricted_cfg(), read_only_restricted] {
        let label = format!("{:?} read_only={}", cfg.policy, cfg.read_only);
        let fs = share.serve(cfg, FsOptions::empty());
        let ctx = get_context();
        for name in &names {
            let entry = fs.lookup(ctx, ROOT_ID, name).unwrap();
            let refcount_before = refcount(&fs, entry.inode);
            assert_eq!(
                errno(fs.atomic_open(ctx, ROOT_ID, name, 0o644, excl as u32, 0, None)),
                Some(libc::EEXIST),
                "{label} {name:?}"
            );
            assert_eq!(
                refcount(&fs, entry.inode),
                refcount_before,
                "{label} {name:?}"
            );
        }
    }
    assert!(!share.path("missing.txt").exists());
}

// Without the restricted policy `atomic_open` does not open a symlink. It returns the entry of
// the symlink without a handle, and the guest resolves it.
#[test]
fn passthrough_policy_atomic_open_returns_symlink_entry() {
    let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
    let _guard = lock.lock().expect("acquire named lock");

    let share = Share::new();
    std::os::unix::fs::symlink("hello.txt", share.path("sym")).unwrap();
    let fs = share.serve(Config::default(), FsOptions::empty());
    let ctx = get_context();
    let sym = fs.lookup(ctx, ROOT_ID, c"sym").unwrap();

    for flags in [libc::O_RDONLY, libc::O_RDWR, libc::O_RDWR | libc::O_CREAT] {
        let refcount_before = refcount(&fs, sym.inode);
        let (entry, handle, opts) = fs
            .atomic_open(ctx, ROOT_ID, c"sym", 0o644, flags as u32, 0, None)
            .unwrap();
        assert_eq!(entry.inode, sym.inode, "flags {flags:#x}");
        assert_eq!(
            entry.attr.st_mode & libc::S_IFMT,
            libc::S_IFLNK,
            "flags {flags:#x}"
        );
        assert!(handle.is_none(), "flags {flags:#x}");
        assert_eq!(opts, OpenOptions::empty(), "flags {flags:#x}");
        // The entry that is returned holds a lookup count, which the guest drops later.
        assert_eq!(
            refcount(&fs, sym.inode),
            refcount_before + 1,
            "flags {flags:#x}"
        );
    }
}

// On a restricted share a symlink goes through the same checks as any other file, so the flags
// are checked before the file type.
#[test]
fn restricted_atomic_open_symlink_checks_flags_first() {
    let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
    let _guard = lock.lock().expect("acquire named lock");

    let share = Share::new();
    std::os::unix::fs::symlink("hello.txt", share.path("sym")).unwrap();
    let ctx = get_context();
    let atomic_open = |fs: &PassthroughFs, flags: i32| {
        let sym = fs.lookup(ctx, ROOT_ID, c"sym").unwrap();
        let refcount_before = refcount(fs, sym.inode);
        let res = errno(fs.atomic_open(ctx, ROOT_ID, c"sym", 0o644, flags as u32, 0, None));
        // The guest does not send `FUSE_FORGET` for a failed request.
        assert_eq!(refcount(fs, sym.inode), refcount_before, "flags {flags:#x}");
        res
    };

    let fs = share.serve(restricted_cfg(), FsOptions::empty());
    for flags in [libc::O_RDONLY, libc::O_RDWR, libc::O_RDWR | libc::O_CREAT] {
        assert_eq!(
            atomic_open(&fs, flags),
            Some(libc::EPERM),
            "flags {flags:#x}"
        );
    }

    let cfg = Config {
        read_only: true,
        ..restricted_cfg()
    };
    let fs = share.serve(cfg, FsOptions::empty());
    assert_eq!(atomic_open(&fs, libc::O_RDONLY), Some(libc::EPERM));
    for flags in [libc::O_WRONLY, libc::O_RDWR, libc::O_RDONLY | libc::O_TRUNC] {
        assert_eq!(
            atomic_open(&fs, flags),
            Some(libc::EROFS),
            "flags {flags:#x}"
        );
    }
    assert_eq!(
        std::fs::read(share.path("hello.txt")).unwrap(),
        FILE_CONTENT
    );
}

#[test]
fn restricted_read_only_reports_erofs() {
    let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
    let _guard = lock.lock().expect("acquire named lock");

    let share = Share::new();
    let cfg = Config {
        read_only: true,
        ..restricted_cfg()
    };
    let (server, _) = share.serve_with_server(cfg, FsOptions::empty());
    // The server rejects these before it looks at the rest of the request.
    for opcode in [Opcode::Symlink, Opcode::Link, Opcode::Mknod] {
        let (errno, _) = request(&server, opcode, ROOT_ID, &[]);
        assert_eq!(errno, libc::EROFS, "{opcode:?}");
    }
}

// `create` rejects a name with a `/`, so the only symlink that it can meet is the name itself.
// It opens the name with `O_NOFOLLOW` and with `RESOLVE_NO_SYMLINKS`. Either of them is enough to
// reject that symlink, so this test passes with only one of the two.
#[test]
fn create_does_not_follow_symlinks() {
    let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
    let _guard = lock.lock().expect("acquire named lock");

    for cfg in [Config::default(), restricted_cfg()] {
        let policy = cfg.policy;
        let outside = TempDir::new().unwrap();
        let missing = outside.path().join("missing.txt");
        let existing = outside.path().join("existing.txt");
        std::fs::write(&existing, FILE_CONTENT).unwrap();

        let share = Share::new();
        std::os::unix::fs::symlink(&missing, share.path("to_missing")).unwrap();
        std::os::unix::fs::symlink(&existing, share.path("to_file")).unwrap();
        std::os::unix::fs::symlink(outside.path(), share.path("to_dir")).unwrap();
        // A symlink that stays inside the share is not followed either.
        std::os::unix::fs::symlink("hello.txt", share.path("to_inside")).unwrap();

        let fs = share.serve(cfg, FsOptions::empty());
        let ctx = get_context();
        let create = |name: &CStr, flags: i32| {
            errno(fs.create(ctx, ROOT_ID, name, 0o644, flags as u32, 0, None))
        };

        let truncate = libc::O_WRONLY | libc::O_TRUNC;
        for name in [c"to_missing", c"to_file", c"to_dir", c"to_inside"] {
            assert_eq!(
                create(name, libc::O_RDWR),
                Some(libc::ELOOP),
                "{policy:?} {name:?}"
            );
            assert_eq!(
                create(name, truncate),
                Some(libc::ELOOP),
                "{policy:?} {name:?}"
            );
            // With `O_EXCL` the name is reported as taken, which is what `open(2)` does.
            assert_eq!(
                create(name, libc::O_RDWR | libc::O_EXCL),
                Some(libc::EEXIST),
                "{policy:?} {name:?}"
            );
        }
        // A name cannot go through a symlink to a directory.
        assert_eq!(
            create(c"to_dir/new.txt", libc::O_RDWR),
            Some(libc::EINVAL),
            "{policy:?}"
        );

        // Nothing was created or truncated through a symlink.
        assert!(!missing.exists(), "{policy:?}");
        assert!(!outside.path().join("new.txt").exists(), "{policy:?}");
        assert_eq!(
            std::fs::read(&existing).unwrap(),
            FILE_CONTENT,
            "{policy:?}"
        );
        assert_eq!(
            std::fs::read(share.path("hello.txt")).unwrap(),
            FILE_CONTENT,
            "{policy:?}"
        );
    }
}

#[test]
fn restricted_rejects_special_inodes() {
    let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
    let _guard = lock.lock().expect("acquire named lock");

    let share = Share::new();
    std::os::unix::fs::symlink("hello.txt", share.path("sym")).unwrap();
    let mut names = vec![c"sym"];
    if make_fifo(&share.path("fifo")) {
        names.push(c"fifo");
    }
    let _listener = bind_socket(&share.path("sock"));
    if _listener.is_some() {
        names.push(c"sock");
    }

    for cache_policy in [CachePolicy::Auto, CachePolicy::Always] {
        let cfg = Config {
            cache_policy,
            use_dax: true,
            ..restricted_cfg()
        };
        let fs = share.serve(
            cfg,
            FsOptions::ZERO_MESSAGE_OPEN | FsOptions::ZERO_MESSAGE_OPENDIR,
        );
        let ctx = get_context();

        for name in &names {
            let entry = fs.lookup(ctx, ROOT_ID, name).unwrap();
            let refcount_before = refcount(&fs, entry.inode);

            // Opening a FIFO would block, and the other operations reach the file through
            // `/proc/self/fd`, which follows symlinks.
            assert_eq!(
                errno(fs.open(ctx, entry.inode, libc::O_RDONLY as u32)),
                Some(libc::EPERM),
                "{name:?}"
            );
            assert_eq!(
                errno(fs.atomic_open(ctx, ROOT_ID, name, 0o644, libc::O_RDONLY as u32, 0, None)),
                Some(libc::EPERM),
                "{name:?}"
            );
            assert_eq!(refcount(&fs, entry.inode), refcount_before, "{name:?}");

            // SAFETY: `stat64` is plain old data, so all zeroes is a valid value.
            let mut st: libc::stat64 = unsafe { mem::zeroed() };
            st.st_mode = 0o600;
            for valid in [SetattrValid::MODE, SetattrValid::SIZE] {
                assert_eq!(
                    errno(fs.setattr(ctx, entry.inode, st, None, valid)),
                    Some(libc::EPERM),
                    "{name:?}"
                );
            }
            assert_eq!(
                errno(fs.setxattr(ctx, entry.inode, c"user.test", b"v", 0)),
                Some(libc::EPERM),
                "{name:?}"
            );
            assert_eq!(
                errno(fs.getxattr(ctx, entry.inode, c"user.test", 0)),
                Some(libc::EPERM),
                "{name:?}"
            );
            assert_eq!(
                errno(fs.listxattr(ctx, entry.inode, 0)),
                Some(libc::EPERM),
                "{name:?}"
            );
            assert_eq!(
                errno(fs.removexattr(ctx, entry.inode, c"user.test")),
                Some(libc::EPERM),
                "{name:?}"
            );
            assert_eq!(
                errno(fs.set_up_mapping(
                    ctx,
                    entry.inode,
                    0,
                    0,
                    0,
                    4096,
                    libc::PROT_READ as u32,
                    TestMapper
                )),
                Some(libc::EPERM),
                "{name:?}"
            );
        }

        let sym = fs.lookup(ctx, ROOT_ID, c"sym").unwrap();
        assert_eq!(errno(fs.readlink(ctx, sym.inode)), Some(libc::EPERM));

        // Regular files are not affected.
        let file = fs.lookup(ctx, ROOT_ID, c"hello.txt").unwrap();
        let (handle, _) = fs.open(ctx, file.inode, libc::O_RDONLY as u32).unwrap();
        let handle = handle.expect("a restricted share does not use zero-message opens");
        fs.release(ctx, file.inode, 0, handle, false, false, None)
            .unwrap();
    }
}

#[test]
fn restricted_create_rejects_existing_special_files() {
    let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
    let _guard = lock.lock().expect("acquire named lock");

    let share = Share::new();
    std::os::unix::fs::symlink("hello.txt", share.path("sym")).unwrap();
    let has_fifo = make_fifo(&share.path("fifo"));
    let listener = bind_socket(&share.path("sock"));

    let fs = share.serve(restricted_cfg(), FsOptions::empty());
    let ctx = get_context();
    let create = |name: &CStr, flags: i32| {
        errno(fs.create(ctx, ROOT_ID, name, 0o644, flags as u32, 0, None))
    };

    if has_fifo {
        // Opening a FIFO without a reader for writing fails with `ENXIO`, so `EPERM` shows that
        // it was not opened.
        for flags in [libc::O_RDONLY, libc::O_WRONLY] {
            assert_eq!(
                create(c"fifo", flags),
                Some(libc::EPERM),
                "flags {flags:#x}"
            );
        }

        // With a reader, opening and closing the write end would hang up on the reader.
        let reader = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(share.path("fifo"))
            .unwrap();
        assert_eq!(create(c"fifo", libc::O_WRONLY), Some(libc::EPERM));
        let mut pfd = libc::pollfd {
            fd: reader.as_raw_descriptor(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` is a valid `pollfd` and the return value is checked.
        assert_eq!(unsafe { libc::poll(&mut pfd, 1, 0) }, 0);
        assert_eq!(pfd.revents & libc::POLLHUP, 0);
    }
    if listener.is_some() {
        assert_eq!(create(c"sock", libc::O_WRONLY), Some(libc::EPERM));
    }
    assert_eq!(create(c"sym", libc::O_WRONLY), Some(libc::ELOOP));
    // `open_fd` would open a directory read-only, which a create must not do.
    assert_eq!(create(c"subdir", libc::O_RDONLY), Some(libc::EISDIR));
}

#[test]
fn restricted_create_opens_regular_files() {
    let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
    let _guard = lock.lock().expect("acquire named lock");

    let share = Share::new();
    let fs = share.serve(restricted_cfg(), FsOptions::empty());
    let ctx = get_context();

    // An existing file is opened and truncated as requested.
    let (entry, handle, _) = fs
        .create(
            ctx,
            ROOT_ID,
            c"hello.txt",
            0o644,
            (libc::O_WRONLY | libc::O_TRUNC) as u32,
            0,
            None,
        )
        .unwrap();
    assert_eq!(entry.attr.st_size, 0);
    fs.release(ctx, entry.inode, 0, handle.unwrap(), false, false, None)
        .unwrap();
    assert!(std::fs::read(share.path("hello.txt")).unwrap().is_empty());

    // A new file is opened with the flags of the guest and nothing else.
    let (entry, handle, _) = fs
        .create(
            ctx,
            ROOT_ID,
            c"new.txt",
            0o644,
            libc::O_RDWR as u32,
            0,
            None,
        )
        .unwrap();
    let handle = handle.unwrap();
    let handle_fd = fs
        .find_handle(handle, entry.inode)
        .unwrap()
        .as_raw_descriptor();
    // SAFETY: `F_GETFL` takes no pointer and the return value is checked.
    let flags = unsafe { libc::fcntl(handle_fd, libc::F_GETFL) };
    assert!(flags >= 0);
    assert_eq!(flags & libc::O_PATH, 0);
    assert_eq!(flags & libc::O_ACCMODE, libc::O_RDWR);
    assert_eq!(flags & libc::O_NONBLOCK, 0);
    fs.release(ctx, entry.inode, 0, handle, false, false, None)
        .unwrap();
    assert!(share.path("new.txt").is_file());
}

#[test]
fn create_or_open_retries_when_name_disappears() {
    // The name is taken when the file is created and gone when it is opened, twice in a row.
    let mut creates = 0;
    let mut opens = 0;
    let res = create_or_open(
        || {
            creates += 1;
            Ok((creates == 3).then_some("created"))
        },
        || {
            opens += 1;
            Ok(None)
        },
    );
    assert_eq!(res.unwrap(), "created");
    assert_eq!((creates, opens), (3, 2));
}

#[test]
fn create_or_open_gives_up() {
    let mut creates = 0;
    let mut opens = 0;
    let res: io::Result<()> = create_or_open(
        || {
            creates += 1;
            Ok(None)
        },
        || {
            opens += 1;
            Ok(None)
        },
    );
    assert_eq!(errno(res), Some(libc::EAGAIN));
    assert_eq!(
        (creates, opens),
        (CREATE_OR_OPEN_ATTEMPTS, CREATE_OR_OPEN_ATTEMPTS)
    );
}

#[test]
fn create_or_open_returns_first_result_or_error() {
    let unreachable = || -> io::Result<Option<&str>> { panic!("must not be called") };
    let eio = || Err(io::Error::from_raw_os_error(libc::EIO));

    // A created file is returned without trying to open it.
    assert_eq!(
        create_or_open(|| Ok(Some("created")), unreachable).unwrap(),
        "created"
    );
    assert_eq!(
        create_or_open(|| Ok(None), || Ok(Some("opened"))).unwrap(),
        "opened"
    );
    // An error from either step is not retried.
    assert_eq!(errno(create_or_open(eio, unreachable)), Some(libc::EIO));
    let mut creates = 0;
    let res: io::Result<&str> = create_or_open(
        || {
            creates += 1;
            Ok(None)
        },
        eio,
    );
    assert_eq!(errno(res), Some(libc::EIO));
    assert_eq!(creates, 1);
}

// `create_or_open` retries only if a name that does not exist is reported as `None` and not as
// `ENOENT`.
#[test]
fn restricted_open_existing_regular() {
    let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
    let _guard = lock.lock().expect("acquire named lock");

    let share = Share::new();
    let fs = share.serve(restricted_cfg(), FsOptions::empty());
    let root = fs.find_inode(ROOT_ID).unwrap();
    let resolve = RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_SYMLINKS;
    let open = |name: &CStr| fs.open_existing_regular(&root, name, libc::O_RDONLY, resolve);

    assert!(open(c"missing.txt").unwrap().is_none());
    let (_file, st) = open(c"hello.txt").unwrap().expect("hello.txt exists");
    assert_eq!(st.st_mode & libc::S_IFMT, libc::S_IFREG);
    assert_eq!(st.st_size, FILE_CONTENT.len() as i64);
    assert_eq!(errno(open(c"subdir")), Some(libc::EISDIR));
}
