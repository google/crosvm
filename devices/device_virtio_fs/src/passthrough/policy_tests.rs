// Copyright 2026 The ChromiumOS Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Tests for the policy checks of `PassthroughFs`.
//!
//! `fuse::Server` rejects most requests that modify a read-only file system, and its own tests
//! cover that. The tests here cover what `PassthroughFs` has to check by itself, and a few
//! requests that are sent through a real `Server` to check that the two fit together.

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

// Without `ZERO_MESSAGE_OPENDIR` every directory gets a handle. With it, the guest sends
// directory ioctls with handle 0, and the ioctl helpers only fall back to the inode when
// `ZERO_MESSAGE_OPEN` is enabled as well, which it never is on a read-only share.
#[test]
fn read_only_always_cache_dir_ioctl_has_handle() {
    let lock = NamedLock::create(UNITTEST_LOCK_NAME).expect("create named lock");
    let _guard = lock.lock().expect("acquire named lock");

    let zero_message = FsOptions::ZERO_MESSAGE_OPEN | FsOptions::ZERO_MESSAGE_OPENDIR;
    let offered = zero_message | FsOptions::HAS_IOCTL_DIR;

    // A writable share with `cache=always` uses both options.
    let share = Share::new();
    let cfg = Config {
        cache_policy: CachePolicy::Always,
        ..Default::default()
    };
    let (_, enabled) = share.serve_with_server(cfg, offered);
    assert!(enabled.contains(zero_message));

    let cfg = Config {
        cache_policy: CachePolicy::Always,
        ..read_only_cfg()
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
