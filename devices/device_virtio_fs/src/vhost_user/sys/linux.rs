// Copyright 2022 The ChromiumOS Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use std::os::fd::OwnedFd;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::path::PathBuf;

use anyhow::bail;
use anyhow::Context;
use base::error;
use base::linux::max_open_files;
use base::safe_descriptor_from_cmdline_fd;
use base::sys::wait_for_pid;
use base::AsRawDescriptor;
use base::AsRawDescriptors;
use base::IntoRawDescriptor;
use base::RawDescriptor;
use base::UnixSeqpacketListener;
use cros_async::Executor;
use devices::virtio::vhost_user_backend::handler::DeviceRequestHandler;
use devices::virtio::vhost_user_backend::BackendConnection;
use jail::create_base_minijail;
use jail::create_base_minijail_without_pivot_root;
use minijail::Minijail;

use crate::vhost_user::FsBackend;
use crate::vhost_user::Options;
use crate::vhost_user::SharedDir;

fn default_uidmap() -> String {
    // SAFETY: trivially safe
    let euid = unsafe { libc::geteuid() };
    format!("{euid} {euid} 1")
}

fn default_gidmap() -> String {
    // SAFETY: trivially safe
    let egid = unsafe { libc::getegid() };
    format!("{egid} {egid} 1")
}

fn resolve_shared_dir(opts: &Options) -> anyhow::Result<(SharedDir, Option<PathBuf>)> {
    match (&opts.shared_dir, opts.shared_dir_fd) {
        (Some(_), Some(_)) => {
            bail!("--shared-dir and --shared-dir-fd cannot be used together");
        }
        (None, None) => {
            bail!("either --shared-dir or --shared-dir-fd must be specified");
        }
        (Some(path), None) => {
            let path_str = path
                .to_str()
                .context("failed to convert --shared-dir to UTF-8 string")?
                .to_owned();
            Ok((SharedDir::Path(path_str), Some(path.clone())))
        }
        (None, Some(raw_fd)) => {
            if !opts.disable_sandbox || !opts.skip_pivot_root {
                bail!("--shared-dir-fd requires --disable-sandbox and --skip-pivot-root=true");
            }
            if opts.fd == Some(raw_fd) {
                bail!("--fd and --shared-dir-fd cannot refer to the same descriptor");
            }
            let fd = safe_descriptor_from_cmdline_fd(&raw_fd)
                .context("failed to validate --shared-dir-fd")?;
            Ok((SharedDir::Fd(fd), None))
        }
    }
}

#[allow(clippy::unnecessary_cast)]
fn jail_and_fork(
    mut keep_rds: Vec<RawDescriptor>,
    dir_path: Option<PathBuf>,
    uid: u32,
    gid: u32,
    uid_map: Option<String>,
    gid_map: Option<String>,
    disable_sandbox: bool,
    pivot_root: bool,
) -> anyhow::Result<i32> {
    let limit = max_open_files()
        .context("failed to get max open files")?
        .rlim_max;
    // Create new minijail sandbox
    let jail = if disable_sandbox {
        if pivot_root {
            let dir_path = dir_path.context("pivot_root requires --shared-dir")?;
            create_base_minijail(dir_path.as_path(), limit)?
        } else if let Some(dir_path) = dir_path {
            create_base_minijail_without_pivot_root(dir_path.as_path(), limit)?
        } else {
            let mut j = Minijail::new().context("failed to jail device")?;
            j.set_rlimit(libc::RLIMIT_NOFILE as i32, limit, limit)
                .context("error setting max open files")?;
            j
        }
    } else {
        let dir_path = dir_path.context("sandboxed fs device requires --shared-dir")?;
        let mut j: Minijail = Minijail::new()?;

        j.namespace_pids();
        j.namespace_user();
        j.namespace_user_disable_setgroups();
        if uid != 0 {
            j.change_uid(uid);
        }
        if gid != 0 {
            j.change_gid(gid);
        }
        j.uidmap(&uid_map.unwrap_or_else(default_uidmap))?;
        j.gidmap(&gid_map.unwrap_or_else(default_gidmap))?;
        j.run_as_init();

        j.namespace_vfs();
        j.namespace_net();
        j.no_new_privs();

        // Only pivot_root if we are not re-using the current root directory.
        if dir_path != Path::new("/") {
            // It's safe to call `namespace_vfs` multiple times.
            j.namespace_vfs();
            j.enter_pivot_root(&dir_path)?;
        }
        j.set_remount_mode(libc::MS_SLAVE);

        j.set_rlimit(libc::RLIMIT_NOFILE as i32, limit, limit)?;
        // vvu locks around 512k memory. Just give 1M.
        j.set_rlimit(libc::RLIMIT_MEMLOCK as i32, 1 << 20, 1 << 20)?;
        #[cfg(not(feature = "seccomp_trace"))]
        jail::set_embedded_bpf_program(&mut j, "fs_device_vhost_user")?;
        j.use_seccomp_filter();
        j
    };

    // Make sure there are no duplicates in keep_rds
    keep_rds.sort_unstable();
    keep_rds.dedup();

    // fork on the jail here
    // SAFETY: trivially safe
    let pid = unsafe { jail.fork(Some(&keep_rds))? };

    if pid > 0 {
        // Current FS driver jail does not use seccomp and jail_and_fork() does not have other
        // users, so we do nothing here for seccomp_trace
        // SAFETY: trivially safe
        unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) };
    }

    if pid < 0 {
        bail!("Fork error! {}", std::io::Error::last_os_error());
    }

    Ok(pid)
}

/// Starts a vhost-user fs device.
/// Returns an error if the given `args` is invalid or the device fails to run.
#[allow(unused_mut)]
pub fn start_device(mut opts: Options) -> anyhow::Result<()> {
    let (shared_dir, jail_dir_path) = resolve_shared_dir(&opts)?;

    #[allow(unused_mut)]
    let mut is_pivot_root_required = jail_dir_path.is_some();
    #[cfg(feature = "fs_runtime_ugid_map")]
    if let Some(ref mut cfg) = opts.cfg {
        if !cfg.ugid_map.is_empty() && (!opts.disable_sandbox || !opts.skip_pivot_root) {
            bail!("uid_gid_map can only be set with disable sandbox and skip_pivot_root option");
        }

        if cfg.unmap_guest_memory_on_fork && !opts.disable_sandbox {
            bail!("unmap_guest_memory_on_fork requires --disable-sandbox");
        }

        if opts.skip_pivot_root {
            is_pivot_root_required = false;
        }
    }
    let ex = Executor::new().context("Failed to create executor")?;

    let mut allowlist_listener_fd = None;
    if let Some(ref path) = opts.allowlist_socket_path {
        let listener =
            UnixSeqpacketListener::bind(path).context("failed to bind allowlist socket")?;
        let fd = OwnedFd::from(listener).into_raw_descriptor();
        allowlist_listener_fd = Some(fd);
    }

    #[cfg(feature = "arc_quota")]
    let (quota_host_tube, quota_device_tube) = if opts
        .cfg
        .as_ref()
        .is_some_and(|cfg| !cfg.privileged_quota_uids.is_empty())
    {
        let (host_tube, device_tube) = base::Tube::pair().context("failed to create quota tube")?;
        (Some(host_tube), Some(device_tube))
    } else {
        (None, None)
    };

    let mut fs_device = FsBackend::new(
        &opts.tag,
        shared_dir,
        opts.skip_pivot_root,
        opts.cfg,
        allowlist_listener_fd,
        #[cfg(feature = "arc_quota")]
        quota_device_tube,
    )?;

    let mut keep_rds = fs_device.keep_rds.clone();
    keep_rds.append(&mut ex.as_raw_descriptors());

    let conn =
        BackendConnection::from_opts(opts.socket.as_deref(), opts.socket_path.as_deref(), opts.fd)?;
    keep_rds.push(conn.as_raw_descriptor());
    if let Some(fd) = allowlist_listener_fd {
        keep_rds.push(fd);
    }

    base::syslog::push_descriptors(&mut keep_rds);
    cros_tracing::push_descriptors!(&mut keep_rds);
    metrics::push_descriptors(&mut keep_rds);
    let pid = jail_and_fork(
        keep_rds,
        jail_dir_path,
        opts.uid,
        opts.gid,
        opts.uid_map,
        opts.gid_map,
        opts.disable_sandbox,
        is_pivot_root_required,
    )?;

    match pid {
        0 => {
            // `quota_host_tube` was not in `keep_rds`, so `jail.fork()` already closed its fd in
            // the child process. Forget it immediately before opening any new descriptors so
            // `Drop` never closes an already-closed or reused fd.
            #[cfg(feature = "arc_quota")]
            std::mem::forget(quota_host_tube);
            // Child process runs the device and exits, not returns.
            fs_device.start_allowlist_listener();
            // `PassthroughFs` and `GuestMemory` destructors are slow (b/440937769), so call
            // `exit()` before dropping `DeviceRequestHandler` to ensure the device and its
            // workers aren't stopped.
            let mut handler = DeviceRequestHandler::new(fs_device);
            if let Err(e) = ex.run_until(conn.run_req_handler(&mut handler, &ex)) {
                error!("Error in vhost-user-fs device: {:#}", e);
                std::process::exit(1);
            }
            std::process::exit(0);
        }
        pid if pid < 0 => {
            unreachable!("fork error must have been handled in jail_and_fork()");
        }
        _ => {
            // fs_device is not needed in the parent process. Dropping it also closes the parent's
            // copy of `quota_device_tube` so only the child holds that end.
            drop(fs_device);

            // Serve quota requests from the sandboxed child over Tube in the unsandboxed parent
            // while waiting for the child to exit.
            #[cfg(feature = "arc_quota")]
            let quota_proxy_thread =
                quota_host_tube.map(|tube| crate::quota::start_quota_proxy_thread(vec![tube]));

            let (_child_pid, status) =
                wait_for_pid(pid, 0).context("failed to wait for child process")?;

            // Explicitly join the proxy thread before potentially panicking or bailing on the
            // child's exit status so thread teardown never runs during stack unwinding.
            #[cfg(feature = "arc_quota")]
            drop(quota_proxy_thread);

            if let Some(signal) = status.signal() {
                panic!("Child process {pid} was killed by signal {signal}");
            }
            if let Some(exit_code) = status.code() {
                if exit_code != 0 {
                    bail!("Child process {pid} exited with code {exit_code}");
                }
            }
        }
    };
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::os::fd::AsRawFd;

    use argh::FromArgs;
    use base::FromRawDescriptor;
    use base::SafeDescriptor;
    use tempfile::TempDir;

    use super::*;

    fn dup_inheritable_fd(fd: RawDescriptor) -> SafeDescriptor {
        // SAFETY: `fd` is an open descriptor owned by the caller for the duration of the call.
        let dup_fd = unsafe { libc::fcntl(fd, libc::F_DUPFD, 0) };
        assert!(
            dup_fd >= 0,
            "F_DUPFD failed: {}",
            std::io::Error::last_os_error()
        );
        // SAFETY: `dup_fd` was just created by `F_DUPFD`.
        unsafe { SafeDescriptor::from_raw_descriptor(dup_fd) }
    }

    #[test]
    fn parse_shared_dir_options() {
        let opts = Options::from_args(
            &["fs"],
            &[
                "--tag",
                "t",
                "--socket-path",
                "/tmp/s",
                "--shared-dir",
                "/tmp",
            ],
        )
        .unwrap();
        assert_eq!(opts.shared_dir, Some(PathBuf::from("/tmp")));
        assert_eq!(opts.shared_dir_fd, None);

        let opts_fd = Options::from_args(
            &["fs"],
            &[
                "--tag",
                "t",
                "--socket-path",
                "/tmp/s",
                "--shared-dir-fd",
                "42",
                "--disable-sandbox",
                "--skip-pivot-root",
                "true",
            ],
        )
        .unwrap();
        assert_eq!(opts_fd.shared_dir, None);
        assert_eq!(opts_fd.shared_dir_fd, Some(42));
    }

    #[test]
    fn resolve_shared_dir_rejects_invalid_combinations() {
        let cases: &[(&[&str], &str)] = &[
            (
                &["--tag", "t", "--socket-path", "/tmp/s"],
                "either --shared-dir or --shared-dir-fd must be specified",
            ),
            (
                &[
                    "--tag",
                    "t",
                    "--socket-path",
                    "/tmp/s",
                    "--shared-dir",
                    "/tmp",
                    "--shared-dir-fd",
                    "42",
                    "--disable-sandbox",
                    "--skip-pivot-root",
                    "true",
                ],
                "--shared-dir and --shared-dir-fd cannot be used together",
            ),
            (
                &[
                    "--tag",
                    "t",
                    "--socket-path",
                    "/tmp/s",
                    "--shared-dir-fd",
                    "42",
                    "--skip-pivot-root",
                    "true",
                ],
                "--shared-dir-fd requires --disable-sandbox and --skip-pivot-root=true",
            ),
            (
                &[
                    "--tag",
                    "t",
                    "--socket-path",
                    "/tmp/s",
                    "--shared-dir-fd",
                    "42",
                    "--disable-sandbox",
                ],
                "--shared-dir-fd requires --disable-sandbox and --skip-pivot-root=true",
            ),
            (
                &[
                    "--tag",
                    "t",
                    "--fd",
                    "42",
                    "--shared-dir-fd",
                    "42",
                    "--disable-sandbox",
                    "--skip-pivot-root",
                    "true",
                ],
                "--fd and --shared-dir-fd cannot refer to the same descriptor",
            ),
            (
                &[
                    "--tag",
                    "t",
                    "--socket-path",
                    "/tmp/s",
                    "--shared-dir-fd",
                    "-1",
                    "--disable-sandbox",
                    "--skip-pivot-root",
                    "true",
                ],
                "failed to validate --shared-dir-fd",
            ),
        ];

        for &(args, expected) in cases {
            let opts = Options::from_args(&["fs"], args).unwrap();
            let err = resolve_shared_dir(&opts).err().expect("expected error");
            assert!(
                err.to_string().contains(expected),
                "args={args:?}: expected {expected:?}, got {err:#}"
            );
        }
    }

    #[test]
    fn resolve_shared_dir_fd_rejects_cloexec_and_non_directory() {
        let temp_dir = TempDir::new().unwrap();

        // A normal `File::open` sets `FD_CLOEXEC`, which `safe_descriptor_from_cmdline_fd` rejects.
        let cloexec_dir = File::open(temp_dir.path()).unwrap();
        let cloexec_fd_str = cloexec_dir.as_raw_fd().to_string();
        let opts = Options::from_args(
            &["fs"],
            &[
                "--tag",
                "t",
                "--socket-path",
                "/tmp/s",
                "--shared-dir-fd",
                &cloexec_fd_str,
                "--disable-sandbox",
                "--skip-pivot-root",
                "true",
            ],
        )
        .unwrap();
        assert!(resolve_shared_dir(&opts).is_err());

        // An inheritable (non-CLOEXEC) regular file FD passes CLI validation, then fails in
        // `FsBackend::new` (`set_root_dir_fd`) with `ENOTDIR`.
        let file_path = temp_dir.path().join("file.txt");
        std::fs::write(&file_path, b"x").unwrap();
        let regular_file = File::open(&file_path).unwrap();
        let inheritable_file = dup_inheritable_fd(regular_file.as_raw_fd());
        let file_fd_str = inheritable_file.as_raw_descriptor().to_string();
        let opts = Options::from_args(
            &["fs"],
            &[
                "--tag",
                "t",
                "--socket-path",
                "/tmp/s",
                "--shared-dir-fd",
                &file_fd_str,
                "--disable-sandbox",
                "--skip-pivot-root",
                "true",
            ],
        )
        .unwrap();
        let (shared_dir, jail_dir_path) = resolve_shared_dir(&opts).unwrap();
        assert!(jail_dir_path.is_none());
        let err = FsBackend::new(
            "t",
            shared_dir,
            true,
            None,
            None,
            #[cfg(feature = "arc_quota")]
            None,
        )
        .err()
        .expect("expected ENOTDIR");
        let io_err = err.downcast_ref::<std::io::Error>().unwrap();
        assert_eq!(io_err.raw_os_error(), Some(libc::ENOTDIR));
    }

    #[test]
    fn resolve_shared_dir_fd_populates_keep_rds() {
        let temp_dir = TempDir::new().unwrap();
        let dir_file = File::open(temp_dir.path()).unwrap();
        let inheritable_dir = dup_inheritable_fd(dir_file.as_raw_fd());
        let dir_fd_str = inheritable_dir.as_raw_descriptor().to_string();

        let opts = Options::from_args(
            &["fs"],
            &[
                "--tag",
                "t",
                "--socket-path",
                "/tmp/s",
                "--shared-dir-fd",
                &dir_fd_str,
                "--disable-sandbox",
                "--skip-pivot-root",
                "true",
            ],
        )
        .unwrap();
        let (shared_dir, jail_dir_path) = resolve_shared_dir(&opts).unwrap();
        assert!(jail_dir_path.is_none());
        let dup_fd = match &shared_dir {
            SharedDir::Fd(fd) => fd.as_raw_descriptor(),
            SharedDir::Path(_) => panic!("expected SharedDir::Fd"),
        };
        assert_ne!(dup_fd, inheritable_dir.as_raw_descriptor());

        let backend = FsBackend::new(
            "t",
            shared_dir,
            true,
            None,
            None,
            #[cfg(feature = "arc_quota")]
            None,
        )
        .unwrap();
        assert!(backend.keep_rds.contains(&dup_fd));
    }
}
