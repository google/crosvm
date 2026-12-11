// Copyright 2026 The ChromiumOS Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use std::fs::File;
use std::io::BufRead;
use std::io::BufReader;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use base::AsRawDescriptor;
use base::FromRawDescriptor;
use base::SafeDescriptor;
use base::Tube;
use dbus::channel::MatchingReceiver;
use protobuf::Message;
use system_api::spaced::SetProjectIdReply;
use system_api::spaced::SetProjectInheritanceFlagReply;
use tempfile::TempDir;

use super::tests::get_context;
use super::*;
use crate::quota::is_android_project_id;
use crate::quota::start_quota_proxy_thread_with_connector;
use crate::quota::FsQuotaRequest;
use crate::quota::FsQuotaResponse;

struct DaemonGuard {
    child: std::process::Child,
    socket_path: PathBuf,
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

struct MockQuotaServer {
    stop: Arc<AtomicBool>,
    thread_handle: Option<std::thread::JoinHandle<()>>,
    daemon: DaemonGuard,
    address: String,
    project_id_rx: std::sync::Mutex<std::sync::mpsc::Receiver<u32>>,
    inheritance_flag_rx: std::sync::Mutex<std::sync::mpsc::Receiver<bool>>,
    _temp_dir: TempDir,
}

impl MockQuotaServer {
    fn start() -> Self {
        Self::start_with_reply_errno(0)
    }

    fn start_with_reply_errno(errno: i32) -> Self {
        let temp_dir = TempDir::new().unwrap();
        let socket_path = temp_dir.path().join("dbus.sock");
        let config_path = temp_dir.path().join("dbus.conf");
        let address = format!("unix:path={}", socket_path.display());

        let config_content = format!(
            r#"<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>system</type>
  <listen>{}</listen>
  <auth>EXTERNAL</auth>
  <auth>ANONYMOUS</auth>
  <allow_anonymous/>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>
</busconfig>
"#,
            address
        );
        std::fs::write(&config_path, config_content).unwrap();

        let mut child = std::process::Command::new("dbus-daemon")
            .arg(format!("--config-file={}", config_path.display()))
            .arg("--nofork")
            .arg("--nopidfile")
            .arg("--print-address=1")
            .stdout(Stdio::piped())
            .spawn()
            .expect("Failed to start dbus-daemon");
        let stdout = child.stdout.take().expect("missing dbus-daemon stdout");
        let daemon = DaemonGuard { child, socket_path };

        let mut printed_address = String::new();
        BufReader::new(stdout)
            .read_line(&mut printed_address)
            .expect("Failed to read dbus-daemon address");
        let printed_address = printed_address.trim().to_owned();
        assert!(
            !printed_address.is_empty(),
            "dbus-daemon exited before printing listening address"
        );

        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let (project_id_tx, project_id_rx) = std::sync::mpsc::channel();
        let (inheritance_flag_tx, inheritance_flag_rx) = std::sync::mpsc::channel();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);
        let server_address = printed_address.clone();

        let thread_handle = std::thread::spawn(move || {
            let mut channel = dbus::channel::Channel::open_private(&server_address)
                .expect("Failed to open private D-Bus channel");
            channel
                .register()
                .expect("Failed to register D-Bus channel");
            channel.set_watch_enabled(true);
            let conn = dbus::blocking::LocalConnection::from(channel);
            conn.request_name("org.chromium.Spaced", false, true, false)
                .expect("Failed to request org.chromium.Spaced name");

            let p_tx = project_id_tx;
            let f_tx = inheritance_flag_tx;

            conn.start_receive(
                dbus::message::MatchRule::new_method_call(),
                Box::new(move |msg, conn| {
                    if msg.interface() == Some("org.chromium.Spaced".into()) {
                        if msg.member() == Some("SetProjectId".into()) {
                            if let Ok((_fd, projid)) = msg.read2::<dbus::arg::OwnedFd, u32>() {
                                let _ = p_tx.send(projid);
                            }
                            let mut reply = SetProjectIdReply::new();
                            if errno == 0 {
                                reply.success = true;
                            } else {
                                reply.success = false;
                                reply.error = errno;
                            }
                            let reply_bytes = reply.write_to_bytes().unwrap();
                            let reply_msg = msg.method_return().append1(reply_bytes);
                            let _ = conn.channel().send(reply_msg);
                            return true;
                        } else if msg.member() == Some("SetProjectInheritanceFlag".into()) {
                            if let Ok((_fd, enable)) = msg.read2::<dbus::arg::OwnedFd, bool>() {
                                let _ = f_tx.send(enable);
                            }
                            let mut reply = SetProjectInheritanceFlagReply::new();
                            if errno == 0 {
                                reply.success = true;
                            } else {
                                reply.success = false;
                                reply.error = errno;
                            }
                            let reply_bytes = reply.write_to_bytes().unwrap();
                            let reply_msg = msg.method_return().append1(reply_bytes);
                            let _ = conn.channel().send(reply_msg);
                            return true;
                        }
                    }
                    false
                }),
            );

            ready_tx.send(()).unwrap();

            while !stop_thread.load(Ordering::Acquire) {
                if conn.process(Duration::from_millis(50)).is_err() {
                    break;
                }
            }
        });

        let server = MockQuotaServer {
            stop,
            thread_handle: Some(thread_handle),
            daemon,
            address: printed_address,
            project_id_rx: std::sync::Mutex::new(project_id_rx),
            inheritance_flag_rx: std::sync::Mutex::new(inheritance_flag_rx),
            _temp_dir: temp_dir,
        };

        ready_rx
            .recv()
            .expect("MockQuotaServer thread failed to signal readiness");

        server
    }

    fn address(&self) -> &str {
        &self.address
    }

    fn recv_project_id(&self, timeout: Duration) -> Result<u32, std::sync::mpsc::RecvTimeoutError> {
        self.project_id_rx.lock().unwrap().recv_timeout(timeout)
    }

    fn recv_inheritance_flag(
        &self,
        timeout: Duration,
    ) -> Result<bool, std::sync::mpsc::RecvTimeoutError> {
        self.inheritance_flag_rx
            .lock()
            .unwrap()
            .recv_timeout(timeout)
    }
}

impl Drop for MockQuotaServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = self.daemon.child.kill();
        let _ = self.daemon.child.wait();
        if let Some(handle) = self.thread_handle.take() {
            let _ = handle.join();
        }
    }
}

fn connect_to_address(address: &str) -> Result<dbus::blocking::Connection, dbus::Error> {
    let mut channel = dbus::channel::Channel::open_private(address)?;
    channel.register()?;
    Ok(dbus::blocking::Connection::from(channel))
}

fn start_proxy_for_server(server: &MockQuotaServer, tubes: Vec<Tube>) -> base::WorkerThread<()> {
    let address = server.address().to_owned();
    start_quota_proxy_thread_with_connector(tubes, move || connect_to_address(&address))
}

fn dup_fd(desc: &dyn AsRawDescriptor) -> SafeDescriptor {
    SafeDescriptor::try_from(desc).unwrap()
}

#[test]
fn test_is_android_project_id_boundaries() {
    assert!(!is_android_project_id(0));
    assert!(!is_android_project_id(999));
    assert!(is_android_project_id(1000));
    assert!(is_android_project_id(1099));
    assert!(!is_android_project_id(1100));
    assert!(!is_android_project_id(19999));
    assert!(is_android_project_id(20000));
    assert!(is_android_project_id(69999));
    assert!(!is_android_project_id(70000));
    assert!(!is_android_project_id(u32::MAX));
}

/// Normal case - Setting project ID via host quota IPC proxy succeeds.
#[test]
fn test_quota_set_project_id_success() {
    let mock_server = MockQuotaServer::start();

    let temp_dir = TempDir::new().unwrap();
    let file = File::create(temp_dir.path().join("test_file.txt")).unwrap();
    let ctx = get_context();
    let cfg = Config {
        privileged_quota_uids: vec![ctx.uid],
        ..Default::default()
    };
    let (host_tube, device_tube) = Tube::pair().unwrap();
    let _proxy = start_proxy_for_server(&mock_server, vec![host_tube]);

    let mut fs = PassthroughFs::new("tag", cfg).unwrap();
    fs.set_quota_tube(device_tube);

    fs.set_project_id(&file, 20000)
        .expect("set_project_id failed");
    let received_projid = mock_server
        .recv_project_id(Duration::from_secs(2))
        .expect("Mock Quota did not receive SetProjectId RPC");
    assert_eq!(received_projid, 20000);
}

/// Normal case - Setting and clearing project inheritance flag via host quota IPC proxy succeeds.
#[test]
fn test_quota_set_inheritance_flag_success() {
    let mock_server = MockQuotaServer::start();

    let temp_dir = TempDir::new().unwrap();
    let file = File::create(temp_dir.path().join("test_file.txt")).unwrap();
    let ctx = get_context();
    let cfg = Config {
        privileged_quota_uids: vec![ctx.uid],
        ..Default::default()
    };
    let (host_tube, device_tube) = Tube::pair().unwrap();
    let _proxy = start_proxy_for_server(&mock_server, vec![host_tube]);

    let mut fs = PassthroughFs::new("tag", cfg).unwrap();
    fs.set_quota_tube(device_tube);

    fs.set_project_inheritance_flag(&file, true)
        .expect("set_project_inheritance_flag(true) failed");
    let received_flag = mock_server
        .recv_inheritance_flag(Duration::from_secs(2))
        .expect("Mock Quota did not receive SetProjectInheritanceFlag(true) RPC");
    assert!(received_flag);

    fs.set_project_inheritance_flag(&file, false)
        .expect("set_project_inheritance_flag(false) failed");
    let received_flag = mock_server
        .recv_inheritance_flag(Duration::from_secs(2))
        .expect("Mock Quota did not receive SetProjectInheritanceFlag(false) RPC");
    assert!(!received_flag);
}

/// Security test - PassthroughFs::new() must never open a host D-Bus connection or leak a D-Bus
/// socket fd into keep_rds().
#[test]
fn test_keep_rds_does_not_leak_dbus_socket() {
    let ctx = get_context();
    let cfg = Config {
        privileged_quota_uids: vec![ctx.uid],
        ..Default::default()
    };
    let mut fs = PassthroughFs::new("tag", cfg).unwrap();

    // Without a quota tube attached, keep_rds() must contain only `/proc`.
    assert_eq!(fs.keep_rds().len(), 1);

    let (_host_tube, device_tube) = Tube::pair().unwrap();
    let device_tube_fd = device_tube.as_raw_descriptor();
    fs.set_quota_tube(device_tube);

    // With a quota tube attached, keep_rds() contains `/proc` and the quota tube fd only.
    let keep_rds = fs.keep_rds();
    assert_eq!(keep_rds.len(), 2);
    assert!(keep_rds.contains(&device_tube_fd));
}

/// Guard test - When no quota tube is configured, attempting to set project ID or inheritance flag
/// must not panic.
#[test]
fn test_quota_without_tube_does_not_panic() {
    let temp_dir = TempDir::new().unwrap();
    let file = File::create(temp_dir.path().join("test_file.txt")).unwrap();
    let cfg = Config {
        privileged_quota_uids: Vec::new(),
        ..Default::default()
    };
    let fs = PassthroughFs::new("tag", cfg).unwrap();

    fs.set_project_id(&file, 20000)
        .expect("set_project_id without quota tube should be a no-op");
    fs.set_project_inheritance_flag(&file, true)
        .expect("set_project_inheritance_flag without quota tube should be a no-op");
}

/// Invalid project ID is rejected on both the worker side and the trusted host proxy over Tube
/// without connecting to or calling Spaced.
#[test]
fn test_quota_invalid_project_id_rejected() {
    let mock_server = MockQuotaServer::start();

    let temp_dir = TempDir::new().unwrap();
    let file = File::create(temp_dir.path().join("test_file.txt")).unwrap();
    let ctx = get_context();
    let cfg = Config {
        privileged_quota_uids: vec![ctx.uid],
        ..Default::default()
    };
    let (host_tube, device_tube) = Tube::pair().unwrap();
    let (raw_host_tube, raw_worker_tube) = Tube::pair().unwrap();
    let _proxy = start_proxy_for_server(&mock_server, vec![host_tube, raw_host_tube]);

    // Worker-side validation.
    let mut fs = PassthroughFs::new("tag", cfg).unwrap();
    fs.set_quota_tube(device_tube);
    let err = fs
        .set_project_id(&file, 999)
        .expect_err("worker must reject invalid project_id");
    assert_eq!(err.raw_os_error(), Some(libc::EINVAL));

    // Host-side validation against a compromised worker sending a forged Tube request directly.
    raw_worker_tube
        .send(&FsQuotaRequest::SetProjectId {
            file: dup_fd(&file),
            project_id: 999,
        })
        .unwrap();
    assert_eq!(
        raw_worker_tube.recv::<FsQuotaResponse>().unwrap(),
        FsQuotaResponse::Err(libc::EINVAL)
    );
    assert_eq!(
        mock_server.recv_project_id(Duration::from_millis(100)),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout),
        "invalid project_id must not trigger a Spaced RPC"
    );
}

/// Host proxy rejects non-file descriptors (sockets) and O_PATH descriptors over Tube without
/// forwarding them to Spaced.
#[test]
fn test_quota_proxy_rejects_invalid_fd_types() {
    let mock_server = MockQuotaServer::start();
    let (host_tube, worker_tube) = Tube::pair().unwrap();
    let _proxy = start_proxy_for_server(&mock_server, vec![host_tube]);

    // 1. Socket fd must be rejected.
    let (sock_a, _sock_b) = UnixStream::pair().unwrap();
    worker_tube
        .send(&FsQuotaRequest::SetProjectId {
            file: dup_fd(&sock_a),
            project_id: 20000,
        })
        .unwrap();
    assert_eq!(
        worker_tube.recv::<FsQuotaResponse>().unwrap(),
        FsQuotaResponse::Err(libc::EINVAL)
    );

    // 2. O_PATH descriptor (such as PassthroughFs.proc) must be rejected for both RPCs.
    let temp_dir = TempDir::new().unwrap();
    let path_cstr = std::ffi::CString::new(temp_dir.path().to_str().unwrap()).unwrap();
    // SAFETY: valid NUL-terminated path string and return value checked.
    let opath_raw = unsafe { libc::open(path_cstr.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    assert!(opath_raw >= 0);
    // SAFETY: we just opened `opath_raw`.
    let opath_fd = unsafe { SafeDescriptor::from_raw_descriptor(opath_raw) };

    worker_tube
        .send(&FsQuotaRequest::SetProjectInheritanceFlag {
            file: opath_fd,
            enable: true,
        })
        .unwrap();
    assert_eq!(
        worker_tube.recv::<FsQuotaResponse>().unwrap(),
        FsQuotaResponse::Err(libc::EINVAL)
    );

    assert_eq!(
        mock_server.recv_project_id(Duration::from_millis(100)),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout),
        "socket fd must not reach Spaced"
    );
    assert_eq!(
        mock_server.recv_inheritance_flag(Duration::from_millis(100)),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout),
        "O_PATH fd must not reach Spaced"
    );
}

/// Host proxy propagates Spaced error replies (both SetProjectId and SetProjectInheritanceFlag)
/// back to the worker as matching os errnos.
#[test]
fn test_quota_proxy_propagates_spaced_error() {
    let mock_server = MockQuotaServer::start_with_reply_errno(libc::EPERM);

    let temp_dir = TempDir::new().unwrap();
    let file = File::create(temp_dir.path().join("test_file.txt")).unwrap();
    let ctx = get_context();
    let cfg = Config {
        privileged_quota_uids: vec![ctx.uid],
        ..Default::default()
    };
    let (host_tube, device_tube) = Tube::pair().unwrap();
    let _proxy = start_proxy_for_server(&mock_server, vec![host_tube]);

    let mut fs = PassthroughFs::new("tag", cfg).unwrap();
    fs.set_quota_tube(device_tube);

    let err = fs
        .set_project_id(&file, 20000)
        .expect_err("expected EPERM from Spaced");
    assert_eq!(err.raw_os_error(), Some(libc::EPERM));
    assert_eq!(
        mock_server.recv_project_id(Duration::from_secs(2)).unwrap(),
        20000
    );

    let err = fs
        .set_project_inheritance_flag(&file, true)
        .expect_err("expected EPERM from Spaced");
    assert_eq!(err.raw_os_error(), Some(libc::EPERM));
    assert!(mock_server
        .recv_inheritance_flag(Duration::from_secs(2))
        .unwrap());
}

/// Multi-tube isolation - A misbehaving or disconnected worker tube must not terminate the proxy
/// or affect other workers sharing the proxy thread.
#[test]
fn test_quota_proxy_multi_tube_isolation() {
    let mock_server = MockQuotaServer::start();
    let (host_bad, worker_bad) = Tube::pair().unwrap();
    let (host_good, worker_good) = Tube::pair().unwrap();
    let _proxy = start_proxy_for_server(&mock_server, vec![host_bad, host_good]);

    // Send a mismatched payload on worker_bad and verify the host proxy actively closes it.
    worker_bad
        .set_recv_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    worker_bad.send(&"not a valid FsQuotaRequest").unwrap();
    assert!(
        matches!(
            worker_bad.recv::<FsQuotaResponse>(),
            Err(base::TubeError::Disconnected)
        ),
        "host proxy must actively close a misbehaving tube"
    );
    drop(worker_bad);

    // worker_good must continue to be served cleanly.
    let temp_dir = TempDir::new().unwrap();
    let file = File::create(temp_dir.path().join("ok.txt")).unwrap();
    worker_good
        .send(&FsQuotaRequest::SetProjectId {
            file: dup_fd(&file),
            project_id: 20001,
        })
        .unwrap();
    assert_eq!(
        worker_good.recv::<FsQuotaResponse>().unwrap(),
        FsQuotaResponse::Ok
    );
    assert_eq!(
        mock_server.recv_project_id(Duration::from_secs(2)).unwrap(),
        20001
    );
}

/// D-Bus disconnect recovery - If dbus-daemon restarts, the in-flight request returns EIO and drops
/// the dead connection so subsequent requests automatically reconnect and succeed.
#[test]
fn test_quota_proxy_reconnects_after_dbus_disconnect() {
    let server1 = MockQuotaServer::start();
    let current_addr = Arc::new(std::sync::Mutex::new(server1.address().to_owned()));
    let current_addr_for_proxy = Arc::clone(&current_addr);

    let (host_tube, worker_tube) = Tube::pair().unwrap();
    let _proxy = start_quota_proxy_thread_with_connector(vec![host_tube], move || {
        let addr = current_addr_for_proxy.lock().unwrap().clone();
        connect_to_address(&addr)
    });

    let temp_dir = TempDir::new().unwrap();
    let file = File::create(temp_dir.path().join("reconnect.txt")).unwrap();

    // 1. Initial request establishes the D-Bus connection and succeeds.
    worker_tube
        .send(&FsQuotaRequest::SetProjectId {
            file: dup_fd(&file),
            project_id: 20000,
        })
        .unwrap();
    assert_eq!(
        worker_tube.recv::<FsQuotaResponse>().unwrap(),
        FsQuotaResponse::Ok
    );
    assert_eq!(
        server1.recv_project_id(Duration::from_secs(2)).unwrap(),
        20000
    );

    // 2. Kill the first D-Bus daemon and point the connector to a new daemon.
    drop(server1);
    let server2 = MockQuotaServer::start();
    *current_addr.lock().unwrap() = server2.address().to_owned();

    // 3. First request after daemon death hits transport error -> returns EIO and drops dead conn.
    worker_tube
        .send(&FsQuotaRequest::SetProjectId {
            file: dup_fd(&file),
            project_id: 20001,
        })
        .unwrap();
    assert_eq!(
        worker_tube.recv::<FsQuotaResponse>().unwrap(),
        FsQuotaResponse::Err(libc::EIO)
    );

    // 4. Subsequent request reconnects to server2 and succeeds.
    worker_tube
        .send(&FsQuotaRequest::SetProjectId {
            file: dup_fd(&file),
            project_id: 20002,
        })
        .unwrap();
    assert_eq!(
        worker_tube.recv::<FsQuotaResponse>().unwrap(),
        FsQuotaResponse::Ok
    );
    assert_eq!(
        server2.recv_project_id(Duration::from_secs(2)).unwrap(),
        20002
    );
}

/// Worker error handling - When the host end of quota_tube is closed, PassthroughFs returns EIO.
#[test]
fn test_quota_worker_disconnected_tube_returns_eio() {
    let temp_dir = TempDir::new().unwrap();
    let file = File::create(temp_dir.path().join("disconnected.txt")).unwrap();
    let cfg = Config {
        privileged_quota_uids: vec![get_context().uid],
        ..Default::default()
    };
    let (host_tube, device_tube) = Tube::pair().unwrap();
    drop(host_tube);

    let mut fs = PassthroughFs::new("tag", cfg).unwrap();
    fs.set_quota_tube(device_tube);

    let err = fs
        .set_project_id(&file, 20000)
        .expect_err("expected EIO when host tube is closed");
    assert_eq!(err.raw_os_error(), Some(libc::EIO));
}
