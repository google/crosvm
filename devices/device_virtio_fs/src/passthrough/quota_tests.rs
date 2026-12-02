// Copyright 2026 The ChromiumOS Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use std::fs::File;
use std::io::BufRead;
use std::io::BufReader;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use dbus::channel::MatchingReceiver;
use protobuf::Message;
use system_api::spaced::SetProjectIdReply;
use system_api::spaced::SetProjectInheritanceFlagReply;
use tempfile::TempDir;

use super::tests::get_context;
use super::*;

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
    // Dropped after `thread_handle` stops or killed first in `Drop` to unblock `conn.process()`.
    daemon: DaemonGuard,
    address: String,
    project_id_rx: std::sync::Mutex<std::sync::mpsc::Receiver<u32>>,
    inheritance_flag_rx: std::sync::Mutex<std::sync::mpsc::Receiver<bool>>,
    _temp_dir: TempDir,
}

impl MockQuotaServer {
    fn start() -> Self {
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
        // Wrap immediately in DaemonGuard so any panic before MockQuotaServer is returned still
        // kills the daemon and removes the socket.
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
                            reply.success = true;
                            let reply_bytes = reply.write_to_bytes().unwrap();
                            let reply_msg = msg.method_return().append1(reply_bytes);
                            let _ = conn.channel().send(reply_msg);
                            return true;
                        } else if msg.member() == Some("SetProjectInheritanceFlag".into()) {
                            if let Ok((_fd, enable)) = msg.read2::<dbus::arg::OwnedFd, bool>() {
                                let _ = f_tx.send(enable);
                            }
                            let mut reply = SetProjectInheritanceFlagReply::new();
                            reply.success = true;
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

/// Normal case - Setting project ID via D-Bus Quota succeeds.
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
    let fs = PassthroughFs::new_with_dbus_address("tag", cfg, mock_server.address()).unwrap();

    fs.set_project_id(&file, 20000)
        .expect("set_project_id failed");
    let received_projid = mock_server
        .recv_project_id(Duration::from_secs(2))
        .expect("Mock Quota did not receive SetProjectId RPC");
    assert_eq!(received_projid, 20000);
}

/// Normal case - Setting project inheritance flag via D-Bus Quota succeeds.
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
    let fs = PassthroughFs::new_with_dbus_address("tag", cfg, mock_server.address()).unwrap();

    fs.set_project_inheritance_flag(&file, true)
        .expect("set_project_inheritance_flag(true) failed");
    let received_flag = mock_server
        .recv_inheritance_flag(Duration::from_secs(2))
        .expect("Mock Quota did not receive SetProjectInheritanceFlag RPC");
    assert!(received_flag);

    fs.set_project_inheritance_flag(&file, false)
        .expect("set_project_inheritance_flag(false) failed");
    let received_flag = mock_server
        .recv_inheritance_flag(Duration::from_secs(2))
        .expect("Mock Quota did not receive SetProjectInheritanceFlag(false) RPC");
    assert!(!received_flag);
}

/// Invalid project ID is rejected with EINVAL without sending a D-Bus RPC.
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
    let fs = PassthroughFs::new_with_dbus_address("tag", cfg, mock_server.address()).unwrap();

    let err = fs
        .set_project_id(&file, 999)
        .expect_err("invalid project_id must be rejected");
    assert_eq!(err.raw_os_error(), Some(libc::EINVAL));
    assert_eq!(
        mock_server.recv_project_id(Duration::from_millis(100)),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout),
        "invalid project_id must not trigger a Spaced RPC"
    );
}

/// Uninitialized D-Bus guard - When privileged_quota_uids is empty, attempting to set project ID
/// or inheritance flag as file owner must not panic.
#[test]
fn test_quota_uninitialized_dbus_does_not_panic() {
    let temp_dir = TempDir::new().unwrap();
    let file = File::create(temp_dir.path().join("test_file.txt")).unwrap();
    let cfg = Config {
        privileged_quota_uids: Vec::new(),
        ..Default::default()
    };
    let fs = PassthroughFs::new("tag", cfg).unwrap();

    fs.set_project_id(&file, 20000)
        .expect("set_project_id without dbus_connection should be a no-op");
    fs.set_project_inheritance_flag(&file, true)
        .expect("set_project_inheritance_flag without dbus_connection should be a no-op");
}
