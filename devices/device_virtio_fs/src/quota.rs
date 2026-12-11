// Copyright 2026 The ChromiumOS Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Host-side D-Bus proxy and IPC request types for ARCVM virtio-fs project quotas.
//!
//! Sandboxed virtio-fs worker processes must never hold a direct, pre-authenticated host D-Bus
//! socket. Instead, workers send typed `FsQuotaRequest` messages over a dedicated `Tube`, and the
//! unsandboxed parent process validates and forwards only the two `org.chromium.Spaced` methods
//! (`SetProjectId` and `SetProjectInheritanceFlag`).

use std::collections::BTreeMap;
use std::mem::MaybeUninit;
use std::time::Duration;

use base::error;
use base::AsRawDescriptor;
use base::EventToken;
use base::SafeDescriptor;
use base::Tube;
use base::TubeError;
use base::WaitContext;
use base::WorkerThread;
use protobuf::Message;
use serde::Deserialize;
use serde::Serialize;
use system_api::client::OrgChromiumSpaced;
use system_api::spaced::SetProjectIdReply;
use system_api::spaced::SetProjectInheritanceFlagReply;

// 25 seconds is the default timeout for dbus-send.
const DEFAULT_DBUS_TIMEOUT: Duration = Duration::from_secs(25);

// Bound per-request Tube I/O so a stalled or malicious worker cannot block the shared proxy thread
// indefinitely or deadlock host shutdown.
const QUOTA_TUBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Checks whether `project_id` falls in the ranges reserved for Android external storage and apps.
pub(crate) fn is_android_project_id(project_id: u32) -> bool {
    // The following constants define the valid range of project ID used by
    // Android and are taken from android_filesystem_config.h in Android
    // codebase.
    //
    // Project IDs reserved for Android files on external storage. Total 100 IDs
    // from PROJECT_ID_EXT_DEFAULT (1000) are reserved.
    const PROJECT_ID_FOR_ANDROID_FILES: std::ops::RangeInclusive<u32> = 1000..=1099;
    // Project IDs reserved for Android apps.
    // The lower-limit of the range is PROJECT_ID_EXT_DATA_START.
    // The upper-limit of the range differs before and after T. Here we use that
    // of T (PROJECT_ID_APP_CACHE_END) as it is larger.
    const PROJECT_ID_FOR_ANDROID_APPS: std::ops::RangeInclusive<u32> = 20000..=69999;

    PROJECT_ID_FOR_ANDROID_FILES.contains(&project_id)
        || PROJECT_ID_FOR_ANDROID_APPS.contains(&project_id)
}

#[derive(Serialize, Deserialize, Debug)]
pub(crate) enum FsQuotaRequest {
    SetProjectId {
        file: SafeDescriptor,
        project_id: u32,
    },
    SetProjectInheritanceFlag {
        file: SafeDescriptor,
        enable: bool,
    },
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
pub(crate) enum FsQuotaResponse {
    Ok,
    Err(i32),
}

fn spaced_error_or_eio(errno: i32) -> FsQuotaResponse {
    if errno > 0 {
        FsQuotaResponse::Err(errno)
    } else {
        FsQuotaResponse::Err(libc::EIO)
    }
}

/// Validates that `file` is a regular file or directory opened without `O_PATH` before forwarding
/// it over D-Bus to `org.chromium.Spaced`.
fn validate_quota_fd(file: &SafeDescriptor) -> Result<(), i32> {
    let fd = file.as_raw_descriptor();
    // SAFETY: `fcntl(F_GETFL)` does not access memory and we check the return value.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || (flags & libc::O_PATH) != 0 {
        return Err(libc::EINVAL);
    }

    let mut st = MaybeUninit::<libc::stat64>::zeroed();
    // SAFETY: `fstat64` only writes to `st` and we check the return value.
    let res = unsafe { libc::fstat64(fd, st.as_mut_ptr()) };
    if res < 0 {
        return Err(libc::EINVAL);
    }
    // SAFETY: `fstat64` succeeded and initialized `st`.
    let st = unsafe { st.assume_init() };
    match st.st_mode & libc::S_IFMT {
        libc::S_IFREG | libc::S_IFDIR => Ok(()),
        _ => Err(libc::EINVAL),
    }
}

/// Validates request parameters on the trusted host side before connecting to D-Bus or calling
/// `org.chromium.Spaced`.
fn validate_quota_request(request: &FsQuotaRequest) -> Result<(), i32> {
    match request {
        FsQuotaRequest::SetProjectId { file, project_id } => {
            if !is_android_project_id(*project_id) {
                return Err(libc::EINVAL);
            }
            validate_quota_fd(file)
        }
        FsQuotaRequest::SetProjectInheritanceFlag { file, .. } => validate_quota_fd(file),
    }
}

fn is_dbus_transport_error(conn: &dbus::blocking::Connection, err: &dbus::Error) -> bool {
    !conn.channel().is_connected()
        || matches!(
            err.name(),
            Some("org.freedesktop.DBus.Error.Disconnected" | "org.freedesktop.DBus.Error.IOError")
        )
}

/// Forwards a pre-validated `FsQuotaRequest` to `org.chromium.Spaced` and reports whether the
/// underlying D-Bus connection hit a transport error and should be re-established.
fn handle_quota_request(
    request: FsQuotaRequest,
    conn: &dbus::blocking::Connection,
) -> (FsQuotaResponse, bool) {
    let proxy = conn.with_proxy(
        "org.chromium.Spaced",
        "/org/chromium/Spaced",
        DEFAULT_DBUS_TIMEOUT,
    );
    match request {
        FsQuotaRequest::SetProjectId { file, project_id } => {
            match proxy.set_project_id(file.into(), project_id) {
                Ok(r) => match SetProjectIdReply::parse_from_bytes(&r) {
                    Ok(reply) => {
                        if reply.success {
                            (FsQuotaResponse::Ok, false)
                        } else {
                            (spaced_error_or_eio(reply.error), false)
                        }
                    }
                    Err(e) => {
                        error!("Failed to parse SetProjectIdReply: {e}");
                        (FsQuotaResponse::Err(libc::EBADMSG), false)
                    }
                },
                Err(e) => {
                    error!("Spaced SetProjectId D-Bus RPC failed: {e}");
                    (
                        FsQuotaResponse::Err(libc::EIO),
                        is_dbus_transport_error(conn, &e),
                    )
                }
            }
        }
        FsQuotaRequest::SetProjectInheritanceFlag { file, enable } => {
            match proxy.set_project_inheritance_flag(file.into(), enable) {
                Ok(r) => match SetProjectInheritanceFlagReply::parse_from_bytes(&r) {
                    Ok(reply) => {
                        if reply.success {
                            (FsQuotaResponse::Ok, false)
                        } else {
                            (spaced_error_or_eio(reply.error), false)
                        }
                    }
                    Err(e) => {
                        error!("Failed to parse SetProjectInheritanceFlagReply: {e}");
                        (FsQuotaResponse::Err(libc::EBADMSG), false)
                    }
                },
                Err(e) => {
                    error!("Spaced SetProjectInheritanceFlag D-Bus RPC failed: {e}");
                    (
                        FsQuotaResponse::Err(libc::EIO),
                        is_dbus_transport_error(conn, &e),
                    )
                }
            }
        }
    }
}

pub(crate) fn start_quota_proxy_thread_with_connector<F>(
    tubes: Vec<Tube>,
    mut connect_dbus: F,
) -> WorkerThread<()>
where
    F: FnMut() -> Result<dbus::blocking::Connection, dbus::Error> + Send + 'static,
{
    WorkerThread::start("fs_quota_proxy", move |kill_evt| {
        #[derive(EventToken)]
        enum Token {
            Kill,
            QuotaTube(usize),
        }

        let wait_ctx = match WaitContext::build_with(&[(&kill_evt, Token::Kill)]) {
            Ok(ctx) => ctx,
            Err(e) => {
                error!("failed to build WaitContext for fs quota proxy: {e}");
                return;
            }
        };

        let mut active_tubes: BTreeMap<usize, Tube> = BTreeMap::new();
        for (id, tube) in tubes_with_timeouts(tubes) {
            if let Err(e) = wait_ctx.add(&tube, Token::QuotaTube(id)) {
                error!("failed to add quota tube {id} to WaitContext: {e}");
                continue;
            }
            active_tubes.insert(id, tube);
        }
        let mut tubes = active_tubes;

        let mut dbus_conn: Option<dbus::blocking::Connection> = None;

        'wait: while !tubes.is_empty() {
            let events = match wait_ctx.wait() {
                Ok(v) => v,
                Err(e) => {
                    error!("failed to poll fs quota proxy WaitContext: {e}");
                    break;
                }
            };

            if events.iter().any(|e| matches!(e.token, Token::Kill)) {
                break 'wait;
            }

            let mut tubes_to_remove = Vec::new();
            for event in events.iter() {
                let Token::QuotaTube(id) = event.token else {
                    continue;
                };
                if event.is_readable {
                    if let Some(tube) = tubes.get(&id) {
                        match tube.recv_with_max_fds::<FsQuotaRequest>(1) {
                            Ok(req) => {
                                let resp = match validate_quota_request(&req) {
                                    Err(errno) => FsQuotaResponse::Err(errno),
                                    Ok(()) => {
                                        let conn = match dbus_conn.as_ref() {
                                            Some(c) => Some(c),
                                            None => match connect_dbus() {
                                                Ok(c) => {
                                                    dbus_conn = Some(c);
                                                    dbus_conn.as_ref()
                                                }
                                                Err(e) => {
                                                    error!(
                                                        "failed to connect to system D-Bus for quota proxy: {e}"
                                                    );
                                                    None
                                                }
                                            },
                                        };
                                        let (resp, transport_err) = match conn {
                                            Some(c) => handle_quota_request(req, c),
                                            None => (FsQuotaResponse::Err(libc::EIO), false),
                                        };
                                        if transport_err {
                                            dbus_conn = None;
                                        }
                                        resp
                                    }
                                };
                                if let Err(e) = tube.send(&resp) {
                                    error!("failed to send FsQuotaResponse: {e}");
                                    tubes_to_remove.push(id);
                                }
                            }
                            Err(TubeError::Disconnected) => {
                                tubes_to_remove.push(id);
                            }
                            Err(e) => {
                                error!("failed to recv FsQuotaRequest: {e}");
                                tubes_to_remove.push(id);
                            }
                        }
                    }
                } else {
                    // Hangup or error (e.g. EPOLLERR); remove the tube to avoid spinning.
                    tubes_to_remove.push(id);
                }
            }

            for id in tubes_to_remove {
                if let Some(tube) = tubes.remove(&id) {
                    let _ = wait_ctx.delete(&tube);
                }
            }
        }
    })
}

fn tubes_with_timeouts(tubes: Vec<Tube>) -> impl Iterator<Item = (usize, Tube)> {
    tubes.into_iter().enumerate().filter_map(|(id, tube)| {
        if let Err(e) = tube.set_send_timeout(Some(QUOTA_TUBE_TIMEOUT)) {
            error!("failed to set send timeout on quota tube {id}: {e}");
            return None;
        }
        if let Err(e) = tube.set_recv_timeout(Some(QUOTA_TUBE_TIMEOUT)) {
            error!("failed to set recv timeout on quota tube {id}: {e}");
            return None;
        }
        Some((id, tube))
    })
}

/// Spawns a host-side worker thread that serves `FsQuotaRequest`s from one or more sandboxed
/// virtio-fs workers over `Tube` and forwards validated RPCs to `org.chromium.Spaced`.
pub fn start_quota_proxy_thread(tubes: Vec<Tube>) -> WorkerThread<()> {
    start_quota_proxy_thread_with_connector(tubes, dbus::blocking::Connection::new_system)
}
