// Copyright 2024 The ChromiumOS Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Virtio console device control queue handling.

use std::collections::VecDeque;
use std::io::Write;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;

use anyhow::anyhow;
use anyhow::Context;
use base::debug;
use base::error;
use base::warn;
use devices::virtio::device_constants::console::virtio_console_control;
use devices::virtio::device_constants::console::VIRTIO_CONSOLE_CONSOLE_PORT;
use devices::virtio::device_constants::console::VIRTIO_CONSOLE_DEVICE_ADD;
use devices::virtio::device_constants::console::VIRTIO_CONSOLE_DEVICE_READY;
use devices::virtio::device_constants::console::VIRTIO_CONSOLE_PORT_NAME;
use devices::virtio::device_constants::console::VIRTIO_CONSOLE_PORT_OPEN;
use devices::virtio::device_constants::console::VIRTIO_CONSOLE_PORT_READY;
use devices::virtio::Queue;
use zerocopy::IntoBytes;

use crate::worker::WorkerPort;

pub type ControlMsgBytes = Box<[u8]>;

fn max_pending_control_msgs(num_ports: usize) -> usize {
    num_ports.saturating_mul(8).max(64)
}

fn check_control_capacity(
    pending_receive_control_msgs: &VecDeque<ControlMsgBytes>,
    num_ports: usize,
) -> bool {
    let cap = max_pending_control_msgs(num_ports);
    let pending = pending_receive_control_msgs.len();
    if pending >= cap {
        static CONTROL_QUEUE_FULL_LOGGED: AtomicBool = AtomicBool::new(false);
        if !CONTROL_QUEUE_FULL_LOGGED.swap(true, Ordering::Relaxed) {
            warn!(
                "dropping console control msgs: control receive queue full ({pending} pending, cap {cap}); further drops are not logged"
            );
        }
        return false;
    }
    true
}

fn control_msg(id: u32, event: u16, value: u16, extra_bytes: &[u8]) -> ControlMsgBytes {
    virtio_console_control {
        id: id.into(),
        event: event.into(),
        value: value.into(),
    }
    .as_bytes()
    .iter()
    .chain(extra_bytes.iter())
    .copied()
    .collect()
}

fn process_control_msg(
    ctrl_msg: virtio_console_control,
    ports: &[Option<WorkerPort>],
    pending_receive_control_msgs: &mut VecDeque<ControlMsgBytes>,
) -> anyhow::Result<()> {
    let id = ctrl_msg.id.to_native();
    let event = ctrl_msg.event.to_native();
    let value = ctrl_msg.value.to_native();

    match event {
        VIRTIO_CONSOLE_DEVICE_READY => {
            // value of 1 indicates success, and 0 indicates failure
            if value != 1 {
                return Err(anyhow!("console device ready failure ({value})"));
            }

            if !check_control_capacity(pending_receive_control_msgs, ports.len()) {
                return Ok(());
            }

            // Only populated port IDs are added; the rest stay free.
            for (index, _) in ports.iter().enumerate().filter(|(_, port)| port.is_some()) {
                let port_id = index as u32;
                pending_receive_control_msgs.push_back(control_msg(
                    port_id,
                    VIRTIO_CONSOLE_DEVICE_ADD,
                    0,
                    &[],
                ));
            }
            Ok(())
        }
        VIRTIO_CONSOLE_PORT_READY => {
            // value of 1 indicates success, and 0 indicates failure
            if value != 1 {
                return Err(anyhow!("console port{id} ready failure ({value})"));
            }

            let port = ports
                .get(id as usize)
                .and_then(Option::as_ref)
                .with_context(|| format!("invalid port id {id}"))?;

            if !check_control_capacity(pending_receive_control_msgs, ports.len()) {
                return Ok(());
            }

            // The virtio spec does not order these messages. Send PORT_OPEN first so that by the
            // time the guest publishes `/sys/class/virtio-ports/vport*/name`, the port is already
            // host_connected and userspace that opens it by name never sees a disconnected port.
            pending_receive_control_msgs.push_back(control_msg(
                id,
                VIRTIO_CONSOLE_PORT_OPEN,
                1,
                &[],
            ));

            if port.is_console() {
                pending_receive_control_msgs.push_back(control_msg(
                    id,
                    VIRTIO_CONSOLE_CONSOLE_PORT,
                    1,
                    &[],
                ));
            }

            if let Some(name) = port.name() {
                pending_receive_control_msgs.push_back(control_msg(
                    id,
                    VIRTIO_CONSOLE_PORT_NAME,
                    0,
                    name.as_bytes(),
                ));
            }
            Ok(())
        }
        VIRTIO_CONSOLE_PORT_OPEN => {
            let port = ports
                .get(id as usize)
                .and_then(Option::as_ref)
                .with_context(|| format!("invalid port id {id}"))?;
            match value {
                0 => {
                    debug!("console port{id} close");
                    port.set_port_open(false);
                }
                1 => {
                    debug!("console port{id} open");
                    port.set_port_open(true);
                }
                _ => error!("console port{id} unknown value {value}"),
            }
            Ok(())
        }
        _ => Err(anyhow!("unexpected control event {}", event)),
    }
}

pub fn process_control_transmit_queue(
    queue: &mut Queue,
    ports: &[Option<WorkerPort>],
    pending_receive_control_msgs: &mut VecDeque<ControlMsgBytes>,
) {
    let mut needs_interrupt = false;

    while let Some(mut avail_desc) = queue.pop() {
        if let Err(e) = avail_desc
            .reader
            .read_obj::<virtio_console_control>()
            .context("failed to read from reader")
            .and_then(|ctrl_msg| process_control_msg(ctrl_msg, ports, pending_receive_control_msgs))
        {
            error!("failed to handle control msg: {:#}", e);
        }

        queue.add_used(avail_desc);
        needs_interrupt = true;
    }

    if needs_interrupt {
        queue.trigger_interrupt();
    }
}

pub fn process_control_receive_queue(
    queue: &mut Queue,
    pending_receive_control_msgs: &mut VecDeque<ControlMsgBytes>,
) {
    let mut needs_interrupt = false;

    while !pending_receive_control_msgs.is_empty() {
        let Some(mut avail_desc) = queue.pop() else {
            break;
        };

        // Get a reply to copy into `avail_desc`. This should never fail since we check that
        // `pending_receive_control_msgs` is not empty in the loop condition.
        let reply = pending_receive_control_msgs
            .pop_front()
            .expect("missing reply");

        let len = match avail_desc.writer.write_all(&reply) {
            Ok(()) => avail_desc.writer.bytes_written() as u32,
            Err(e) => {
                error!("failed to write control receiveq reply: {}", e);
                0
            }
        };

        queue.add_used_with_bytes_written(avail_desc, len);
        needs_interrupt = true;
    }

    if needs_interrupt {
        queue.trigger_interrupt();
    }
}

#[cfg(test)]
mod tests {
    use zerocopy::FromBytes;

    use super::*;
    use crate::port::ConsolePort;
    use crate::port::ConsolePortInfo;

    fn decode_msg(bytes: &[u8]) -> (u32, u16, u16, &[u8]) {
        let (hdr, extra) = virtio_console_control::read_from_prefix(bytes).unwrap();
        (
            hdr.id.to_native(),
            hdr.event.to_native(),
            hdr.value.to_native(),
            extra,
        )
    }

    #[test]
    fn test_device_ready_and_port_ready_sequence() {
        let mut p0 = ConsolePort::new(
            None,
            None,
            Some(ConsolePortInfo {
                console: false,
                name: Some("data-port".to_string()),
            }),
            Vec::new(),
        );
        let mut p1 = ConsolePort::new(
            None,
            None,
            Some(ConsolePortInfo {
                console: true,
                name: None,
            }),
            Vec::new(),
        );
        let mut p2 = ConsolePort::new(
            None,
            None,
            Some(ConsolePortInfo {
                console: true,
                name: Some("console-port".to_string()),
            }),
            Vec::new(),
        );
        let ports = vec![
            Some(WorkerPort::from_console_port(&mut p0)),
            Some(WorkerPort::from_console_port(&mut p1)),
            Some(WorkerPort::from_console_port(&mut p2)),
        ];

        // DEVICE_READY should only advertise DEVICE_ADD for each port (never PORT_NAME before
        // PORT_READY).
        let mut pending = VecDeque::new();
        process_control_msg(
            virtio_console_control {
                id: 0.into(),
                event: VIRTIO_CONSOLE_DEVICE_READY.into(),
                value: 1.into(),
            },
            &ports,
            &mut pending,
        )
        .unwrap();
        assert_eq!(pending.len(), 3);
        assert_eq!(
            decode_msg(&pending.pop_front().unwrap()),
            (0, VIRTIO_CONSOLE_DEVICE_ADD, 0, &[][..])
        );
        assert_eq!(
            decode_msg(&pending.pop_front().unwrap()),
            (1, VIRTIO_CONSOLE_DEVICE_ADD, 0, &[][..])
        );
        assert_eq!(
            decode_msg(&pending.pop_front().unwrap()),
            (2, VIRTIO_CONSOLE_DEVICE_ADD, 0, &[][..])
        );

        // PORT_READY on port 0 (named non-console) sends PORT_OPEN(1) then PORT_NAME, without
        // CONSOLE_PORT.
        process_control_msg(
            virtio_console_control {
                id: 0.into(),
                event: VIRTIO_CONSOLE_PORT_READY.into(),
                value: 1.into(),
            },
            &ports,
            &mut pending,
        )
        .unwrap();
        assert_eq!(pending.len(), 2);
        assert_eq!(
            decode_msg(&pending.pop_front().unwrap()),
            (0, VIRTIO_CONSOLE_PORT_OPEN, 1, &[][..])
        );
        assert_eq!(
            decode_msg(&pending.pop_front().unwrap()),
            (0, VIRTIO_CONSOLE_PORT_NAME, 0, b"data-port".as_slice())
        );

        // PORT_READY on port 1 (unnamed console) sends PORT_OPEN(1) then CONSOLE_PORT(1).
        process_control_msg(
            virtio_console_control {
                id: 1.into(),
                event: VIRTIO_CONSOLE_PORT_READY.into(),
                value: 1.into(),
            },
            &ports,
            &mut pending,
        )
        .unwrap();
        assert_eq!(pending.len(), 2);
        assert_eq!(
            decode_msg(&pending.pop_front().unwrap()),
            (1, VIRTIO_CONSOLE_PORT_OPEN, 1, &[][..])
        );
        assert_eq!(
            decode_msg(&pending.pop_front().unwrap()),
            (1, VIRTIO_CONSOLE_CONSOLE_PORT, 1, &[][..])
        );

        // PORT_READY on port 2 (named console) sends PORT_OPEN(1), CONSOLE_PORT(1), then
        // PORT_NAME.
        process_control_msg(
            virtio_console_control {
                id: 2.into(),
                event: VIRTIO_CONSOLE_PORT_READY.into(),
                value: 1.into(),
            },
            &ports,
            &mut pending,
        )
        .unwrap();
        assert_eq!(pending.len(), 3);
        assert_eq!(
            decode_msg(&pending.pop_front().unwrap()),
            (2, VIRTIO_CONSOLE_PORT_OPEN, 1, &[][..])
        );
        assert_eq!(
            decode_msg(&pending.pop_front().unwrap()),
            (2, VIRTIO_CONSOLE_CONSOLE_PORT, 1, &[][..])
        );
        assert_eq!(
            decode_msg(&pending.pop_front().unwrap()),
            (2, VIRTIO_CONSOLE_PORT_NAME, 0, b"console-port".as_slice())
        );
    }

    #[test]
    fn test_port_open_tracks_port_open_state() {
        let mut p0 = ConsolePort::new(
            None,
            None,
            Some(ConsolePortInfo {
                console: false,
                name: Some("data-port".to_string()),
            }),
            Vec::new(),
        );
        let mut p1 = ConsolePort::new(
            None,
            None,
            Some(ConsolePortInfo {
                console: true,
                name: Some("console-port".to_string()),
            }),
            Vec::new(),
        );
        let ports = vec![
            Some(WorkerPort::from_console_port(&mut p0)),
            Some(WorkerPort::from_console_port(&mut p1)),
        ];
        let mut pending = VecDeque::new();

        assert!(!ports[0].as_ref().unwrap().is_port_open());
        assert!(!ports[1].as_ref().unwrap().is_port_open());

        process_control_msg(
            virtio_console_control {
                id: 0.into(),
                event: VIRTIO_CONSOLE_PORT_OPEN.into(),
                value: 1.into(),
            },
            &ports,
            &mut pending,
        )
        .unwrap();
        assert!(ports[0].as_ref().unwrap().is_port_open());

        process_control_msg(
            virtio_console_control {
                id: 0.into(),
                event: VIRTIO_CONSOLE_PORT_OPEN.into(),
                value: 0.into(),
            },
            &ports,
            &mut pending,
        )
        .unwrap();
        assert!(!ports[0].as_ref().unwrap().is_port_open());

        // Console ports are gated identically to non-console ports in multiport mode.
        process_control_msg(
            virtio_console_control {
                id: 1.into(),
                event: VIRTIO_CONSOLE_PORT_OPEN.into(),
                value: 1.into(),
            },
            &ports,
            &mut pending,
        )
        .unwrap();
        assert!(ports[1].as_ref().unwrap().is_port_open());

        process_control_msg(
            virtio_console_control {
                id: 1.into(),
                event: VIRTIO_CONSOLE_PORT_OPEN.into(),
                value: 0.into(),
            },
            &ports,
            &mut pending,
        )
        .unwrap();
        assert!(!ports[1].as_ref().unwrap().is_port_open());

        // Unused port IDs are rejected.
        process_control_msg(
            virtio_console_control {
                id: 9.into(),
                event: VIRTIO_CONSOLE_PORT_OPEN.into(),
                value: 1.into(),
            },
            &ports,
            &mut pending,
        )
        .expect_err("PORT_OPEN for an invalid port id should fail");
    }

    #[test]
    fn test_pending_control_msgs_capped() {
        let mut p0 = ConsolePort::new(
            None,
            None,
            Some(ConsolePortInfo {
                console: false,
                name: Some("data-port".to_string()),
            }),
            Vec::new(),
        );
        let ports = vec![Some(WorkerPort::from_console_port(&mut p0))];
        let cap = max_pending_control_msgs(ports.len());
        assert_eq!(cap, 64);

        let device_ready = virtio_console_control {
            id: 0.into(),
            event: VIRTIO_CONSOLE_DEVICE_READY.into(),
            value: 1.into(),
        };
        let port_ready = virtio_console_control {
            id: 0.into(),
            event: VIRTIO_CONSOLE_PORT_READY.into(),
            value: 1.into(),
        };

        let mut pending = VecDeque::new();
        // Fill to `cap - 1` using single-message DEVICE_READY replies.
        for _ in 0..(cap - 1) {
            process_control_msg(device_ready, &ports, &mut pending).unwrap();
        }
        assert_eq!(pending.len(), cap - 1);

        // One more PORT_READY batch (2 messages) is accepted while below `cap`; once `pending`
        // reaches or exceeds `cap`, further replies are dropped cleanly (`Ok(())`).
        process_control_msg(port_ready, &ports, &mut pending).unwrap();
        assert_eq!(pending.len(), cap + 1);

        process_control_msg(device_ready, &ports, &mut pending).unwrap();
        process_control_msg(port_ready, &ports, &mut pending).unwrap();
        assert_eq!(pending.len(), cap + 1);

        // Draining pending replies allows new control replies again.
        pending.clear();
        process_control_msg(port_ready, &ports, &mut pending).unwrap();
        assert_eq!(pending.len(), 2);
    }

    #[test]
    fn test_empty_port_slots_are_not_added() {
        let mut p1 = ConsolePort::new(
            None,
            None,
            Some(ConsolePortInfo {
                console: false,
                name: Some("only-port".to_string()),
            }),
            Vec::new(),
        );
        let ports = vec![None, Some(WorkerPort::from_console_port(&mut p1)), None];

        let mut pending = VecDeque::new();
        process_control_msg(
            virtio_console_control {
                id: 0.into(),
                event: VIRTIO_CONSOLE_DEVICE_READY.into(),
                value: 1.into(),
            },
            &ports,
            &mut pending,
        )
        .unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(
            decode_msg(&pending.pop_front().unwrap()),
            (1, VIRTIO_CONSOLE_DEVICE_ADD, 0, &[][..])
        );

        // The driver never sees ports 0 and 2, so PORT_READY for them is rejected.
        for id in [0u32, 2] {
            process_control_msg(
                virtio_console_control {
                    id: id.into(),
                    event: VIRTIO_CONSOLE_PORT_READY.into(),
                    value: 1.into(),
                },
                &ports,
                &mut pending,
            )
            .expect_err("PORT_READY for an unused port id should fail");
        }
        assert!(pending.is_empty());
    }
}
