// Copyright 2022 The ChromiumOS Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use std::collections::VecDeque;
use std::io;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

use anyhow::Context;
use base::error;
use base::Event;
use base::EventToken;
use base::FileSync;
use base::RawDescriptor;
use base::WaitContext;
use base::WorkerThread;
use devices::serial::sys::InStreamType;
use devices::serial_device::SerialInput;
use devices::serial_device::SerialOptions;
use devices::SerialDevice;
use hypervisor::ProtectionType;
use sync::Mutex;

use crate::device::ConsoleDevice;
use crate::port::ConsolePort;
use crate::port::ConsolePortInfo;
use crate::port::MAX_INPUT_BUFFER_BYTES;
use crate::Console;

impl SerialDevice for Console {
    const USES_INTERRUPT_EVT: bool = false;
    const USES_SYNC: bool = false;

    fn new(
        protection_type: ProtectionType,
        _event: Event,
        input: Option<Box<dyn SerialInput>>,
        output: Option<Box<dyn io::Write + Send>>,
        // TODO(b/171331752): connect filesync functionality.
        _sync: Option<Box<dyn FileSync + Send>>,
        options: SerialOptions,
        keep_rds: Vec<RawDescriptor>,
    ) -> Console {
        Console::new(
            protection_type,
            input,
            output,
            keep_rds,
            options.pci_address,
            options.max_queue_sizes,
        )
    }
}

impl SerialDevice for ConsoleDevice {
    const USES_INTERRUPT_EVT: bool = false;
    const USES_SYNC: bool = false;

    fn new(
        protection_type: ProtectionType,
        _event: Event,
        input: Option<Box<dyn SerialInput>>,
        output: Option<Box<dyn io::Write + Send>>,
        _sync: Option<Box<dyn FileSync + Send>>,
        options: SerialOptions,
        keep_rds: Vec<RawDescriptor>,
    ) -> ConsoleDevice {
        let info = ConsolePortInfo {
            name: options.name,
            console: options.console,
        };
        let port = ConsolePort::new(input, output, Some(info), keep_rds);
        ConsoleDevice::new_single_port(protection_type, port)
    }
}

impl SerialDevice for ConsolePort {
    const USES_INTERRUPT_EVT: bool = false;
    const USES_SYNC: bool = false;

    fn new(
        _protection_type: ProtectionType,
        _event: Event,
        input: Option<Box<dyn SerialInput>>,
        output: Option<Box<dyn io::Write + Send>>,
        // TODO(b/171331752): connect filesync functionality.
        _sync: Option<Box<dyn FileSync + Send>>,
        options: SerialOptions,
        keep_rds: Vec<RawDescriptor>,
    ) -> ConsolePort {
        let info = ConsolePortInfo {
            name: options.name,
            console: options.console,
        };
        ConsolePort::new(input, output, Some(info), keep_rds)
    }
}

/// Starts a thread that reads input and sends the input back via the provided buffer.
///
/// The caller should listen on `in_avail_evt` for events. When `in_avail_evt` signals that data
/// is available, the caller should lock `input_buffer` and read data out of the inner
/// `VecDeque`. The data should be removed from the beginning of the `VecDeque` as it is processed.
///
/// # Arguments
///
/// * `input` - Data source that the reader thread will wait on to send data back to the buffer
/// * `in_avail_evt` - Event triggered by the thread when new input is available on the buffer
/// * `in_space_evt` - Event signaled by the consumer when buffer space becomes available
/// * `drain_on_kill` - Whether `kill_evt` should lift the buffer cap and drain pending input
pub(crate) fn spawn_input_thread(
    mut input: InStreamType,
    in_avail_evt: Event,
    in_space_evt: Event,
    input_buffer: Arc<Mutex<VecDeque<u8>>>,
    drain_on_kill: Arc<AtomicBool>,
) -> WorkerThread<InStreamType> {
    WorkerThread::start("v_console_input", move |kill_evt| {
        // If there is already data, signal immediately.
        if !input_buffer.lock().is_empty() {
            in_avail_evt.signal().unwrap();
        }
        if let Err(e) = read_input(
            &mut input,
            &in_avail_evt,
            &in_space_evt,
            input_buffer,
            kill_evt,
            drain_on_kill,
        ) {
            error!("console input thread exited with error: {:#}", e);
        }
        input
    })
}

fn read_input(
    input: &mut InStreamType,
    thread_in_avail_evt: &Event,
    in_space_evt: &Event,
    buffer: Arc<Mutex<VecDeque<u8>>>,
    kill_evt: Event,
    drain_on_kill: Arc<AtomicBool>,
) -> anyhow::Result<()> {
    #[derive(EventToken)]
    enum Token {
        ConsoleEvent,
        BufferSpace,
        Kill,
    }

    let wait_ctx: WaitContext<Token> =
        WaitContext::build_with(&[(&kill_evt, Token::Kill), (in_space_evt, Token::BufferSpace)])
            .context("failed creating WaitContext")?;

    let mut input_enabled = false;
    let mut kill_timeout = None;
    let mut rx_buf = [0u8; 1 << 12];
    'wait: loop {
        // Lift the buffer cap once `kill_evt` starts a snapshot drain so `ConsolePort::snapshot()`
        // still drains pending host input up to `TIMEOUT_DURATION`.
        let space = if kill_timeout.is_some() {
            rx_buf.len()
        } else {
            MAX_INPUT_BUFFER_BYTES.saturating_sub(buffer.lock().len())
        };
        if (space > 0) != input_enabled {
            if space > 0 {
                wait_ctx
                    .add(input.get_read_notifier(), Token::ConsoleEvent)
                    .context("failed adding console input to WaitContext")?;
            } else {
                wait_ctx
                    .delete(input.get_read_notifier())
                    .context("failed pausing console input in WaitContext")?;
            }
            input_enabled = space > 0;
        }

        let events = wait_ctx.wait().context("Failed to wait for events")?;
        for event in events.iter() {
            match event.token {
                Token::Kill => {
                    if !drain_on_kill.load(Ordering::Acquire) {
                        break 'wait;
                    }
                    // Ignore the kill event until there are no other events to process so that
                    // we drain `input` as much as possible. The next `wait_ctx.wait()` call will
                    // immediately re-enter this case since we don't call `kill_evt.wait()`. If
                    // input was paused at the cap, wait one more iteration after re-enabling it.
                    if input_enabled && events.iter().all(|e| matches!(e.token, Token::Kill)) {
                        break 'wait;
                    }
                    const TIMEOUT_DURATION: Duration = Duration::from_millis(500);
                    match kill_timeout {
                        None => {
                            kill_timeout = Some(Instant::now() + TIMEOUT_DURATION);
                        }
                        Some(t) => {
                            if Instant::now() >= t {
                                error!(
                                    "failed to drain console input within {:?}, giving up",
                                    TIMEOUT_DURATION
                                );
                                break 'wait;
                            }
                        }
                    }
                }
                Token::BufferSpace => {
                    in_space_evt
                        .wait()
                        .context("failed clearing console buffer space event")?;
                }
                Token::ConsoleEvent => {
                    let read_cap = space.min(rx_buf.len());
                    match input.read(&mut rx_buf[..read_cap]) {
                        Ok(0) => break 'wait, // Assume the stream of input has ended.
                        Ok(size) => {
                            buffer.lock().extend(&rx_buf[..size]);
                            thread_in_avail_evt.signal().unwrap();
                        }
                        // Being interrupted or hitting EAGAIN on a non-blocking descriptor is
                        // not an error, but everything else is.
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                            ) => {}
                        Err(e) => {
                            return Err(e).context("failed to read console input");
                        }
                    }
                }
            }
        }
    }

    Ok(())
}
