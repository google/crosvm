// Copyright 2022 The ChromiumOS Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use std::cmp::max;
use std::cmp::min;
use std::collections::VecDeque;
use std::io;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use base::error;
use base::named_pipes;
use base::Event;
use base::EventToken;
use base::FileSync;
use base::RawDescriptor;
use base::WaitContext;
use base::WorkerThread;
use devices::serial_device::SerialInput;
use devices::serial_device::SerialOptions;
use devices::SerialDevice;
use hypervisor::ProtectionType;
use sync::Mutex;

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
        _input: Option<Box<dyn SerialInput>>,
        out: Option<Box<dyn io::Write + Send>>,
        // TODO(b/171331752): connect filesync functionality.
        _sync: Option<Box<dyn FileSync + Send>>,
        options: SerialOptions,
        keep_rds: Vec<RawDescriptor>,
    ) -> Console {
        Console::new(
            protection_type,
            None,
            out,
            keep_rds,
            options.pci_address,
            options.max_queue_sizes,
        )
    }

    /// Constructs a console with named pipe as input/output connections.
    fn new_with_pipe(
        protection_type: ProtectionType,
        _interrupt_evt: Event,
        pipe_in: named_pipes::PipeConnection,
        pipe_out: named_pipes::PipeConnection,
        options: SerialOptions,
        keep_rds: Vec<RawDescriptor>,
    ) -> Console {
        Console::new(
            protection_type,
            Some(Box::new(pipe_in)),
            Some(Box::new(pipe_out)),
            keep_rds,
            options.pci_address,
            options.max_queue_sizes,
        )
    }
}

impl SerialDevice for ConsolePort {
    const USES_INTERRUPT_EVT: bool = false;
    const USES_SYNC: bool = false;

    fn new(
        _protection_type: ProtectionType,
        _event: Event,
        _input: Option<Box<dyn SerialInput>>,
        out: Option<Box<dyn io::Write + Send>>,
        // TODO(b/171331752): connect filesync functionality.
        _sync: Option<Box<dyn FileSync + Send>>,
        options: SerialOptions,
        keep_rds: Vec<RawDescriptor>,
    ) -> ConsolePort {
        let info = ConsolePortInfo {
            name: options.name,
            console: options.console,
        };
        ConsolePort::new(None, out, Some(info), keep_rds)
    }

    /// Constructs a console port with named pipe as input/output connections.
    fn new_with_pipe(
        _protection_type: ProtectionType,
        _interrupt_evt: Event,
        pipe_in: named_pipes::PipeConnection,
        pipe_out: named_pipes::PipeConnection,
        options: SerialOptions,
        keep_rds: Vec<RawDescriptor>,
    ) -> ConsolePort {
        let info = ConsolePortInfo {
            name: options.name,
            console: options.console,
        };
        ConsolePort::new(
            Some(Box::new(pipe_in)),
            Some(Box::new(pipe_out)),
            Some(info),
            keep_rds,
        )
    }
}

/// Platform-specific function to add a delay for reading rx.
///
/// We can't issue blocking reads here and overlapped I/O is
/// incompatible with the call site where writes to this pipe are being
/// made, so instead we issue a small wait to prevent us from hogging
/// the CPU. This 20ms delay while typing doesn't seem to be noticeable.
fn read_delay_if_needed() {
    thread::sleep(Duration::from_millis(20));
}

fn is_a_fatal_input_error(e: &io::Error) -> bool {
    !matches!(
        e.kind(),
        // Being interrupted is not an error.
        io::ErrorKind::Interrupted |
        // Ignore two kinds of errors on Windows.
        //   - ErrorKind::Other when reading a named pipe before a client connects.
        //   - ErrorKind::WouldBlock when reading a named pipe (we don't use non-blocking I/O).
        io::ErrorKind::Other | io::ErrorKind::WouldBlock
    )
    // Everything else is a fatal input error.
}

/// Starts a thread that reads rx and sends the input back via the returned buffer.
///
/// The caller should listen on `in_avail_evt` for events. When `in_avail_evt` signals that data
/// is available, the caller should lock the returned `Mutex` and read data out of the inner
/// `VecDeque`. The data should be removed from the beginning of the `VecDeque` as it is processed.
///
/// # Arguments
///
/// * `rx` - Data source that the reader thread will wait on to send data back to the buffer
/// * `in_avail_evt` - Event triggered by the thread when new input is available on the buffer
/// * `in_space_evt` - Event signaled by the consumer when buffer space becomes available
/// * `_drain_on_kill` - Unused on Windows, where `kill_evt` exits immediately
pub(crate) fn spawn_input_thread(
    mut rx: Box<named_pipes::PipeConnection>,
    in_avail_evt: Event,
    in_space_evt: Event,
    input_buffer: Arc<Mutex<VecDeque<u8>>>,
    _drain_on_kill: Arc<AtomicBool>,
) -> WorkerThread<Box<named_pipes::PipeConnection>> {
    WorkerThread::start("v_console_input", move |kill_evt| {
        // If there is already data, signal immediately.
        if !input_buffer.lock().is_empty() {
            in_avail_evt.signal().unwrap();
        }

        match rx.wait_for_client_connection_overlapped_blocking(&kill_evt) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => return rx,
            Err(e) => panic!("failed to wait for client: {e}"),
            Ok(()) => (),
        }

        read_input(
            &mut rx,
            &in_avail_evt,
            &in_space_evt,
            input_buffer,
            kill_evt,
        );
        rx
    })
}

fn read_input(
    rx: &mut Box<named_pipes::PipeConnection>,
    thread_in_avail_evt: &Event,
    in_space_evt: &Event,
    buffer: Arc<Mutex<VecDeque<u8>>>,
    kill_evt: Event,
) {
    #[derive(EventToken)]
    enum Token {
        BufferSpace,
        Kill,
    }

    let wait_ctx: WaitContext<Token> =
        WaitContext::build_with(&[(&kill_evt, Token::Kill), (in_space_evt, Token::BufferSpace)])
            .expect("failed creating WaitContext");

    let buffer_max_size = 1 << 12;
    let mut rx_buf = Vec::with_capacity(buffer_max_size);

    let mut read_overlapped =
        named_pipes::OverlappedWrapper::new(true).expect("failed to create OverlappedWrapper");
    loop {
        let space = loop {
            let s = MAX_INPUT_BUFFER_BYTES.saturating_sub(buffer.lock().len());
            if s > 0 {
                break s;
            }
            let events = match wait_ctx.wait() {
                Ok(events) => events,
                Err(e) => {
                    error!("failed waiting for console buffer space: {:#}", e);
                    return;
                }
            };
            for event in events.iter() {
                match event.token {
                    Token::Kill => return,
                    Token::BufferSpace => {
                        if let Err(e) = in_space_evt.wait() {
                            error!("failed clearing console buffer space event: {:#}", e);
                            return;
                        }
                    }
                }
            }
        };

        let size = rx
            .get_available_byte_count()
            .expect("failed to get available byte count") as usize;
        // Clamp to [1, min(buffer capacity, space)]. Need to read at least one byte so that the
        // read call blocks until data is available.
        let size = min(size, space);
        let size = min(size, buffer_max_size);
        let size = max(size, 1);
        rx_buf.resize(size, Default::default());
        let res = rx.read_overlapped_blocking(&mut rx_buf, &mut read_overlapped, &kill_evt);

        match res {
            Ok(()) => {
                buffer.lock().extend(&rx_buf[..]);
                thread_in_avail_evt.signal().unwrap();
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                // Exit event triggered
                break;
            }
            Err(e) => {
                // Being interrupted is not an error, but everything else is.
                if is_a_fatal_input_error(&e) {
                    error!(
                        "failed to read for bytes to queue into console device: {}",
                        e
                    );
                    break;
                }
            }
        }

        // Depending on the platform, a short sleep is needed here (ie. Windows).
        read_delay_if_needed();
    }
}
