// Copyright 2024 The ChromiumOS Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Virtio console device per-port functionality.

use std::collections::VecDeque;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use anyhow::Context;
use base::AsRawDescriptor;
use base::Descriptor;
use base::Event;
use base::RawDescriptor;
use base::WorkerThread;
use devices::serial::sys::InStreamType;
use serde::Deserialize;
use serde::Serialize;
use sync::Mutex;

use crate::sys::spawn_input_thread;

/// Maximum bytes buffered from a host input descriptor before pausing reads so the host receives
/// backpressure (`EWOULDBLOCK` / blocking write) instead of unbounded heap growth.
pub const MAX_INPUT_BUFFER_BYTES: usize = 256 * 1024;

/// Each port info for multi-port virtio-console
#[derive(Clone, Debug)]
pub struct ConsolePortInfo {
    pub console: bool,
    pub name: Option<String>,
}

impl ConsolePortInfo {
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }
}

struct InputEvents {
    // `avail` will be signaled by the input thread to notify the worker when new input is
    // available in `input_buffer`.
    avail: Event,

    // `space` will be signaled by the worker to wake the input thread when `input_buffer` drains
    // below `MAX_INPUT_BUFFER_BYTES`.
    space: Event,
}

pub struct ConsolePort {
    pub(crate) input: Option<InStreamType>,
    pub(crate) output: Option<Box<dyn std::io::Write + Send>>,

    info: Option<ConsolePortInfo>,

    // input_buffer is shared with the input_thread while it is running.
    input_buffer: Arc<Mutex<VecDeque<u8>>>,

    // Lazily created after sandboxing (when starting the input thread or worker) so per-port
    // eventfds do not consume Minijail preserved-FD slots.
    input_events: Option<InputEvents>,

    // Set around `stop_input_thread()` in `snapshot()` so the Linux input thread only lifts
    // `MAX_INPUT_BUFFER_BYTES` and drains on `kill_evt` for snapshots, not teardown or restore.
    drain_on_kill: Arc<AtomicBool>,

    // Whether the driver negotiated `VIRTIO_CONSOLE_F_MULTIPORT`.
    multiport: Arc<AtomicBool>,

    // Whether the guest last opened this port via `VIRTIO_CONSOLE_PORT_OPEN(1)`. Only gates RX
    // delivery when `multiport` is true.
    port_open: Arc<AtomicBool>,

    input_thread: Option<WorkerThread<InStreamType>>,

    keep_descriptors: Vec<Descriptor>,
}

#[derive(Serialize, Deserialize)]
pub struct ConsolePortSnapshot {
    pub(super) input_buffer: Vec<u8>,
    pub(super) port_open: bool,
}

impl ConsolePort {
    pub fn new(
        input: Option<InStreamType>,
        output: Option<Box<dyn std::io::Write + Send>>,
        info: Option<ConsolePortInfo>,
        keep_rds: Vec<RawDescriptor>,
    ) -> Self {
        let input_buffer = Arc::new(Mutex::new(VecDeque::new()));
        ConsolePort {
            input,
            output,
            info,
            input_buffer,
            input_events: None,
            drain_on_kill: Arc::new(AtomicBool::new(false)),
            multiport: Arc::new(AtomicBool::new(false)),
            port_open: Arc::new(AtomicBool::new(false)),
            input_thread: None,
            keep_descriptors: keep_rds.iter().map(|rd| Descriptor(*rd)).collect(),
        }
    }

    fn ensure_input_events(&mut self) -> anyhow::Result<&InputEvents> {
        if self.input_events.is_none() {
            self.input_events = Some(InputEvents {
                avail: Event::new().context("Event::new() failed")?,
                space: Event::new().context("Event::new() failed")?,
            });
        }
        Ok(self.input_events.as_ref().unwrap())
    }

    pub fn clone_in_avail_evt(&mut self) -> anyhow::Result<Event> {
        self.ensure_input_events()?
            .avail
            .try_clone()
            .context("clone_in_avail_evt failed")
    }

    pub fn clone_in_space_evt(&mut self) -> anyhow::Result<Event> {
        self.ensure_input_events()?
            .space
            .try_clone()
            .context("clone_in_space_evt failed")
    }

    pub fn clone_input_buffer(&self) -> Arc<Mutex<VecDeque<u8>>> {
        self.input_buffer.clone()
    }

    pub fn take_output(&mut self) -> Option<Box<dyn std::io::Write + Send>> {
        self.output.take()
    }

    pub fn restore_output(&mut self, output: Box<dyn std::io::Write + Send>) {
        self.output = Some(output);
    }

    pub fn port_info(&self) -> Option<&ConsolePortInfo> {
        self.info.as_ref()
    }

    pub fn clone_multiport(&self) -> Arc<AtomicBool> {
        self.multiport.clone()
    }

    pub fn set_multiport(&self, multiport: bool) {
        self.multiport.store(multiport, Ordering::Release);
    }

    pub fn clone_port_open(&self) -> Arc<AtomicBool> {
        self.port_open.clone()
    }

    #[cfg(test)]
    pub fn is_port_open(&self) -> bool {
        self.port_open.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub fn is_rx_active(&self) -> bool {
        !self.multiport.load(Ordering::Acquire) || self.port_open.load(Ordering::Acquire)
    }

    pub fn set_port_open(&self, open: bool) {
        self.port_open.store(open, Ordering::Release);
    }

    pub fn start_input_thread(&mut self) {
        // Spawn a separate thread to poll input.
        // A thread is used because io::Read only provides a blocking interface, and there is no
        // generic way to add an io::Read instance to a poll context (it may not be backed by a
        // file descriptor).  Moving the blocking read call to a separate thread and
        // sending data back to the main worker thread with an event for
        // notification bridges this gap.
        if let Some(input) = self.input.take() {
            assert!(self.input_thread.is_none());

            let thread_in_avail_evt = self
                .clone_in_avail_evt()
                .expect("failed creating input available Event pair");
            let thread_in_space_evt = self
                .clone_in_space_evt()
                .expect("failed creating input space Event pair");

            let thread = spawn_input_thread(
                input,
                thread_in_avail_evt,
                thread_in_space_evt,
                self.input_buffer.clone(),
                self.drain_on_kill.clone(),
            );
            self.input_thread = Some(thread);
        }
    }

    pub fn stop_input_thread(&mut self) {
        if let Some(input_thread) = self.input_thread.take() {
            let input = input_thread.stop();
            self.input = Some(input);
        }
    }

    pub fn snapshot(&mut self) -> ConsolePortSnapshot {
        // This is only guaranteed to return a consistent state while the input thread is stopped.
        self.drain_on_kill.store(true, Ordering::Release);
        self.stop_input_thread();
        self.drain_on_kill.store(false, Ordering::Release);
        let input_buffer = self.input_buffer.lock().iter().copied().collect();
        let port_open = self.port_open.load(Ordering::Acquire);
        self.start_input_thread();
        ConsolePortSnapshot {
            input_buffer,
            port_open,
        }
    }

    pub fn restore(&mut self, snap: &ConsolePortSnapshot) {
        self.stop_input_thread();

        // Set the input buffer, discarding any currently buffered data.
        let mut input_buffer = self.input_buffer.lock();
        input_buffer.clear();
        input_buffer.extend(snap.input_buffer.iter());
        drop(input_buffer);
        self.port_open.store(snap.port_open, Ordering::Release);

        self.start_input_thread();
    }

    pub fn keep_rds(&self) -> Vec<RawDescriptor> {
        self.keep_descriptors
            .iter()
            .map(|descr| descr.as_raw_descriptor())
            .collect()
    }
}
