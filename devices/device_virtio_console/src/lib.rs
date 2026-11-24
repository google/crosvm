// Copyright 2020 The ChromiumOS Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Virtio console device.

pub mod control;
pub mod device;
pub mod input;
pub mod output;
pub mod port;
pub mod worker;

mod sys;

use std::collections::BTreeMap;

use anyhow::Context;
#[cfg(any(target_os = "android", target_os = "linux"))]
use base::info;
use base::Event;
use base::RawDescriptor;
use hypervisor::ProtectionType;
use snapshot::AnySnapshot;
use vm_memory::GuestMemory;

#[cfg(any(target_os = "android", target_os = "linux"))]
pub mod vhost_user;

use devices::serial::sys::InStreamType;
use devices::virtio::DeviceType;
use devices::virtio::Interrupt;
use devices::virtio::Queue;
use devices::virtio::VirtioDevice;
use devices::PciAddress;
use devices::SerialParameters;
#[cfg(any(target_os = "android", target_os = "linux"))]
use devices::SerialType;
use devices::VirtioDeviceArgs;
use devices::VirtioDeviceModule;

use crate::device::ConsoleDevice;
use crate::device::ConsoleSnapshot;
use crate::port::ConsolePort;

const QUEUE_SIZE: u16 = 256;

/// Virtio console device.
pub struct Console {
    console: ConsoleDevice,
    max_queue_sizes: Vec<u16>,
    pci_address: Option<PciAddress>,
}

impl Console {
    fn new(
        protection_type: ProtectionType,
        input: Option<InStreamType>,
        output: Option<Box<dyn std::io::Write + Send>>,
        keep_rds: Vec<RawDescriptor>,
        pci_address: Option<PciAddress>,
        max_queue_sizes: Option<Vec<u16>>,
    ) -> Console {
        let port = ConsolePort::new(input, output, None, keep_rds);
        let console = ConsoleDevice::new_single_port(protection_type, port);
        let max_queue_sizes =
            max_queue_sizes.unwrap_or_else(|| vec![QUEUE_SIZE; console.max_queues()]);

        // `--serial` validation rejects invalid sizes; these asserts only guard other callers.
        assert_eq!(max_queue_sizes.len(), console.max_queues());
        for qs in &max_queue_sizes {
            assert!(qs.is_power_of_two());
        }

        Console {
            console,
            max_queue_sizes,
            pci_address,
        }
    }
}

impl VirtioDevice for Console {
    fn keep_rds(&self) -> Vec<RawDescriptor> {
        self.console.keep_rds()
    }

    fn features(&self) -> u64 {
        self.console.features()
    }

    fn device_type(&self) -> DeviceType {
        DeviceType::Console
    }

    fn queue_max_sizes(&self) -> &[u16] {
        &self.max_queue_sizes
    }

    fn read_config(&self, offset: u64, data: &mut [u8]) {
        self.console.read_config(offset, data);
    }

    fn on_device_sandboxed(&mut self) {
        self.console.start_input_threads();
    }

    fn activate(
        &mut self,
        _mem: GuestMemory,
        _interrupt: Interrupt,
        queues: BTreeMap<usize, Queue>,
    ) -> anyhow::Result<()> {
        for (idx, queue) in queues.into_iter() {
            self.console.start_queue(idx, queue)?
        }
        Ok(())
    }

    fn pci_address(&self) -> Option<PciAddress> {
        self.pci_address
    }

    fn reset(&mut self) -> anyhow::Result<()> {
        self.console.reset()
    }

    fn virtio_sleep(&mut self) -> anyhow::Result<Option<BTreeMap<usize, Queue>>> {
        // Stop and collect all the queues.
        let mut queues = BTreeMap::new();
        for idx in 0..self.console.max_queues() {
            if let Some(queue) = self
                .console
                .stop_queue(idx)
                .with_context(|| format!("failed to stop queue {idx}"))?
            {
                queues.insert(idx, queue);
            }
        }

        if !queues.is_empty() {
            Ok(Some(queues))
        } else {
            Ok(None)
        }
    }

    fn virtio_wake(
        &mut self,
        queues_state: Option<(GuestMemory, Interrupt, BTreeMap<usize, Queue>)>,
    ) -> anyhow::Result<()> {
        if let Some((_mem, _interrupt, queues)) = queues_state {
            for (idx, queue) in queues.into_iter() {
                self.console.start_queue(idx, queue)?;
            }
        }
        Ok(())
    }

    fn virtio_snapshot(&mut self) -> anyhow::Result<AnySnapshot> {
        let snap = self.console.snapshot()?;
        AnySnapshot::to_any(snap).context("failed to snapshot virtio console")
    }

    fn virtio_restore(&mut self, data: AnySnapshot) -> anyhow::Result<()> {
        let snap: ConsoleSnapshot =
            AnySnapshot::from_any(data).context("failed to deserialize virtio console")?;
        self.console.restore(&snap)
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
pub struct VirtioConsoleModule(pub SerialParameters);

impl VirtioDeviceModule for VirtioConsoleModule {
    fn sort_name(&self) -> &'static str {
        "console"
    }

    fn create(&self, args: &mut VirtioDeviceArgs<'_>) -> anyhow::Result<Box<dyn VirtioDevice>> {
        let mut keep_rds = Vec::new();
        let evt = Event::new().context("failed to create event")?;
        Ok(Box::new(
            self.0
                .create_serial_device::<Console>(args.protection_type, &evt, &mut keep_rds)
                .context("failed to create console device")?,
        ))
    }

    #[cfg(any(target_os = "android", target_os = "linux"))]
    fn create_jail(
        &self,
        jail_config: Option<&jail::JailConfig>,
    ) -> anyhow::Result<Option<minijail::Minijail>> {
        let Some(jail_config) = jail_config else {
            return Ok(None);
        };
        create_jail(
            &self.0,
            jail_config,
            &devices::virtio::VirtioDeviceType::Regular.seccomp_policy_file("serial"),
        )
    }
}

#[cfg(any(target_os = "android", target_os = "linux"))]
pub fn create_jail(
    params: &SerialParameters,
    jail_config: &jail::JailConfig,
    policy: &str,
) -> anyhow::Result<Option<minijail::Minijail>> {
    let mut config = jail::SandboxConfig::new(jail_config, policy);
    config.bind_mounts = true;
    let mut jail = jail::create_sandbox_minijail(
        &jail_config.pivot_root,
        jail::MAX_OPEN_FILES_DEFAULT,
        &config,
    )?;
    if let Some(path) = &params.path {
        if let SerialType::SystemSerialType = params.type_ {
            if let Some(parent) = path.as_path().parent() {
                if parent.exists() {
                    info!("Bind mounting dir {}", parent.display());
                    jail.mount_bind(parent, parent, true)
                        .context("failed to add bind mounts for console device")?;
                }
            }
        }
    }
    Ok(Some(jail))
}

#[cfg(test)]
pub(crate) mod tests {
    #[cfg(windows)]
    use base::windows::named_pipes;
    use data_model::Le16;
    use data_model::Le32;
    use data_model::Le64;
    use devices::suspendable_virtio_tests;
    use devices::virtio::QueueConfig;
    use tempfile::tempfile;
    use vm_memory::GuestAddress;
    use zerocopy::FromBytes;
    use zerocopy::Immutable;
    use zerocopy::IntoBytes;
    use zerocopy::KnownLayout;

    use super::*;

    struct TestRxGuest {
        mem: GuestMemory,
        buf_len: u32,
        avail_idx: u16,
        used_idx: u16,
    }

    impl TestRxGuest {
        fn offer(&mut self) {
            if self.avail_idx != self.used_idx {
                return;
            }
            let slot =
                TestRxQueue::AVAIL_ADDR + 4 + 2 * (self.avail_idx % TestRxQueue::QUEUE_SIZE) as u64;
            self.mem
                .write_obj_at_addr(Le16::from(0u16), GuestAddress(slot))
                .unwrap();
            self.avail_idx = self.avail_idx.wrapping_add(1);
            self.mem
                .write_obj_at_addr(
                    Le16::from(self.avail_idx),
                    GuestAddress(TestRxQueue::AVAIL_ADDR + 2),
                )
                .unwrap();
        }

        fn take_used(&mut self) -> Option<Vec<u8>> {
            let used_idx: Le16 = self
                .mem
                .read_obj_from_addr(GuestAddress(TestRxQueue::USED_ADDR + 2))
                .unwrap();
            if used_idx.to_native() == self.used_idx {
                return None;
            }
            let elem =
                TestRxQueue::USED_ADDR + 4 + 8 * (self.used_idx % TestRxQueue::QUEUE_SIZE) as u64;
            let len: Le32 = self.mem.read_obj_from_addr(GuestAddress(elem + 4)).unwrap();
            self.used_idx = self.used_idx.wrapping_add(1);
            let len = len.to_native().min(self.buf_len) as usize;
            let mut data = vec![0u8; len];
            self.mem
                .read_exact_at_addr(&mut data, GuestAddress(TestRxQueue::BUF_ADDR))
                .unwrap();
            Some(data)
        }
    }

    /// Minimal split virtqueue driven from the "guest" side so tests can exercise
    /// `process_receive_queue` against a real `Queue`.
    pub(crate) struct TestRxQueue {
        guest: TestRxGuest,
        pub(crate) queue: Queue,
    }

    impl TestRxQueue {
        const QUEUE_SIZE: u16 = 16;
        const DESC_ADDR: u64 = 0x0;
        const AVAIL_ADDR: u64 = 0x1000;
        const USED_ADDR: u64 = 0x2000;
        const BUF_ADDR: u64 = 0x10000;
        const VIRTQ_DESC_F_WRITE: u16 = 0x2;

        pub(crate) fn new(buf_len: u32) -> Self {
            #[derive(Copy, Clone, FromBytes, Immutable, IntoBytes, KnownLayout)]
            #[repr(C)]
            struct Desc {
                addr: Le64,
                len: Le32,
                flags: Le16,
                next: Le16,
            }

            let mem_size =
                base::round_up_to_page_size((Self::BUF_ADDR + buf_len as u64) as usize) as u64;
            let mem = GuestMemory::new(&[(GuestAddress(0), mem_size)]).unwrap();
            let desc = Desc {
                addr: Self::BUF_ADDR.into(),
                len: buf_len.into(),
                flags: Self::VIRTQ_DESC_F_WRITE.into(),
                next: 0.into(),
            };
            mem.write_obj_at_addr(desc, GuestAddress(Self::DESC_ADDR))
                .unwrap();
            let mut config = QueueConfig::new(Self::QUEUE_SIZE, 0);
            config.set_desc_table(GuestAddress(Self::DESC_ADDR));
            config.set_avail_ring(GuestAddress(Self::AVAIL_ADDR));
            config.set_used_ring(GuestAddress(Self::USED_ADDR));
            config.set_ready(true);
            let queue = config
                .activate(&mem, Event::new().unwrap(), Interrupt::new_for_test())
                .unwrap();
            TestRxQueue {
                guest: TestRxGuest {
                    mem,
                    buf_len,
                    avail_idx: 0,
                    used_idx: 0,
                },
                queue,
            }
        }

        /// Makes the descriptor available to the device unless it is still outstanding.
        pub(crate) fn offer(&mut self) {
            self.guest.offer();
        }

        /// Returns the bytes the device wrote since the last call, if it used the descriptor.
        pub(crate) fn take_used(&mut self) -> Option<Vec<u8>> {
            self.guest.take_used()
        }
    }

    struct ConsoleContext {
        #[cfg(windows)]
        #[allow(dead_code)]
        input_pipe_client: named_pipes::PipeConnection,
    }

    fn modify_device(_context: &mut ConsoleContext, b: &mut Console) {
        let input_buffer = b.console.ports[0].clone_input_buffer();
        input_buffer.lock().push_back(0);
    }

    #[cfg(any(target_os = "android", target_os = "linux"))]
    fn create_device() -> (ConsoleContext, Console) {
        let input = Box::new(tempfile().unwrap());
        let output = Box::new(tempfile().unwrap());

        let console = Console::new(
            hypervisor::ProtectionType::Unprotected,
            Some(input),
            Some(output),
            Vec::new(),
            None,
            None,
        );

        let context = ConsoleContext {};
        (context, console)
    }

    #[cfg(windows)]
    fn create_device() -> (ConsoleContext, Console) {
        let (input_pipe_server, input_pipe_client) = named_pipes::pair(
            &named_pipes::FramingMode::Byte,
            &named_pipes::BlockingMode::NoWait,
            0,
        )
        .unwrap();

        let input = Box::new(input_pipe_server);
        let output = Box::new(tempfile().unwrap());

        let console = Console::new(
            hypervisor::ProtectionType::Unprotected,
            Some(input),
            Some(output),
            Vec::new(),
            None,
            None,
        );

        let context = ConsoleContext { input_pipe_client };

        (context, console)
    }

    suspendable_virtio_tests!(console, create_device, 2, modify_device);

    #[test]
    fn test_inactive_sleep_resume() {
        let (_ctx, mut device) = create_device();

        let input_buffer = device.console.ports[0].clone_input_buffer();

        // Initialize the device, starting the input thread, but don't activate any queues.
        device.on_device_sandboxed();

        // No queues were started, so `virtio_sleep()` should return `None`.
        let sleep_result = device.virtio_sleep().expect("failed to sleep");
        assert!(sleep_result.is_none());

        // Inject some input data.
        input_buffer.lock().extend(b"Hello".iter());

        // Ensure snapshot does not fail and contains the buffered input data.
        let snapshot = device.virtio_snapshot().expect("failed to snapshot");
        let snapshot: ConsoleSnapshot =
            AnySnapshot::from_any(snapshot).expect("failed to deserialize snapshot");

        assert_eq!(snapshot.ports[0].input_buffer, b"Hello");

        // Wake up the device, which should start the input thread again.
        device.virtio_wake(None).expect("failed to wake");
    }

    #[cfg(any(target_os = "android", target_os = "linux"))]
    #[test]
    fn test_input_backpressure_bounds_buffer() {
        use std::io::Write;
        use std::os::fd::AsRawFd;
        use std::os::unix::net::UnixStream;
        use std::time::Duration;
        use std::time::Instant;

        use crate::port::MAX_INPUT_BUFFER_BYTES;

        let (mut host_tx, dev_rx) = UnixStream::pair().unwrap();
        let buf_size: libc::c_int = 16 * 1024;
        for (fd, opt) in [
            (host_tx.as_raw_fd(), libc::SO_SNDBUF),
            (dev_rx.as_raw_fd(), libc::SO_RCVBUF),
        ] {
            // SAFETY: `fd` is a valid socket fd and `buf_size` is a valid `c_int`.
            let ret = unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    opt,
                    (&buf_size as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            assert_eq!(ret, 0, "setsockopt failed");
        }
        host_tx.set_nonblocking(true).unwrap();

        let mut device = Console::new(
            hypervisor::ProtectionType::Unprotected,
            Some(Box::new(dev_rx)),
            None,
            Vec::new(),
            None,
            None,
        );
        device.on_device_sandboxed();

        let input_buffer = device.console.ports[0].clone_input_buffer();
        let in_space_evt = device.console.ports[0].clone_in_space_evt().unwrap();
        let payload: Vec<u8> = (0..(512 * 1024)).map(|i| (i % 251) as u8).collect();
        let mut total_written = 0usize;
        let mut saw_would_block = false;
        let deadline = Instant::now() + Duration::from_secs(5);
        while total_written < payload.len() && Instant::now() < deadline {
            let end = (total_written + 4096).min(payload.len());
            match host_tx.write(&payload[total_written..end]) {
                Ok(n) => total_written += n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    saw_would_block = true;
                    if input_buffer.lock().len() >= MAX_INPUT_BUFFER_BYTES {
                        std::thread::sleep(Duration::from_millis(10));
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(e) => panic!("unexpected write error: {e}"),
            }
        }

        let buffered = input_buffer.lock().len();
        assert!(
            saw_would_block,
            "expected host write to hit WouldBlock under backpressure"
        );
        assert!(
            buffered <= MAX_INPUT_BUFFER_BYTES,
            "expected bounded input_buffer (<= {MAX_INPUT_BUFFER_BYTES}), got {buffered} bytes (host wrote {total_written})"
        );
        assert!(
            total_written < payload.len(),
            "expected host writer to stall before sending all {} bytes, wrote {total_written}",
            payload.len()
        );

        // Drain through the real receive-queue path; it must signal `in_space_evt` so the input
        // thread resumes and all remaining bytes arrive intact and in order.
        let mut rxq = TestRxQueue::new(4096);
        let mut received = Vec::with_capacity(payload.len());
        let resume_deadline = Instant::now() + Duration::from_secs(5);
        while received.len() < payload.len() && Instant::now() < resume_deadline {
            if total_written < payload.len() {
                let end = (total_written + 4096).min(payload.len());
                match host_tx.write(&payload[total_written..end]) {
                    Ok(n) => total_written += n,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(e) => panic!("unexpected write error while resuming: {e}"),
                }
            }
            rxq.offer();
            crate::input::process_receive_queue(
                &mut input_buffer.lock(),
                &in_space_evt,
                &mut rxq.queue,
            );
            match rxq.take_used() {
                Some(data) => received.extend_from_slice(&data),
                None => std::thread::sleep(Duration::from_millis(1)),
            }
        }

        assert_eq!(total_written, payload.len());
        assert_eq!(received, payload);
    }

    #[cfg(any(target_os = "android", target_os = "linux"))]
    #[test]
    fn test_nonblocking_input_handles_would_block() {
        use std::io;
        use std::io::Read;
        use std::io::Write;
        use std::os::unix::net::UnixStream;
        use std::time::Duration;
        use std::time::Instant;

        use base::AsRawDescriptor;
        use base::ReadNotifier;
        use devices::serial_device::SerialInput;

        struct WouldBlockOnceInput {
            inner: UnixStream,
            injected_would_block: bool,
        }

        impl Read for WouldBlockOnceInput {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if !self.injected_would_block {
                    self.injected_would_block = true;
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "simulated spurious wakeup",
                    ));
                }
                self.inner.read(buf)
            }
        }

        impl ReadNotifier for WouldBlockOnceInput {
            fn get_read_notifier(&self) -> &dyn AsRawDescriptor {
                &self.inner
            }
        }

        impl SerialInput for WouldBlockOnceInput {}

        let (mut host_tx, dev_rx) = UnixStream::pair().unwrap();
        dev_rx.set_nonblocking(true).unwrap();

        let mut device = Console::new(
            hypervisor::ProtectionType::Unprotected,
            Some(Box::new(WouldBlockOnceInput {
                inner: dev_rx,
                injected_would_block: false,
            })),
            None,
            Vec::new(),
            None,
            None,
        );
        device.on_device_sandboxed();

        let payload = b"hello after wouldblock";
        host_tx.write_all(payload).unwrap();

        let input_buffer = device.console.ports[0].clone_input_buffer();
        let deadline = Instant::now() + Duration::from_secs(5);
        while input_buffer.lock().len() < payload.len() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }

        let received: Vec<u8> = input_buffer.lock().iter().copied().collect();
        assert_eq!(received, payload);
    }

    /// Creates a `Console` whose input is backed by a non-blocking `UnixStream`, fills its buffer
    /// to `MAX_INPUT_BUFFER_BYTES`, and queues any extra bytes from `payload` in the socket buffer.
    #[cfg(any(target_os = "android", target_os = "linux"))]
    fn fill_console_input_to_cap(
        payload: &[u8],
    ) -> (std::os::unix::net::UnixStream, Console, usize) {
        use std::io::Write;
        use std::os::unix::net::UnixStream;
        use std::time::Duration;
        use std::time::Instant;

        use crate::port::MAX_INPUT_BUFFER_BYTES;

        let (mut host_tx, dev_rx) = UnixStream::pair().unwrap();
        host_tx.set_nonblocking(true).unwrap();
        let mut device = Console::new(
            hypervisor::ProtectionType::Unprotected,
            Some(Box::new(dev_rx)),
            None,
            Vec::new(),
            None,
            None,
        );
        device.on_device_sandboxed();

        let input_buffer = device.console.ports[0].clone_input_buffer();
        let mut written = 0usize;
        let deadline = Instant::now() + Duration::from_secs(5);
        while written < MAX_INPUT_BUFFER_BYTES && Instant::now() < deadline {
            let end = (written + 4096).min(MAX_INPUT_BUFFER_BYTES);
            match host_tx.write(&payload[written..end]) {
                Ok(n) => written += n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(e) => panic!("unexpected write error: {e}"),
            }
        }
        assert_eq!(written, MAX_INPUT_BUFFER_BYTES);
        while input_buffer.lock().len() < MAX_INPUT_BUFFER_BYTES && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(input_buffer.lock().len(), MAX_INPUT_BUFFER_BYTES);

        let mut tail_written = 0usize;
        while written + tail_written < payload.len() {
            match host_tx.write(&payload[written + tail_written..]) {
                Ok(0) => break,
                Ok(n) => tail_written += n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("unexpected tail write error: {e}"),
            }
        }
        if payload.len() > MAX_INPUT_BUFFER_BYTES {
            assert!(
                tail_written > 0,
                "expected socket buffer to accept tail bytes"
            );
            std::thread::sleep(Duration::from_millis(10));
            assert_eq!(input_buffer.lock().len(), MAX_INPUT_BUFFER_BYTES);
        }
        (host_tx, device, tail_written)
    }

    #[cfg(any(target_os = "android", target_os = "linux"))]
    #[test]
    fn test_snapshot_drains_input_past_buffer_cap() {
        use crate::port::MAX_INPUT_BUFFER_BYTES;

        let payload: Vec<u8> = (0..(MAX_INPUT_BUFFER_BYTES + 64 * 1024))
            .map(|i| (i % 251) as u8)
            .collect();
        // Keep `host_tx` open across `virtio_snapshot()` so `read_input()` drains the tail bytes
        // and exits via `Token::Kill` rather than EOF.
        let (host_tx, mut device, tail_written) = fill_console_input_to_cap(&payload);

        assert!(device.virtio_sleep().expect("failed to sleep").is_none());
        let snapshot = device.virtio_snapshot().expect("failed to snapshot");
        drop(host_tx);

        let snapshot: ConsoleSnapshot =
            AnySnapshot::from_any(snapshot).expect("failed to deserialize snapshot");
        assert_eq!(
            snapshot.ports[0].input_buffer,
            &payload[..MAX_INPUT_BUFFER_BYTES + tail_written]
        );
        device.virtio_wake(None).expect("failed to wake");
    }

    #[cfg(any(target_os = "android", target_os = "linux"))]
    #[test]
    fn test_drop_does_not_drain_input_past_buffer_cap() {
        use std::io::Write;

        use crate::port::MAX_INPUT_BUFFER_BYTES;

        let payload: Vec<u8> = (0..(MAX_INPUT_BUFFER_BYTES + 64 * 1024))
            .map(|i| (i % 251) as u8)
            .collect();
        let (mut host_tx, device, _tail_written) = fill_console_input_to_cap(&payload);
        let input_buffer = device.console.ports[0].clone_input_buffer();

        drop(device);
        assert_eq!(input_buffer.lock().len(), MAX_INPUT_BUFFER_BYTES);
        assert_eq!(
            host_tx.write(b"x").unwrap_err().kind(),
            std::io::ErrorKind::BrokenPipe
        );
    }

    #[cfg(any(target_os = "android", target_os = "linux"))]
    #[test]
    fn test_sleep_snapshot_wake_drains_full_buffer_without_kick() {
        use std::io::Write;
        use std::time::Duration;
        use std::time::Instant;

        use crate::port::MAX_INPUT_BUFFER_BYTES;

        let payload: Vec<u8> = (0..MAX_INPUT_BUFFER_BYTES)
            .map(|i| (i % 251) as u8)
            .collect();
        let (mut host_tx, mut device, _) = fill_console_input_to_cap(&payload);
        let input_buffer = device.console.ports[0].clone_input_buffer();

        let TestRxQueue { mut guest, queue } = TestRxQueue::new(4096);
        device
            .activate(
                guest.mem.clone(),
                Interrupt::new_for_test(),
                BTreeMap::from([(0, queue)]),
            )
            .unwrap();

        // Sleep stops the queue while the worker stays running. Snapshot restarts the input
        // thread, which signals `in_avail_evt` and pauses at `space == 0`, while the worker
        // consumes and discards `in_avail_evt` because `receiveq` is stopped.
        let queues = device
            .virtio_sleep()
            .expect("failed to sleep")
            .expect("expected active queues");
        let _snapshot = device.virtio_snapshot().expect("failed to snapshot");
        std::thread::sleep(Duration::from_millis(20));

        // Offer a receive descriptor without kicking `queue.event()`, then wake.
        guest.offer();
        device
            .virtio_wake(Some((guest.mem.clone(), Interrupt::new_for_test(), queues)))
            .expect("failed to wake");

        let deadline = Instant::now() + Duration::from_secs(2);
        let mut drained = None;
        while drained.is_none() && Instant::now() < deadline {
            drained = guest.take_used();
            if drained.is_none() {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        assert_eq!(
            drained.as_deref(),
            Some(&payload[..4096]),
            "expected virtio_wake to drain buffered input without a guest kick"
        );

        // Draining below the cap must also wake the paused input thread via `in_space_evt`.
        let extra = b"resumed";
        host_tx.write_all(extra).unwrap();
        let expected_len = MAX_INPUT_BUFFER_BYTES - 4096 + extra.len();
        while input_buffer.lock().len() < expected_len && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(input_buffer.lock().len(), expected_len);

        device.reset().unwrap();
    }
}
