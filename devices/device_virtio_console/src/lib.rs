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
#[cfg(any(target_os = "android", target_os = "linux"))]
use std::collections::BTreeSet;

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
use devices::VirtioConsolePortParameters;
use devices::VirtioDeviceArgs;
use devices::VirtioDeviceModule;

use crate::device::ConsoleDevice;
use crate::device::ConsoleSnapshot;
use crate::port::ConsolePort;

const QUEUE_SIZE: u16 = 256;
// Control queues only exchange small virtio_console_control messages; keeping them smaller than
// data queues avoids pre-allocating a full page per descriptor for `QUEUE_SIZE` control buffers.
const CONTROL_QUEUE_SIZE: u16 = 32;

/// Largest `max_nr_ports` of a multiport device. A device with N ports has 2 * N + 2 queue
/// eventfds plus up to 2 backend descriptors per port, all of which must fit within Minijail's
/// 128 preserved-FD limit alongside the fixed transport and sandbox descriptors.
pub const MAX_MULTIPORT_PORTS: u32 = 16;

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

    /// Creates a multiport console. `ports` is indexed by port ID, and its length is
    /// `max_nr_ports`.
    fn new_multi_port(
        protection_type: ProtectionType,
        ports: Vec<Option<ConsolePort>>,
        pci_address: Option<PciAddress>,
        max_queue_sizes: Option<Vec<u16>>,
    ) -> anyhow::Result<Console> {
        anyhow::ensure!(
            !ports.is_empty() && ports.len() <= MAX_MULTIPORT_PORTS as usize,
            "multiport console needs 1 to {MAX_MULTIPORT_PORTS} ports, got {}",
            ports.len()
        );
        let console = ConsoleDevice::new_multi_port(protection_type, ports);
        // Queues 2 and 3 are the control receiveq and transmitq.
        let max_queue_sizes = max_queue_sizes.unwrap_or_else(|| {
            (0..console.max_queues())
                .map(|idx| {
                    if idx == 2 || idx == 3 {
                        CONTROL_QUEUE_SIZE
                    } else {
                        QUEUE_SIZE
                    }
                })
                .collect()
        });
        anyhow::ensure!(
            max_queue_sizes.len() == console.max_queues(),
            "expected {} queue sizes for multiport console, got {}",
            console.max_queues(),
            max_queue_sizes.len()
        );
        for qs in &max_queue_sizes {
            anyhow::ensure!(
                qs.is_power_of_two(),
                "virtio-console max_queue_sizes must be powers of two, got {qs}"
            );
        }

        Ok(Console {
            console,
            max_queue_sizes,
            pci_address,
        })
    }
}

impl VirtioDevice for Console {
    fn keep_rds(&self) -> Vec<RawDescriptor> {
        self.console.keep_rds()
    }

    fn features(&self) -> u64 {
        self.console.features()
    }

    fn ack_features(&mut self, value: u64) {
        self.console.ack_features(value);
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
pub enum VirtioConsoleModule {
    Single(SerialParameters),
    /// A multiport device. `ports` is indexed by port ID, and its length is `max_nr_ports`.
    Multi {
        device: SerialParameters,
        ports: Vec<Option<VirtioConsolePortParameters>>,
    },
}

impl VirtioConsoleModule {
    fn create_console(&self, protection_type: ProtectionType) -> anyhow::Result<Console> {
        let evt = Event::new().context("failed to create event")?;
        match self {
            VirtioConsoleModule::Single(params) => {
                let mut keep_rds = Vec::new();
                params
                    .create_serial_device::<Console>(protection_type, &evt, &mut keep_rds)
                    .context("failed to create console device")
            }
            VirtioConsoleModule::Multi { device, ports } => {
                let ports = ports
                    .iter()
                    .enumerate()
                    .map(|(id, port)| {
                        port.as_ref()
                            .map(|port| {
                                let mut keep_rds = Vec::new();
                                port.to_serial_parameters()
                                    .create_serial_device::<ConsolePort>(
                                        protection_type,
                                        &evt,
                                        &mut keep_rds,
                                    )
                                    .with_context(|| format!("failed to create console port {id}"))
                            })
                            .transpose()
                    })
                    .collect::<anyhow::Result<Vec<_>>>()?;
                Console::new_multi_port(
                    protection_type,
                    ports,
                    device.pci_address,
                    device.max_queue_sizes.clone(),
                )
            }
        }
    }
}

impl VirtioDeviceModule for VirtioConsoleModule {
    fn sort_name(&self) -> &'static str {
        "console"
    }

    fn create(&self, args: &mut VirtioDeviceArgs<'_>) -> anyhow::Result<Box<dyn VirtioDevice>> {
        Ok(Box::new(self.create_console(args.protection_type)?))
    }

    #[cfg(any(target_os = "android", target_os = "linux"))]
    fn create_jail(
        &self,
        jail_config: Option<&jail::JailConfig>,
    ) -> anyhow::Result<Option<minijail::Minijail>> {
        let Some(jail_config) = jail_config else {
            return Ok(None);
        };
        let policy = devices::virtio::VirtioDeviceType::Regular.seccomp_policy_file("serial");
        match self {
            VirtioConsoleModule::Single(params) => {
                create_jail_for_ports(std::slice::from_ref(params), jail_config, &policy)
            }
            VirtioConsoleModule::Multi { ports, .. } => {
                let params: Vec<SerialParameters> = ports
                    .iter()
                    .flatten()
                    .map(VirtioConsolePortParameters::to_serial_parameters)
                    .collect();
                create_jail_for_ports(&params, jail_config, &policy)
            }
        }
    }
}

#[cfg(any(target_os = "android", target_os = "linux"))]
pub fn create_jail(
    params: &SerialParameters,
    jail_config: &jail::JailConfig,
    policy: &str,
) -> anyhow::Result<Option<minijail::Minijail>> {
    create_jail_for_ports(std::slice::from_ref(params), jail_config, policy)
}

#[cfg(any(target_os = "android", target_os = "linux"))]
fn create_jail_for_ports(
    params_list: &[SerialParameters],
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
    let mut mounted_parents = BTreeSet::new();
    for params in params_list {
        if let Some(path) = &params.path {
            if let SerialType::SystemSerialType = params.type_ {
                if let Some(parent) = path.as_path().parent() {
                    if parent.exists() && mounted_parents.insert(parent.to_path_buf()) {
                        info!("Bind mounting dir {}", parent.display());
                        jail.mount_bind(parent, parent, true)
                            .context("failed to add bind mounts for console device")?;
                    }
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
            Self::with_desc_flags(buf_len, Self::VIRTQ_DESC_F_WRITE)
        }

        /// Creates the queue with a descriptor that has `flags`; 0 makes it device-readable, as
        /// on a transmitq.
        fn with_desc_flags(buf_len: u32, flags: u16) -> Self {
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
                flags: flags.into(),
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
        let input_buffer = b.console.ports[0].as_ref().unwrap().clone_input_buffer();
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

        let input_buffer = device.console.ports[0]
            .as_ref()
            .unwrap()
            .clone_input_buffer();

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

        assert_eq!(snapshot.ports[0].as_ref().unwrap().input_buffer, b"Hello");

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

        let input_buffer = device.console.ports[0]
            .as_ref()
            .unwrap()
            .clone_input_buffer();
        let in_space_evt = device.console.ports[0]
            .as_mut()
            .unwrap()
            .clone_in_space_evt()
            .unwrap();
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

        let input_buffer = device.console.ports[0]
            .as_ref()
            .unwrap()
            .clone_input_buffer();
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

        let input_buffer = device.console.ports[0]
            .as_ref()
            .unwrap()
            .clone_input_buffer();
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
            snapshot.ports[0].as_ref().unwrap().input_buffer,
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
        let input_buffer = device.console.ports[0]
            .as_ref()
            .unwrap()
            .clone_input_buffer();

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
        let input_buffer = device.console.ports[0]
            .as_ref()
            .unwrap()
            .clone_input_buffer();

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

    #[test]
    fn test_virtio_console_module_single_and_multiport() {
        use devices::virtio::device_constants::console::virtio_console_config;
        use devices::virtio::device_constants::console::VIRTIO_CONSOLE_F_MULTIPORT;
        use devices::SerialHardware;
        use devices::SerialType;
        use zerocopy::FromBytes;

        fn max_nr_ports(console: &Console) -> u32 {
            let mut cfg_bytes = vec![0u8; std::mem::size_of::<virtio_console_config>()];
            console.read_config(0, &mut cfg_bytes);
            virtio_console_config::read_from_bytes(&cfg_bytes)
                .unwrap()
                .max_nr_ports
                .to_native()
        }

        let multiport_device = SerialParameters {
            type_: SerialType::Sink,
            hardware: SerialHardware::VirtioConsole,
            multiport: true,
            ..Default::default()
        };
        let port = |name: &str, console: bool| VirtioConsolePortParameters {
            type_: SerialType::Sink,
            name: Some(name.to_string()),
            console,
            ..Default::default()
        };

        // Single-port module stays unchanged (2 queues, no VIRTIO_CONSOLE_F_MULTIPORT).
        let single = VirtioConsoleModule::Single(SerialParameters {
            type_: SerialType::Sink,
            hardware: SerialHardware::VirtioConsole,
            ..Default::default()
        })
        .create_console(ProtectionType::Unprotected)
        .unwrap();
        assert_eq!(single.features() & (1 << VIRTIO_CONSOLE_F_MULTIPORT), 0);
        assert_eq!(single.queue_max_sizes(), &[QUEUE_SIZE, QUEUE_SIZE]);

        // A multiport device takes device-level pci-address and max-queue-sizes.
        let pci_addr = PciAddress {
            bus: 0,
            dev: 5,
            func: 0,
        };
        let one_port = VirtioConsoleModule::Multi {
            device: SerialParameters {
                pci_address: Some(pci_addr),
                max_queue_sizes: Some(vec![128, 64, 16, 16]),
                ..multiport_device.clone()
            },
            ports: vec![Some(port("ctrl", false))],
        }
        .create_console(ProtectionType::Unprotected)
        .unwrap();
        assert_ne!(one_port.features() & (1 << VIRTIO_CONSOLE_F_MULTIPORT), 0);
        assert_eq!(one_port.queue_max_sizes(), &[128, 64, 16, 16]);
        assert_eq!(one_port.pci_address(), Some(pci_addr));
        assert_eq!(max_nr_ports(&one_port), 1);
        let p0 = one_port.console.ports[0].as_ref().unwrap();
        assert!(!p0.port_info().unwrap().console);
        assert_eq!(p0.port_info().unwrap().name(), Some("ctrl"));

        // Unused port IDs stay empty but still get queues; the defaults use the smaller control
        // queue size: [p0_rx, p0_tx, ctrl_rx, ctrl_tx, p1_rx, p1_tx, p2_rx, p2_tx].
        let sparse = VirtioConsoleModule::Multi {
            device: multiport_device.clone(),
            ports: vec![None, Some(port("console1", true)), None],
        }
        .create_console(ProtectionType::Unprotected)
        .unwrap();
        assert_eq!(
            sparse.queue_max_sizes(),
            &[
                QUEUE_SIZE,
                QUEUE_SIZE,
                CONTROL_QUEUE_SIZE,
                CONTROL_QUEUE_SIZE,
                QUEUE_SIZE,
                QUEUE_SIZE,
                QUEUE_SIZE,
                QUEUE_SIZE,
            ]
        );
        assert_eq!(max_nr_ports(&sparse), 3);
        assert!(sparse.console.ports[0].is_none());
        assert!(sparse.console.ports[2].is_none());
        let p1 = sparse.console.ports[1].as_ref().unwrap();
        assert!(p1.port_info().unwrap().console);
        assert_eq!(p1.port_info().unwrap().name(), Some("console1"));

        // No ports, too many ports, and invalid max_queue_sizes are rejected.
        let bad_modules = [
            VirtioConsoleModule::Multi {
                device: multiport_device.clone(),
                ports: vec![],
            },
            VirtioConsoleModule::Multi {
                device: multiport_device.clone(),
                ports: vec![None; MAX_MULTIPORT_PORTS as usize + 1],
            },
            VirtioConsoleModule::Multi {
                device: SerialParameters {
                    max_queue_sizes: Some(vec![256, 256]),
                    ..multiport_device.clone()
                },
                ports: vec![None],
            },
            VirtioConsoleModule::Multi {
                device: SerialParameters {
                    max_queue_sizes: Some(vec![3, 256, 32, 32]),
                    ..multiport_device.clone()
                },
                ports: vec![None],
            },
        ];
        for module in bad_modules {
            assert!(module.create_console(ProtectionType::Unprotected).is_err());
        }
    }

    #[test]
    fn test_transmit_on_empty_port_id_is_discarded() {
        use std::time::Duration;
        use std::time::Instant;

        use devices::SerialHardware;
        use devices::SerialType;

        // Port ID 1 has no port, but a driver can still put buffers on its transmitq (queue 5).
        let mut console = VirtioConsoleModule::Multi {
            device: SerialParameters {
                hardware: SerialHardware::VirtioConsole,
                multiport: true,
                ..Default::default()
            },
            ports: vec![
                Some(VirtioConsolePortParameters {
                    type_: SerialType::Sink,
                    ..Default::default()
                }),
                None,
            ],
        }
        .create_console(ProtectionType::Unprotected)
        .unwrap();

        let mut txq = TestRxQueue::with_desc_flags(4096, 0);
        txq.offer();
        let TestRxQueue { guest, queue } = txq;
        let kick = queue.event().try_clone().unwrap();
        console
            .activate(
                guest.mem.clone(),
                Interrupt::new_for_test(),
                BTreeMap::from([(5, queue)]),
            )
            .unwrap();
        kick.signal().unwrap();

        // The buffer must come back as used so the driver does not wait on it forever.
        let used_idx = || -> u16 {
            guest
                .mem
                .read_obj_from_addr::<Le16>(GuestAddress(TestRxQueue::USED_ADDR + 2))
                .unwrap()
                .to_native()
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        while used_idx() == 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(used_idx(), 1);

        console.reset().unwrap();
    }

    #[test]
    fn test_multiport_snapshot_restore_validates_slots() {
        use std::time::Duration;
        use std::time::Instant;

        use devices::virtio::device_constants::console::VIRTIO_CONSOLE_F_MULTIPORT;
        use devices::SerialHardware;
        use devices::SerialType;

        let make_console = |slots: &[bool]| -> Console {
            VirtioConsoleModule::Multi {
                device: SerialParameters {
                    hardware: SerialHardware::VirtioConsole,
                    multiport: true,
                    ..Default::default()
                },
                ports: slots
                    .iter()
                    .enumerate()
                    .map(|(i, &present)| {
                        present.then(|| VirtioConsolePortParameters {
                            type_: SerialType::Sink,
                            name: Some(format!("p{i}")),
                            ..Default::default()
                        })
                    })
                    .collect(),
            }
            .create_console(ProtectionType::Unprotected)
            .unwrap()
        };
        let port_input =
            |c: &Console, id: usize| c.console.ports[id].as_ref().unwrap().clone_input_buffer();
        let port_buf = |c: &Console, id: usize| -> Vec<u8> {
            port_input(c, id).lock().iter().copied().collect()
        };
        let port_open =
            |c: &Console, id: usize| c.console.ports[id].as_ref().unwrap().is_port_open();

        let mut src = make_console(&[false, true, false, true]);
        src.ack_features(1 << VIRTIO_CONSOLE_F_MULTIPORT);
        assert!(!port_open(&src, 1));
        assert!(!port_open(&src, 3));
        src.console.ports[1].as_ref().unwrap().set_port_open(true);
        port_input(&src, 1).lock().extend(b"port1");
        port_input(&src, 3).lock().extend(b"port3");
        let snap = src.virtio_snapshot().expect("failed to snapshot");

        let mut dst = make_console(&[false, true, false, true]);
        dst.virtio_restore(snap.clone()).unwrap();
        assert_eq!(port_buf(&dst, 1), b"port1");
        assert_eq!(port_buf(&dst, 3), b"port3");
        assert!(port_open(&dst, 1));
        assert!(!port_open(&dst, 3));

        // On wake, port 1 (open) drains immediately while port 3 (closed) keeps buffering.
        let mut rx1 = TestRxQueue::new(4096);
        rx1.offer();
        let TestRxQueue {
            guest: mut rx1_guest,
            queue: rx1_queue,
        } = rx1;
        let mut rx3 = TestRxQueue::new(4096);
        rx3.offer();
        let TestRxQueue {
            guest: mut rx3_guest,
            queue: rx3_queue,
        } = rx3;
        dst.virtio_wake(Some((
            rx1_guest.mem.clone(),
            Interrupt::new_for_test(),
            BTreeMap::from([(4, rx1_queue), (8, rx3_queue)]),
        )))
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut delivered1 = None;
        while delivered1.is_none() && Instant::now() < deadline {
            delivered1 = rx1_guest.take_used();
            if delivered1.is_none() {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        assert_eq!(delivered1.as_deref(), Some(b"port1".as_slice()));
        std::thread::sleep(Duration::from_millis(20));
        assert_eq!(rx3_guest.take_used(), None);
        assert_eq!(port_buf(&dst, 3), b"port3");
        dst.reset().unwrap();

        // Mismatched slot occupancy or port count must fail without mutating existing buffers.
        let mut shifted = make_console(&[true, false, true, false]);
        port_input(&shifted, 0).lock().extend(b"keep");
        assert!(shifted.virtio_restore(snap.clone()).is_err());
        assert_eq!(port_buf(&shifted, 0), b"keep");
        assert!(make_console(&[false, true, true])
            .virtio_restore(snap)
            .is_err());

        // Unexpected acked_features in a snapshot must be rejected without mutating state.
        #[derive(serde::Serialize)]
        struct BadAckedSnapshot {
            avail_features: u64,
            acked_features: u64,
            ports: Vec<Option<crate::port::ConsolePortSnapshot>>,
        }
        let (_ctx, mut single) = create_device();
        port_input(&single, 0).lock().extend(b"keep");
        let bad_acked = AnySnapshot::to_any(BadAckedSnapshot {
            avail_features: single.features(),
            acked_features: 1 << VIRTIO_CONSOLE_F_MULTIPORT,
            ports: vec![Some(crate::port::ConsolePortSnapshot {
                input_buffer: b"drop".to_vec(),
                port_open: false,
            })],
        })
        .unwrap();
        assert!(single.virtio_restore(bad_acked).is_err());
        assert_eq!(port_buf(&single, 0), b"keep");

        // Single-port restore keeps RX active when `port_open` is `false`.
        let closed_single = AnySnapshot::to_any(BadAckedSnapshot {
            avail_features: single.features(),
            acked_features: 0,
            ports: vec![Some(crate::port::ConsolePortSnapshot {
                input_buffer: b"open".to_vec(),
                port_open: false,
            })],
        })
        .unwrap();
        single.virtio_restore(closed_single).unwrap();
        assert_eq!(port_buf(&single, 0), b"open");
        assert!(!port_open(&single, 0));
        assert!(single.console.ports[0].as_ref().unwrap().is_rx_active());
    }

    #[test]
    fn test_multiport_buffers_input_until_guest_port_open() {
        use std::time::Duration;
        use std::time::Instant;

        use devices::virtio::device_constants::console::virtio_console_control;
        use devices::virtio::device_constants::console::VIRTIO_CONSOLE_F_MULTIPORT;
        use devices::virtio::device_constants::console::VIRTIO_CONSOLE_PORT_OPEN;
        use devices::SerialHardware;
        use devices::SerialType;

        let mut console = VirtioConsoleModule::Multi {
            device: SerialParameters {
                hardware: SerialHardware::VirtioConsole,
                multiport: true,
                ..Default::default()
            },
            ports: vec![Some(VirtioConsolePortParameters {
                type_: SerialType::Sink,
                name: Some("echo".to_string()),
                ..Default::default()
            })],
        }
        .create_console(ProtectionType::Unprotected)
        .unwrap();

        // Multiport gating activates once the driver negotiates `VIRTIO_CONSOLE_F_MULTIPORT`.
        console.ack_features(1 << VIRTIO_CONSOLE_F_MULTIPORT);
        assert!(!console.console.ports[0].as_ref().unwrap().is_rx_active());

        let input_buffer = console.console.ports[0]
            .as_ref()
            .unwrap()
            .clone_input_buffer();
        let in_avail_evt = console.console.ports[0]
            .as_mut()
            .unwrap()
            .clone_in_avail_evt()
            .unwrap();
        input_buffer.lock().extend(b"ping\n");

        let mut rxq = TestRxQueue::new(4096);
        rxq.offer();
        let TestRxQueue {
            guest: mut rx_guest,
            queue: rx_queue,
        } = rxq;
        let rx_kick = rx_queue.event().try_clone().unwrap();

        let ctrl_msg_size = std::mem::size_of::<virtio_console_control>() as u32;
        let TestRxQueue {
            guest: mut ctrl_guest,
            queue: ctrl_queue,
        } = TestRxQueue::with_desc_flags(ctrl_msg_size, 0);
        let ctrl_kick = ctrl_queue.event().try_clone().unwrap();

        console
            .activate(
                rx_guest.mem.clone(),
                Interrupt::new_for_test(),
                BTreeMap::from([(0, rx_queue), (3, ctrl_queue)]),
            )
            .unwrap();

        // Kicking receiveq and input availability before PORT_OPEN(1) must not consume RX buffers
        // or drop buffered host input.
        rx_kick.signal().unwrap();
        in_avail_evt.signal().unwrap();
        std::thread::sleep(Duration::from_millis(20));
        assert_eq!(rx_guest.take_used(), None);
        assert_eq!(
            input_buffer.lock().iter().copied().collect::<Vec<_>>(),
            b"ping\n"
        );

        let send_ctrl = |ctrl_guest: &mut TestRxGuest, value: u16| {
            let msg = virtio_console_control {
                id: 0.into(),
                event: VIRTIO_CONSOLE_PORT_OPEN.into(),
                value: value.into(),
            };
            ctrl_guest
                .mem
                .write_obj_at_addr(msg, GuestAddress(TestRxQueue::BUF_ADDR))
                .unwrap();
            ctrl_guest.offer();
            ctrl_kick.signal().unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            while ctrl_guest.take_used().is_none() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(1));
            }
        };

        // Once the guest opens the port, buffered bytes must drain into receiveq immediately.
        send_ctrl(&mut ctrl_guest, 1);
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut delivered = None;
        while delivered.is_none() && Instant::now() < deadline {
            delivered = rx_guest.take_used();
            if delivered.is_none() {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        assert_eq!(delivered.as_deref(), Some(b"ping\n".as_slice()));
        assert!(input_buffer.lock().is_empty());

        // Closing the port pauses delivery again until the guest re-opens it.
        send_ctrl(&mut ctrl_guest, 0);
        rx_guest.offer();
        input_buffer.lock().extend(b"again\n");
        in_avail_evt.signal().unwrap();
        std::thread::sleep(Duration::from_millis(20));
        assert_eq!(rx_guest.take_used(), None);

        send_ctrl(&mut ctrl_guest, 1);
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut delivered2 = None;
        while delivered2.is_none() && Instant::now() < deadline {
            delivered2 = rx_guest.take_used();
            if delivered2.is_none() {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        assert_eq!(delivered2.as_deref(), Some(b"again\n".as_slice()));

        console.reset().unwrap();
        assert!(console.console.ports[0].as_ref().unwrap().is_rx_active());
        assert!(!console.console.ports[0].as_ref().unwrap().is_port_open());
    }

    #[test]
    fn test_multiport_device_without_acked_multiport_stays_open() {
        use std::time::Duration;
        use std::time::Instant;

        use devices::virtio::device_constants::console::VIRTIO_CONSOLE_F_MULTIPORT;
        use devices::SerialHardware;
        use devices::SerialType;

        let mut console = VirtioConsoleModule::Multi {
            device: SerialParameters {
                hardware: SerialHardware::VirtioConsole,
                multiport: true,
                ..Default::default()
            },
            ports: vec![Some(VirtioConsolePortParameters {
                type_: SerialType::Sink,
                name: Some("echo".to_string()),
                ..Default::default()
            })],
        }
        .create_console(ProtectionType::Unprotected)
        .unwrap();

        // Acknowledge everything except VIRTIO_CONSOLE_F_MULTIPORT: a non-multiport driver never
        // opens control queues or sends PORT_OPEN, so port 0 must deliver input immediately.
        console.ack_features(console.features() & !(1 << VIRTIO_CONSOLE_F_MULTIPORT));
        assert!(console.console.ports[0].as_ref().unwrap().is_rx_active());

        let input_buffer = console.console.ports[0]
            .as_ref()
            .unwrap()
            .clone_input_buffer();
        input_buffer.lock().extend(b"early\n");

        let mut rxq = TestRxQueue::new(4096);
        rxq.offer();
        let TestRxQueue {
            guest: mut rx_guest,
            queue: rx_queue,
        } = rxq;

        console
            .activate(
                rx_guest.mem.clone(),
                Interrupt::new_for_test(),
                BTreeMap::from([(0, rx_queue)]),
            )
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);
        let mut delivered = None;
        while delivered.is_none() && Instant::now() < deadline {
            delivered = rx_guest.take_used();
            if delivered.is_none() {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        assert_eq!(delivered.as_deref(), Some(b"early\n".as_slice()));
        console.reset().unwrap();
    }

    #[cfg(any(target_os = "android", target_os = "linux"))]
    #[test]
    fn test_console_port_keep_rds_omits_unused_fds() {
        use base::AsRawDescriptor;
        use devices::SerialType;

        let dir = tempfile::tempdir().unwrap();
        let out_path = dir.path().join("out.log");
        let in_path = dir.path().join("in.log");
        std::fs::File::create(&in_path).unwrap();

        let evt = Event::new().unwrap();
        let mut keep_rds = Vec::new();
        let port = SerialParameters {
            type_: SerialType::File,
            path: Some(out_path),
            input: Some(in_path),
            ..Default::default()
        }
        .create_serial_device::<ConsolePort>(ProtectionType::Unprotected, &evt, &mut keep_rds)
        .unwrap();

        // Dropped `evt`/`sync` must not remain in `keep_rds`, and `in_avail_evt`/`in_space_evt`
        // must not be created pre-fork.
        let sentinels = [tempfile().unwrap(), tempfile().unwrap()];
        let port_rds = port.keep_rds();
        assert_eq!(port_rds, keep_rds);
        for s in &sentinels {
            assert!(!port_rds.contains(&s.as_raw_descriptor()));
        }
        for &fd in &port_rds {
            // SAFETY: `fcntl(F_GETFD)` is safe on any integer fd and returns -1 for closed fds.
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            assert_ne!(flags, -1, "closed fd {fd}");
        }
    }
}
