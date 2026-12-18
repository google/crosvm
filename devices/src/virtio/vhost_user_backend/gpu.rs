// Copyright 2021 The ChromiumOS Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

pub mod sys;

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;

use anyhow::anyhow;
use anyhow::bail;
use anyhow::Context;
use base::error;
use base::warn;
use base::Tube;
use cros_async::EventAsync;
use cros_async::Executor;
use cros_async::TaskHandle;
use futures::FutureExt;
use futures::StreamExt;
use snapshot::AnySnapshot;
use sync::Mutex;
pub use sys::run_gpu_device;
pub use sys::Options;
use vm_memory::GuestMemory;
use vmm_vhost::message::VhostUserProtocolFeatures;
use vmm_vhost::VHOST_USER_F_PROTOCOL_FEATURES;

use crate::virtio::device_constants::gpu::NUM_QUEUES;
use crate::virtio::gpu;
use crate::virtio::gpu::QueueReader;
use crate::virtio::vhost_user_backend::handler::Error as DeviceError;
use crate::virtio::vhost_user_backend::handler::VhostBackendReqConnection;
use crate::virtio::vhost_user_backend::handler::VhostUserDevice;
use crate::virtio::DescriptorChain;
use crate::virtio::Gpu;
use crate::virtio::Queue;
use crate::virtio::SharedMemoryMapper;
use crate::virtio::SharedMemoryRegion;
use crate::virtio::VirtioDevice;

const MAX_QUEUE_NUM: usize = NUM_QUEUES;

#[derive(Clone)]
struct SharedReader {
    queue: Arc<Mutex<Queue>>,
}

impl gpu::QueueReader for SharedReader {
    fn pop(&self) -> Option<DescriptorChain> {
        self.queue.lock().pop()
    }

    fn add_used(&self, desc_chain: DescriptorChain, len: u32) {
        self.queue
            .lock()
            .add_used_with_bytes_written(desc_chain, len)
    }

    fn signal_used(&self) {
        self.queue.lock().trigger_interrupt();
    }
}

async fn run_queue(
    reader: SharedReader,
    mem: GuestMemory,
    kick_evt: EventAsync,
    state: Rc<RefCell<gpu::Frontend>>,
) {
    loop {
        if let Err(e) = kick_evt.next_val().await {
            error!("Failed to read kick event for queue: {}", e);
            break;
        }

        let needs_interrupt = state.borrow_mut().process_queue(&mem, &reader);

        if needs_interrupt {
            reader.signal_used();
        }
    }
}

struct QueueWorker {
    queue: Arc<Mutex<Queue>>,
    mem: GuestMemory,
    /// Running worker task. `None` while the cursor queue is parked waiting for the control queue.
    task: Option<TaskHandle<()>>,
}

struct GpuBackend {
    ex: Executor,
    gpu: Rc<RefCell<Gpu>>,
    resource_bridges: Arc<Mutex<Vec<Tube>>>,
    state: Option<Rc<RefCell<gpu::Frontend>>>,
    fence_state: Arc<Mutex<gpu::FenceState>>,
    queue_workers: [Option<QueueWorker>; MAX_QUEUE_NUM],
    // In the downstream, we may add platform workers after start_platform_workers returns.
    platform_worker_tx: futures::channel::mpsc::UnboundedSender<TaskHandle<()>>,
    platform_worker_rx: futures::channel::mpsc::UnboundedReceiver<TaskHandle<()>>,
    shmem_mapper: Arc<Mutex<Option<Box<dyn SharedMemoryMapper>>>>,
    /// Frontend state shared with the GPU control socket handlers, which live for the lifetime
    /// of the process. It is `None` while the device is stopped, suspended or reset.
    #[cfg(any(target_os = "android", target_os = "linux"))]
    gpu_control_state: sys::linux::SharedGpuControlState,
}

impl GpuBackend {
    fn create_kick_evt(&self, queue: &Arc<Mutex<Queue>>) -> anyhow::Result<EventAsync> {
        let kick_evt = queue
            .lock()
            .event()
            .try_clone()
            .context("failed to clone queue event")?;
        EventAsync::new(kick_evt, &self.ex).context("failed to create EventAsync for kick_evt")
    }

    fn stop_non_queue_workers(&mut self) -> anyhow::Result<()> {
        // Drop the frontend state so that it can be destroyed along with the workers. The GPU
        // control socket handlers outlive them and report ENODEV until the device starts again.
        #[cfg(any(target_os = "android", target_os = "linux"))]
        self.gpu_control_state.borrow_mut().take();

        self.ex
            .run_until(async {
                while let Some(Some(handle)) = self.platform_worker_rx.next().now_or_never() {
                    handle.cancel().await;
                }
            })
            .context("stopping the non-queue workers for GPU")?;
        Ok(())
    }
}

impl VhostUserDevice for GpuBackend {
    fn max_queue_num(&self) -> usize {
        MAX_QUEUE_NUM
    }

    fn features(&self) -> u64 {
        self.gpu.borrow().features() | 1 << VHOST_USER_F_PROTOCOL_FEATURES
    }

    fn ack_features(&mut self, value: u64) -> anyhow::Result<()> {
        self.gpu.borrow_mut().ack_features(value);
        Ok(())
    }

    fn protocol_features(&self) -> VhostUserProtocolFeatures {
        VhostUserProtocolFeatures::CONFIG
            | VhostUserProtocolFeatures::BACKEND_REQ
            | VhostUserProtocolFeatures::MQ
            | VhostUserProtocolFeatures::SHMEM
            | VhostUserProtocolFeatures::DEVICE_STATE
    }

    fn read_config(&self, offset: u64, dst: &mut [u8]) {
        self.gpu.borrow().read_config(offset, dst)
    }

    fn write_config(&self, offset: u64, data: &[u8]) {
        self.gpu.borrow_mut().write_config(offset, data)
    }

    fn start_queue(&mut self, idx: usize, queue: Queue, mem: GuestMemory) -> anyhow::Result<()> {
        if self.queue_workers.get(idx).is_some_and(Option::is_some) {
            warn!("Starting new queue handler without stopping old handler");
            self.stop_queue(idx)?;
        }

        let doorbell = queue.interrupt().clone();

        // Create a refcounted queue. The GPU control queue uses a SharedReader which allows us to
        // handle fences in the RutabagaFenceHandler, and both queues handle queue messages in
        // `run_queue`.
        let queue = Arc::new(Mutex::new(queue));

        let task = match idx {
            0 => {
                let kick_evt = self.create_kick_evt(&queue)?;
                let cursor_kick_evt = self.queue_workers[1]
                    .as_ref()
                    .map(|worker| self.create_kick_evt(&worker.queue))
                    .transpose()?;

                let reader = SharedReader {
                    queue: queue.clone(),
                };
                let fence_handler_resources =
                    Arc::new(Mutex::new(Some(gpu::FenceHandlerActivationResources {
                        mem: mem.clone(),
                        ctrl_queue: reader.clone(),
                    })));
                let fence_handler =
                    gpu::create_fence_handler(fence_handler_resources, self.fence_state.clone());
                let state = Rc::new(RefCell::new(
                    self.gpu
                        .borrow_mut()
                        .initialize_frontend(
                            self.fence_state.clone(),
                            fence_handler,
                            Arc::clone(&self.shmem_mapper),
                        )
                        .ok_or_else(|| anyhow!("failed to initialize gpu frontend"))?,
                ));
                self.state = Some(state.clone());

                // Start handling platform-specific workers.
                if let Err(e) = self.start_platform_workers(doorbell) {
                    // Don't leave the frontend behind without a running control queue.
                    self.state = None;
                    self.stop_non_queue_workers()?;
                    return Err(e);
                }

                // Start the parked cursor queue worker now that the frontend exists, and kick it
                // so any commands that arrived while the control queue was stopped are processed.
                if let (Some(cursor_worker), Some(cursor_kick_evt)) =
                    (&mut self.queue_workers[1], cursor_kick_evt)
                {
                    debug_assert!(cursor_worker.task.is_none());
                    let cursor_reader = SharedReader {
                        queue: cursor_worker.queue.clone(),
                    };
                    cursor_worker.task = Some(self.ex.spawn_local(run_queue(
                        cursor_reader,
                        cursor_worker.mem.clone(),
                        cursor_kick_evt,
                        state.clone(),
                    )));
                    if let Err(e) = cursor_worker.queue.lock().event().signal() {
                        error!("Failed to signal cursor queue event: {}", e);
                    }
                }

                // Start handling the control queue.
                Some(
                    self.ex
                        .spawn_local(run_queue(reader, mem.clone(), kick_evt, state)),
                )
            }
            1 => {
                if let Some(state) = self.state.clone() {
                    let kick_evt = self.create_kick_evt(&queue)?;
                    let reader = SharedReader {
                        queue: queue.clone(),
                    };
                    Some(
                        self.ex
                            .spawn_local(run_queue(reader, mem.clone(), kick_evt, state)),
                    )
                } else {
                    // Park the cursor queue until `start_queue(0)` creates the frontend.
                    None
                }
            }
            _ => bail!("attempted to start unknown queue: {}", idx),
        };

        self.queue_workers[idx] = Some(QueueWorker { queue, mem, task });
        Ok(())
    }

    fn stop_queue(&mut self, idx: usize) -> anyhow::Result<Queue> {
        if let Some(worker) = self.queue_workers.get_mut(idx).and_then(Option::take) {
            // Wait for the queue task to be aborted.
            if let Some(task) = worker.task {
                let _ = self.ex.run_until(task.cancel());
            }

            if idx == 0 {
                // Stop the cursor queue worker before clearing `self.state`, keeping its queue and
                // guest memory parked so a later `stop_queue(1)` can recover it or a subsequent
                // `start_queue(0)` can resume it.
                if let Some(cursor_task) = self.queue_workers[1]
                    .as_mut()
                    .and_then(|worker| worker.task.take())
                {
                    let _ = self.ex.run_until(cursor_task.cancel());
                }

                // Stop the non-queue workers if this is the control queue (where we start them).
                self.stop_non_queue_workers()?;

                // After we stop all workers, we have only one reference left to self.state.
                // Clearing it allows the GPU state to be destroyed, which gets rid of the
                // remaining control queue reference from RutabagaFenceHandler.
                // This allows our worker.queue to be recovered as it has no further references.
                self.state = None;
                // The fence state describes the frontend that was just destroyed.
                self.fence_state.lock().reset();
            }

            let queue = match Arc::try_unwrap(worker.queue) {
                Ok(queue_mutex) => queue_mutex.into_inner(),
                Err(_) => panic!("failed to recover queue from worker"),
            };

            Ok(queue)
        } else {
            Err(anyhow::Error::new(DeviceError::WorkerNotFound))
        }
    }

    fn enter_suspended_state(&mut self) -> anyhow::Result<()> {
        self.stop_non_queue_workers()?;
        Ok(())
    }

    fn reset(&mut self) {
        self.stop_non_queue_workers()
            .expect("Failed to stop platform workers.");

        for queue_num in 0..self.max_queue_num() {
            if self.queue_workers[queue_num].is_some() {
                if let Err(e) = self.stop_queue(queue_num) {
                    error!("Failed to stop_queue during reset: {}", e);
                }
            }
        }
    }

    fn get_shared_memory_region(&self) -> Option<SharedMemoryRegion> {
        self.gpu.borrow().get_shared_memory_region()
    }

    fn set_backend_req_connection(&mut self, conn: VhostBackendReqConnection) {
        if self
            .shmem_mapper
            .lock()
            .replace(conn.shmem_mapper().unwrap())
            .is_some()
        {
            warn!("Connection already established. Overwriting shmem_mapper");
        }
    }

    fn snapshot(&mut self) -> anyhow::Result<AnySnapshot> {
        // TODO(b/289431114): Snapshot more fields if needed. Right now we just need a bare bones
        // snapshot of the GPU to create a POC.
        AnySnapshot::to_any(())
    }

    fn restore(&mut self, data: AnySnapshot) -> anyhow::Result<()> {
        let () = AnySnapshot::from_any(data)?;
        Ok(())
    }
}

impl Drop for GpuBackend {
    fn drop(&mut self) {
        // Workers are detached and will leak unless they are aborted. Aborting marks the
        // Abortable task, then wakes it up. This means the executor should be asked to continue
        // running for one more step after the backend is destroyed.
        self.reset();
    }
}

#[cfg(test)]
#[cfg(any(target_os = "android", target_os = "linux"))]
mod tests {
    use std::collections::BTreeMap;
    use std::time::Duration;

    use base::Event;
    use cros_async::TimerAsync;
    use data_model::Le16;
    use data_model::Le32;
    use data_model::Le64;
    use vm_memory::GuestAddress;
    use zerocopy::Immutable;
    use zerocopy::IntoBytes;

    use super::*;
    use crate::virtio::descriptor_chain::VIRTQ_DESC_F_NEXT;
    use crate::virtio::descriptor_chain::VIRTQ_DESC_F_WRITE;
    use crate::virtio::gpu::protocol::virtio_gpu_ctrl_hdr;
    use crate::virtio::gpu::protocol::virtio_gpu_set_scanout;
    use crate::virtio::gpu::protocol::virtio_gpu_update_cursor;
    use crate::virtio::gpu::protocol::VIRTIO_GPU_CMD_MOVE_CURSOR;
    use crate::virtio::gpu::protocol::VIRTIO_GPU_CMD_SET_SCANOUT;
    use crate::virtio::gpu::protocol::VIRTIO_GPU_CMD_UPDATE_CURSOR;
    use crate::virtio::gpu::protocol::VIRTIO_GPU_FLAG_FENCE;
    use crate::virtio::gpu::protocol::VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID;
    use crate::virtio::gpu::protocol::VIRTIO_GPU_RESP_OK_NODATA;
    use crate::virtio::gpu::DisplayBackend;
    use crate::virtio::gpu::GpuParameters;
    use crate::virtio::Desc;
    use crate::virtio::Interrupt;
    use crate::virtio::QueueConfig;

    const QUEUE_SIZE: u16 = 16;
    // Each command takes two descriptors: the request and an optional response.
    const MAX_INFLIGHT: u16 = QUEUE_SIZE / 2;
    // Layout of each queue's region: descriptor table, rings, then one buffer slot per command.
    const AVAIL_OFFSET: u64 = 0x100;
    const USED_OFFSET: u64 = 0x200;
    const SLOTS_OFFSET: u64 = 0x400;
    const SLOT_SIZE: u64 = 0x80;
    const RESPONSE_OFFSET: u64 = 0x40;
    const REGION_SIZE: u64 = 0x1000;

    /// The driver side of a split virtqueue.
    struct TestQueue {
        mem: GuestMemory,
        base: u64,
        kick_evt: Event,
        next_avail: u16,
    }

    impl TestQueue {
        fn new(mem: &GuestMemory, base: u64) -> (Self, Queue) {
            let mut config = QueueConfig::new(QUEUE_SIZE, 0);
            config.set_desc_table(GuestAddress(base));
            config.set_avail_ring(GuestAddress(base + AVAIL_OFFSET));
            config.set_used_ring(GuestAddress(base + USED_OFFSET));
            config.set_ready(true);
            let kick_evt = Event::new().unwrap();
            let queue = config
                .activate(
                    mem,
                    kick_evt.try_clone().unwrap(),
                    Interrupt::new_for_test(),
                )
                .unwrap();
            let test_queue = TestQueue {
                mem: mem.clone(),
                base,
                kick_evt,
                next_avail: 0,
            };
            (test_queue, queue)
        }

        fn slot_addr(&self, index: u16) -> u64 {
            self.base + SLOTS_OFFSET + u64::from(index % MAX_INFLIGHT) * SLOT_SIZE
        }

        /// Makes a cursor command available and kicks the queue. Like the Linux driver, the
        /// command has no response buffer unless `with_response` is set.
        fn push_cursor_cmd(&mut self, cmd_type: u32, resource_id: u32, with_response: bool) {
            let mut cmd = virtio_gpu_update_cursor::default();
            cmd.hdr.type_ = cmd_type.into();
            cmd.resource_id = resource_id.into();
            self.push_cmd(cmd, with_response);
        }

        /// Makes `cmd` available and kicks the queue. The command has no response buffer unless
        /// `with_response` is set.
        fn push_cmd<T: IntoBytes + Immutable>(&mut self, cmd: T, with_response: bool) {
            // The response buffer starts `RESPONSE_OFFSET` bytes into the command's slot.
            assert!(std::mem::size_of::<T>() as u64 <= RESPONSE_OFFSET);
            let index = self.next_avail;
            let head = (index % MAX_INFLIGHT) * 2;
            let cmd_addr = self.slot_addr(index);
            let resp_addr = cmd_addr + RESPONSE_OFFSET;
            self.mem
                .write_obj_at_addr(cmd, GuestAddress(cmd_addr))
                .unwrap();
            self.mem
                .write_obj_at_addr(virtio_gpu_ctrl_hdr::default(), GuestAddress(resp_addr))
                .unwrap();

            let descs = [
                Desc {
                    addr: Le64::from(cmd_addr),
                    len: Le32::from(std::mem::size_of::<T>() as u32),
                    flags: Le16::from(if with_response { VIRTQ_DESC_F_NEXT } else { 0 }),
                    next: Le16::from(head + 1),
                },
                Desc {
                    addr: Le64::from(resp_addr),
                    len: Le32::from(std::mem::size_of::<virtio_gpu_ctrl_hdr>() as u32),
                    flags: Le16::from(VIRTQ_DESC_F_WRITE),
                    next: Le16::from(0),
                },
            ];
            let desc_addr = self.base + u64::from(head) * std::mem::size_of::<Desc>() as u64;
            self.mem
                .write_obj_at_addr(descs, GuestAddress(desc_addr))
                .unwrap();

            let avail_entry = self.base + AVAIL_OFFSET + 4 + u64::from(index % QUEUE_SIZE) * 2;
            self.mem
                .write_obj_at_addr(Le16::from(head), GuestAddress(avail_entry))
                .unwrap();
            self.next_avail = index.wrapping_add(1);
            self.mem
                .write_obj_at_addr(
                    Le16::from(self.next_avail),
                    GuestAddress(self.base + AVAIL_OFFSET + 2),
                )
                .unwrap();
            self.kick_evt.signal().unwrap();
        }

        fn used_idx(&self) -> u16 {
            self.mem
                .read_obj_from_addr::<Le16>(GuestAddress(self.base + USED_OFFSET + 2))
                .unwrap()
                .to_native()
        }

        fn response_type(&self, index: u16) -> u32 {
            let resp_addr = self.slot_addr(index) + RESPONSE_OFFSET;
            self.mem
                .read_obj_from_addr::<virtio_gpu_ctrl_hdr>(GuestAddress(resp_addr))
                .unwrap()
                .type_
                .to_native()
        }
    }

    /// Creates a backend with a 2D frontend on a stub display, and the driver side of its
    /// control and cursor queues.
    fn setup() -> (GpuBackend, GuestMemory, [Queue; 2], TestQueue) {
        let (exit_evt_wrtube, _) = Tube::directional_pair().unwrap();
        let (gpu_control_tube, _) = Tube::pair().unwrap();
        let gpu = Gpu::new(
            exit_evt_wrtube,
            gpu_control_tube,
            Vec::new(),
            vec![DisplayBackend::Stub],
            &GpuParameters::default(),
            None,
            Vec::new(),
            0,
            &BTreeMap::new(),
            None,
        );
        let (platform_worker_tx, platform_worker_rx) = futures::channel::mpsc::unbounded();
        let backend = GpuBackend {
            ex: Executor::new().unwrap(),
            gpu: Rc::new(RefCell::new(gpu)),
            resource_bridges: Default::default(),
            state: None,
            fence_state: Default::default(),
            queue_workers: Default::default(),
            platform_worker_tx,
            platform_worker_rx,
            shmem_mapper: Arc::new(Mutex::new(None)),
            gpu_control_state: Default::default(),
        };
        let mem = GuestMemory::new(&[(GuestAddress(0), 2 * REGION_SIZE)]).unwrap();
        let (_, ctrl_queue) = TestQueue::new(&mem, 0);
        let (cursor, cursor_queue) = TestQueue::new(&mem, REGION_SIZE);
        (backend, mem, [ctrl_queue, cursor_queue], cursor)
    }

    fn run_workers(backend: &GpuBackend, duration: Duration) {
        backend
            .ex
            .run_until(TimerAsync::sleep(&backend.ex, duration))
            .unwrap()
            .unwrap();
    }

    /// Runs the workers until all commands pushed to `cursor` are used.
    fn run_until_used(backend: &GpuBackend, cursor: &TestQueue) {
        for _ in 0..200 {
            if cursor.used_idx() == cursor.next_avail {
                return;
            }
            run_workers(backend, Duration::from_millis(5));
        }
        panic!(
            "{} of {} commands used",
            cursor.used_idx(),
            cursor.next_avail
        );
    }

    /// Checks that a cursor command is left in the queue while there is no frontend.
    fn assert_cursor_cmd_pending(backend: &GpuBackend, cursor: &mut TestQueue) {
        let index = cursor.next_avail;
        cursor.push_cursor_cmd(VIRTIO_GPU_CMD_MOVE_CURSOR, 0, true);
        run_workers(backend, Duration::from_millis(50));
        assert_eq!(cursor.used_idx(), index);
        assert_eq!(cursor.response_type(index), 0);
    }

    #[test]
    fn cursor_queue_processes_commands() {
        let (mut backend, mem, [ctrl_queue, cursor_queue], mut cursor) = setup();
        backend.start_queue(0, ctrl_queue, mem.clone()).unwrap();
        backend.start_queue(1, cursor_queue, mem).unwrap();

        // Send more commands than the queue size, so that descriptors must be recycled.
        for _ in 0..3 {
            for i in 0..MAX_INFLIGHT {
                let cmd_type = if i % 2 == 0 {
                    VIRTIO_GPU_CMD_UPDATE_CURSOR
                } else {
                    VIRTIO_GPU_CMD_MOVE_CURSOR
                };
                cursor.push_cursor_cmd(cmd_type, 0, false);
            }
            run_until_used(&backend, &cursor);
        }

        // The device validates the commands.
        let index = cursor.next_avail;
        cursor.push_cursor_cmd(VIRTIO_GPU_CMD_UPDATE_CURSOR, 99, true);
        run_until_used(&backend, &cursor);
        assert_eq!(
            cursor.response_type(index),
            VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID
        );
    }

    #[test]
    fn cursor_queue_waits_for_ctrl_queue() {
        let (mut backend, mem, [ctrl_queue, cursor_queue], mut cursor) = setup();
        backend.start_queue(1, cursor_queue, mem.clone()).unwrap();
        assert!(backend.queue_workers[1].as_ref().unwrap().task.is_none());

        // Pending commands are processed once the control queue starts, without another kick.
        assert_cursor_cmd_pending(&backend, &mut cursor);
        backend.start_queue(0, ctrl_queue, mem.clone()).unwrap();
        assert!(backend.queue_workers[1].as_ref().unwrap().task.is_some());
        run_until_used(&backend, &cursor);
        assert_eq!(cursor.response_type(0), VIRTIO_GPU_RESP_OK_NODATA);

        // Stopping the control queue parks the cursor queue; restarting it resumes processing.
        let ctrl_queue = backend.stop_queue(0).unwrap();
        assert!(backend.state.is_none());
        assert!(backend.queue_workers[1].as_ref().unwrap().task.is_none());
        assert_cursor_cmd_pending(&backend, &mut cursor);
        backend.start_queue(0, ctrl_queue, mem).unwrap();
        assert!(backend.queue_workers[1].as_ref().unwrap().task.is_some());
        run_until_used(&backend, &cursor);
        assert_eq!(cursor.response_type(1), VIRTIO_GPU_RESP_OK_NODATA);

        // Stopping the control queue keeps the cursor queue parked until stop_queue(1) recovers
        // it.
        backend.stop_queue(0).unwrap();
        assert!(backend.state.is_none());
        assert!(backend.queue_workers[1].as_ref().unwrap().task.is_none());
        backend.stop_queue(1).unwrap();
        assert!(backend.queue_workers.iter().all(Option::is_none));
    }

    #[test]
    fn stop_parked_cursor_queue() {
        let (mut backend, mem, [_, cursor_queue], mut cursor) = setup();
        backend.start_queue(1, cursor_queue, mem).unwrap();
        assert!(backend.queue_workers[1].as_ref().unwrap().task.is_none());
        assert_cursor_cmd_pending(&backend, &mut cursor);

        backend.stop_queue(1).unwrap();
        assert!(backend.state.is_none());
        assert!(backend.queue_workers.iter().all(Option::is_none));
    }

    #[test]
    fn stop_queues_in_any_order() {
        // Recovering a queue panics if a worker or the frontend still holds it. `None` stops both
        // queues with reset().
        for stop_order in [Some([0, 1]), Some([1, 0]), None] {
            let (mut backend, mem, queues, mut cursor) = setup();
            for (idx, queue) in queues.into_iter().enumerate() {
                backend.start_queue(idx, queue, mem.clone()).unwrap();
            }
            cursor.push_cursor_cmd(VIRTIO_GPU_CMD_MOVE_CURSOR, 0, false);
            run_until_used(&backend, &cursor);

            match stop_order {
                Some(order) => {
                    for idx in order {
                        backend.stop_queue(idx).unwrap();
                    }
                }
                None => backend.reset(),
            }
            assert!(backend.state.is_none());
            assert!(backend.queue_workers.iter().all(Option::is_none));
        }
    }

    #[test]
    fn stop_queue_resets_fence_state() {
        let (mut backend, mem, [ctrl_queue, _], _) = setup();
        // `setup()` only returns the driver side of the cursor queue.
        let mut ctrl = TestQueue {
            mem: mem.clone(),
            base: 0,
            kick_evt: ctrl_queue.event().try_clone().unwrap(),
            next_avail: 0,
        };
        // A fenced command that disables scanout 0.
        let fenced_cmd = |fence_id: u64| virtio_gpu_set_scanout {
            hdr: virtio_gpu_ctrl_hdr {
                type_: VIRTIO_GPU_CMD_SET_SCANOUT.into(),
                flags: VIRTIO_GPU_FLAG_FENCE.into(),
                fence_id: fence_id.into(),
                ..Default::default()
            },
            ..Default::default()
        };

        backend.start_queue(0, ctrl_queue, mem.clone()).unwrap();
        ctrl.push_cmd(fenced_cmd(50), true);
        run_until_used(&backend, &ctrl);
        assert_eq!(ctrl.response_type(0), VIRTIO_GPU_RESP_OK_NODATA);
        assert!(!backend.fence_state.lock().is_empty());

        // Fence state must not outlive the frontend it was recorded for.
        let ctrl_queue = backend.stop_queue(0).unwrap();
        assert!(backend.fence_state.lock().is_empty());

        backend.start_queue(0, ctrl_queue, mem).unwrap();
        ctrl.push_cmd(fenced_cmd(1), true);
        run_until_used(&backend, &ctrl);
        assert_eq!(ctrl.response_type(1), VIRTIO_GPU_RESP_OK_NODATA);
        assert!(!backend.fence_state.lock().is_empty());

        backend.reset();
        assert!(backend.fence_state.lock().is_empty());
    }
}
