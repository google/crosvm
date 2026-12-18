// Copyright 2018 The ChromiumOS Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

mod edid;
mod parameters;
pub(crate) mod protocol;
mod snapshot;
mod virtio_gpu;

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::Read;
use std::mem::size_of;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::mpsc;
use std::sync::Arc;
use std::time::Duration;

use ::snapshot::AnySnapshot;
use anyhow::anyhow;
use anyhow::Context;
use base::custom_serde::deserialize_map_from_kv_vec;
use base::custom_serde::serialize_map_as_kv_vec;
use base::debug;
use base::error;
use base::info;
#[cfg(any(target_os = "android", target_os = "linux"))]
use base::linux::move_task_to_cgroup;
use base::warn;
use base::AsRawDescriptor;
use base::Event;
use base::EventToken;
use base::RawDescriptor;
use base::ReadNotifier;
#[cfg(windows)]
use base::RecvTube;
use base::Result;
use base::SafeDescriptor;
use base::SendTube;
use base::Tube;
use base::TubeError;
use base::VmEventType;
use base::WaitContext;
use base::WorkerThread;
use data_model::*;
pub use gpu_display::EventDevice;
use gpu_display::*;
pub use parameters::AudioDeviceMode;
pub use parameters::GpuParameters;
use rutabaga_gfx::*;
use serde::Deserialize;
use serde::Serialize;
use sync::Mutex;
pub use vm_control::gpu::DisplayMode as GpuDisplayMode;
pub use vm_control::gpu::DisplayParameters as GpuDisplayParameters;
use vm_control::gpu::GpuControlCommand;
use vm_control::gpu::GpuControlResult;
pub use vm_control::gpu::MouseMode as GpuMouseMode;
pub use vm_control::gpu::DEFAULT_DISPLAY_HEIGHT;
pub use vm_control::gpu::DEFAULT_DISPLAY_WIDTH;
pub use vm_control::gpu::DEFAULT_REFRESH_RATE;
#[cfg(windows)]
use vm_control::ModifyWaitContext;
use vm_memory::GuestAddress;
use vm_memory::GuestMemory;
use zerocopy::IntoBytes;

pub use self::protocol::virtio_gpu_config;
pub use self::protocol::VIRTIO_GPU_F_CONTEXT_INIT;
pub use self::protocol::VIRTIO_GPU_F_CREATE_GUEST_HANDLE;
pub use self::protocol::VIRTIO_GPU_F_EDID;
pub use self::protocol::VIRTIO_GPU_F_RESOURCE_BLOB;
pub use self::protocol::VIRTIO_GPU_F_RESOURCE_UUID;
pub use self::protocol::VIRTIO_GPU_F_VIRGL;
pub use self::protocol::VIRTIO_GPU_MAX_SCANOUTS;
pub use self::protocol::VIRTIO_GPU_SHM_ID_HOST_VISIBLE;
use self::protocol::*;
use self::virtio_gpu::to_rutabaga_descriptor;
use self::virtio_gpu::DisplayEvent;
pub use self::virtio_gpu::ProcessDisplayResult;
use self::virtio_gpu::VirtioGpu;
use self::virtio_gpu::VirtioGpuSnapshot;
use super::copy_config;
use super::resource_bridge::ResourceRequest;
use super::resource_bridge::ResourceResponse;
use super::DescriptorChain;
use super::DeviceType;
use super::Interrupt;
use super::Queue;
use super::Reader;
use super::SharedMemoryMapper;
use super::SharedMemoryPrepareType;
use super::SharedMemoryRegion;
use super::VirtioDevice;
use super::Writer;
use crate::PciAddress;

// First queue is for virtio gpu commands. Second queue is for cursor commands, which we expect
// there to be fewer of.
const QUEUE_SIZES: &[u16] = &[512, 16];
// Bound per-bridge draining during guest reset so a busy or unresponsive peer cannot stall reset.
const RESOURCE_BRIDGE_RESET_DRAIN_LIMIT: usize = 64;
const RESOURCE_BRIDGE_RESET_SEND_TIMEOUT: Duration = Duration::from_millis(10);

#[derive(Copy, Clone, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum GpuMode {
    #[default]
    #[serde(rename = "2d", alias = "2D")]
    Mode2D,
    #[serde(rename = "virglrenderer", alias = "3d", alias = "3D")]
    ModeVirglRenderer,
    #[serde(rename = "gfxstream")]
    ModeGfxstream,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GpuWsi {
    #[serde(alias = "vk")]
    Vulkan,
}

#[derive(Copy, Clone, Debug, Serialize, Deserialize)]
pub struct VirtioScanoutBlobData {
    pub width: u32,
    pub height: u32,
    pub drm_format: u32,
    pub strides: [u32; 4],
    pub offsets: [u32; 4],
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
enum VirtioGpuRing {
    Global,
    ContextSpecific { ctx_id: u32, ring_idx: u8 },
}

struct FenceDescriptor {
    ring: VirtioGpuRing,
    fence_id: u64,
    desc_chain: DescriptorChain,
    len: u32,
}

#[derive(Default)]
pub struct FenceState {
    descs: Vec<FenceDescriptor>,
    completed_fences: BTreeMap<VirtioGpuRing, u64>,
    // Highest non-zero fence ID submitted per ring (cleared on reset, seeded from
    // `completed_fences` on restore), used by the fence completion handler to drop stale async
    // completions from before a reset.
    max_fence_ids: BTreeMap<VirtioGpuRing, u64>,
}

#[derive(Serialize, Deserialize)]
struct FenceStateSnapshot {
    // Customize serialization to avoid errors when trying to use objects as keys in JSON
    // dictionaries.
    #[serde(
        serialize_with = "serialize_map_as_kv_vec",
        deserialize_with = "deserialize_map_from_kv_vec"
    )]
    completed_fences: BTreeMap<VirtioGpuRing, u64>,
}

impl FenceState {
    pub(crate) fn reset(&mut self) {
        self.descs.clear();
        self.completed_fences.clear();
        self.max_fence_ids.clear();
    }

    #[cfg(all(test, any(target_os = "android", target_os = "linux")))]
    pub(crate) fn is_empty(&self) -> bool {
        self.descs.is_empty() && self.completed_fences.is_empty() && self.max_fence_ids.is_empty()
    }

    fn snapshot(&self) -> FenceStateSnapshot {
        assert!(self.descs.is_empty(), "can't snapshot with pending fences");
        FenceStateSnapshot {
            completed_fences: self.completed_fences.clone(),
        }
    }

    fn restore(&mut self, snapshot: FenceStateSnapshot) {
        assert!(self.descs.is_empty(), "can't restore activated device");
        self.completed_fences = snapshot.completed_fences;
        self.max_fence_ids = self
            .completed_fences
            .iter()
            .filter(|(_, &id)| id > 0)
            .map(|(ring, &id)| (ring.clone(), id))
            .collect();
    }
}

pub trait QueueReader {
    fn pop(&self) -> Option<DescriptorChain>;
    fn add_used(&self, desc_chain: DescriptorChain, len: u32);
    fn signal_used(&self);
}

struct LocalQueueReader {
    queue: RefCell<Queue>,
}

impl LocalQueueReader {
    fn new(queue: Queue) -> Self {
        Self {
            queue: RefCell::new(queue),
        }
    }
}

impl QueueReader for LocalQueueReader {
    fn pop(&self) -> Option<DescriptorChain> {
        self.queue.borrow_mut().pop()
    }

    fn add_used(&self, desc_chain: DescriptorChain, len: u32) {
        self.queue
            .borrow_mut()
            .add_used_with_bytes_written(desc_chain, len);
    }

    fn signal_used(&self) {
        self.queue.borrow_mut().trigger_interrupt();
    }
}

#[derive(Clone)]
struct SharedQueueReader {
    queue: Arc<Mutex<Queue>>,
}

impl SharedQueueReader {
    fn new(queue: Queue) -> Self {
        Self {
            queue: Arc::new(Mutex::new(queue)),
        }
    }
}

impl QueueReader for SharedQueueReader {
    fn pop(&self) -> Option<DescriptorChain> {
        self.queue.lock().pop()
    }

    fn add_used(&self, desc_chain: DescriptorChain, len: u32) {
        self.queue
            .lock()
            .add_used_with_bytes_written(desc_chain, len);
    }

    fn signal_used(&self) {
        self.queue.lock().trigger_interrupt();
    }
}

/// Returns the DRM format of a virtio-gpu format used by `SET_SCANOUT_BLOB`.
///
/// virtio-gpu formats name the channels in memory byte order, DRM formats from the most
/// significant byte of a little-endian word, so the channel order is reversed.
fn drm_format_from_virtio_gpu_format(virtio_gpu_format: u32) -> Option<DrmFormat> {
    let drm_format = match virtio_gpu_format {
        // DRM_FORMAT_XRGB8888
        VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM => DrmFormat::new(b'X', b'R', b'2', b'4'),
        // DRM_FORMAT_ARGB8888
        VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM => DrmFormat::new(b'A', b'R', b'2', b'4'),
        // DRM_FORMAT_BGRX8888
        VIRTIO_GPU_FORMAT_X8R8G8B8_UNORM => DrmFormat::new(b'B', b'X', b'2', b'4'),
        // DRM_FORMAT_BGRA8888
        VIRTIO_GPU_FORMAT_A8R8G8B8_UNORM => DrmFormat::new(b'B', b'A', b'2', b'4'),
        // DRM_FORMAT_XBGR8888
        VIRTIO_GPU_FORMAT_R8G8B8X8_UNORM => DrmFormat::new(b'X', b'B', b'2', b'4'),
        // DRM_FORMAT_ABGR8888
        VIRTIO_GPU_FORMAT_R8G8B8A8_UNORM => DrmFormat::new(b'A', b'B', b'2', b'4'),
        // DRM_FORMAT_RGBX8888
        VIRTIO_GPU_FORMAT_X8B8G8R8_UNORM => DrmFormat::new(b'R', b'X', b'2', b'4'),
        // DRM_FORMAT_RGBA8888
        VIRTIO_GPU_FORMAT_A8B8G8R8_UNORM => DrmFormat::new(b'R', b'A', b'2', b'4'),
        _ => return None,
    };
    Some(drm_format)
}

/// Initializes the virtio_gpu state tracker.
fn build(
    display_backends: &[DisplayBackend],
    display_params: Vec<GpuDisplayParameters>,
    display_event: Arc<DisplayEvent>,
    rutabaga: Rutabaga,
    mapper: Arc<Mutex<Option<Box<dyn SharedMemoryMapper>>>>,
    external_blob: bool,
    fixed_blob_mapping: bool,
    #[cfg(windows)] wndproc_thread: &mut Option<WindowProcedureThread>,
    udmabuf: bool,
    #[cfg(windows)] gpu_display_wait_descriptor_ctrl_wr: SendTube,
    snapshot_scratch_directory: Option<PathBuf>,
) -> Option<VirtioGpu> {
    let mut display_opt = None;
    for display_backend in display_backends {
        match display_backend.build(
            #[cfg(windows)]
            wndproc_thread,
            #[cfg(windows)]
            gpu_display_wait_descriptor_ctrl_wr
                .try_clone()
                .expect("failed to clone wait context ctrl channel"),
        ) {
            Ok(c) => {
                display_opt = Some(c);
                break;
            }
            Err(e) => error!("failed to open display: {}", e),
        };
    }

    let display = match display_opt {
        Some(d) => d,
        None => {
            error!("failed to open any displays");
            return None;
        }
    };

    VirtioGpu::new(
        display,
        display_params,
        display_event,
        rutabaga,
        mapper,
        external_blob,
        fixed_blob_mapping,
        udmabuf,
        snapshot_scratch_directory,
    )
}

/// Resources used by the fence handler.
pub struct FenceHandlerActivationResources<Q>
where
    Q: QueueReader + Send + Clone + 'static,
{
    pub mem: GuestMemory,
    pub ctrl_queue: Q,
}

/// Create a handler that writes into the completed fence queue
pub fn create_fence_handler<Q>(
    fence_handler_resources: Arc<Mutex<Option<FenceHandlerActivationResources<Q>>>>,
    fence_state: Arc<Mutex<FenceState>>,
) -> RutabagaFenceHandler
where
    Q: QueueReader + Send + Clone + 'static,
{
    RutabagaFenceHandler::new(move |completed_fence: RutabagaFence| {
        let mut signal = false;

        if let Some(ref fence_handler_resources) = *fence_handler_resources.lock() {
            // Limits the lifetime of `fence_state`:
            {
                let ring = match completed_fence.flags & VIRTIO_GPU_FLAG_INFO_RING_IDX {
                    0 => VirtioGpuRing::Global,
                    _ => VirtioGpuRing::ContextSpecific {
                        ctx_id: completed_fence.ctx_id,
                        ring_idx: completed_fence.ring_idx,
                    },
                };

                let mut fence_state = fence_state.lock();
                if completed_fence.fence_id
                    > fence_state.max_fence_ids.get(&ring).copied().unwrap_or(0)
                {
                    return;
                }
                // TODO(dverkamp): use `drain_filter()` when it is stabilized
                let mut i = 0;
                while i < fence_state.descs.len() {
                    if fence_state.descs[i].ring == ring
                        && fence_state.descs[i].fence_id <= completed_fence.fence_id
                    {
                        let completed_desc = fence_state.descs.remove(i);
                        fence_handler_resources
                            .ctrl_queue
                            .add_used(completed_desc.desc_chain, completed_desc.len);
                        signal = true;
                    } else {
                        i += 1;
                    }
                }

                // Update the last completed fence for this context without rolling back the
                // high-water mark if an older completion arrives late. Missing entries default
                // to 0, so zero fence IDs do not need to be stored.
                if completed_fence.fence_id > 0 {
                    fence_state
                        .completed_fences
                        .entry(ring)
                        .and_modify(|id| *id = (*id).max(completed_fence.fence_id))
                        .or_insert(completed_fence.fence_id);
                }
            }

            if signal {
                fence_handler_resources.ctrl_queue.signal_used();
            }
        }
    })
}

pub struct ReturnDescriptor {
    pub desc_chain: DescriptorChain,
    pub len: u32,
}

pub struct Frontend {
    fence_state: Arc<Mutex<FenceState>>,
    virtio_gpu: VirtioGpu,
}

impl Frontend {
    fn new(virtio_gpu: VirtioGpu, fence_state: Arc<Mutex<FenceState>>) -> Frontend {
        Frontend {
            fence_state,
            virtio_gpu,
        }
    }

    /// Returns the internal connection to the compositor and its associated state.
    pub fn display(&mut self) -> &Rc<RefCell<GpuDisplay>> {
        self.virtio_gpu.display()
    }

    /// Processes the internal `display` events and returns `true` if any display was closed.
    pub fn process_display(&mut self) -> ProcessDisplayResult {
        self.virtio_gpu.process_display()
    }

    /// Processes incoming requests on `resource_bridge`.
    pub fn process_resource_bridge(&mut self, resource_bridge: &Tube) -> anyhow::Result<()> {
        let response = match resource_bridge.recv() {
            Ok(ResourceRequest::GetBuffer { id }) => self.virtio_gpu.export_resource(id),
            Ok(ResourceRequest::GetFence { seqno }) => self.virtio_gpu.export_fence(seqno),
            Err(e) => return Err(e).context("Error receiving resource bridge request"),
        };

        resource_bridge
            .send(&response)
            .context("Error sending resource bridge response")?;

        Ok(())
    }

    /// Processes the GPU control command and returns the result with a bool indicating if the
    /// GPU device's config needs to be updated.
    pub fn process_gpu_control_command(&mut self, cmd: GpuControlCommand) -> GpuControlResult {
        self.virtio_gpu.process_gpu_control_command(cmd)
    }

    fn process_gpu_command(
        &mut self,
        mem: &GuestMemory,
        cmd: GpuCommand,
        reader: &mut Reader,
    ) -> VirtioGpuResult {
        self.virtio_gpu.force_ctx_0();

        match cmd {
            GpuCommand::GetDisplayInfo(_) => Ok(GpuResponse::OkDisplayInfo(
                self.virtio_gpu.display_info().to_vec(),
            )),
            GpuCommand::ResourceCreate2d(info) => {
                let resource_id = info.resource_id.to_native();

                let resource_create_3d = ResourceCreate3D {
                    target: RUTABAGA_PIPE_TEXTURE_2D,
                    format: info.format.to_native(),
                    bind: RUTABAGA_PIPE_BIND_RENDER_TARGET,
                    width: info.width.to_native(),
                    height: info.height.to_native(),
                    depth: 1,
                    array_size: 1,
                    last_level: 0,
                    nr_samples: 0,
                    flags: 0,
                };

                self.virtio_gpu
                    .resource_create_3d(resource_id, resource_create_3d)
            }
            GpuCommand::ResourceUnref(info) => {
                self.virtio_gpu.unref_resource(info.resource_id.to_native())
            }
            GpuCommand::SetScanout(info) => self.virtio_gpu.set_scanout(
                info.r,
                info.scanout_id.to_native(),
                info.resource_id.to_native(),
                None,
            ),
            GpuCommand::ResourceFlush(info) => {
                self.virtio_gpu.flush_resource(info.resource_id.to_native())
            }
            GpuCommand::TransferToHost2d(info) => {
                let resource_id = info.resource_id.to_native();
                let transfer = Transfer3D::new_2d(
                    info.r.x.to_native(),
                    info.r.y.to_native(),
                    info.r.width.to_native(),
                    info.r.height.to_native(),
                    info.offset.to_native(),
                );
                self.virtio_gpu.transfer_write(0, resource_id, transfer)
            }
            GpuCommand::ResourceAttachBacking(info) => {
                let available_bytes = reader.available_bytes();
                let entry_count = info.nr_entries.to_native() as usize;
                let max_entries = available_bytes / size_of::<virtio_gpu_mem_entry>();
                if available_bytes != 0 && entry_count <= max_entries {
                    let mut vecs = Vec::with_capacity(entry_count);
                    for _ in 0..entry_count {
                        match reader.read_obj::<virtio_gpu_mem_entry>() {
                            Ok(entry) => {
                                let addr = GuestAddress(entry.addr.to_native());
                                let len = entry.length.to_native() as usize;
                                vecs.push((addr, len))
                            }
                            Err(_) => return Err(GpuResponse::ErrUnspec),
                        }
                    }
                    self.virtio_gpu
                        .attach_backing(info.resource_id.to_native(), mem, vecs)
                } else {
                    error!("missing data for command {:?}", cmd);
                    Err(GpuResponse::ErrUnspec)
                }
            }
            GpuCommand::ResourceDetachBacking(info) => {
                self.virtio_gpu.detach_backing(info.resource_id.to_native())
            }
            GpuCommand::UpdateCursor(info) => self.virtio_gpu.update_cursor(
                info.resource_id.to_native(),
                info.pos.scanout_id.to_native(),
                info.pos.x.into(),
                info.pos.y.into(),
            ),
            GpuCommand::MoveCursor(info) => self.virtio_gpu.move_cursor(
                info.pos.scanout_id.to_native(),
                info.pos.x.into(),
                info.pos.y.into(),
            ),
            GpuCommand::ResourceAssignUuid(info) => {
                let resource_id = info.resource_id.to_native();
                self.virtio_gpu.resource_assign_uuid(resource_id)
            }
            GpuCommand::GetCapsetInfo(info) => self
                .virtio_gpu
                .get_capset_info(info.capset_index.to_native()),
            GpuCommand::GetCapset(info) => self
                .virtio_gpu
                .get_capset(info.capset_id.to_native(), info.capset_version.to_native()),
            GpuCommand::CtxCreate(info) => {
                let context_name: Option<String> = String::from_utf8(info.debug_name.to_vec()).ok();
                self.virtio_gpu.create_context(
                    info.hdr.ctx_id.to_native(),
                    info.context_init.to_native(),
                    context_name.as_deref(),
                )
            }
            GpuCommand::CtxDestroy(info) => {
                self.virtio_gpu.destroy_context(info.hdr.ctx_id.to_native())
            }
            GpuCommand::CtxAttachResource(info) => self
                .virtio_gpu
                .context_attach_resource(info.hdr.ctx_id.to_native(), info.resource_id.to_native()),
            GpuCommand::CtxDetachResource(info) => self
                .virtio_gpu
                .context_detach_resource(info.hdr.ctx_id.to_native(), info.resource_id.to_native()),
            GpuCommand::ResourceCreate3d(info) => {
                let resource_id = info.resource_id.to_native();
                let resource_create_3d = ResourceCreate3D {
                    target: info.target.to_native(),
                    format: info.format.to_native(),
                    bind: info.bind.to_native(),
                    width: info.width.to_native(),
                    height: info.height.to_native(),
                    depth: info.depth.to_native(),
                    array_size: info.array_size.to_native(),
                    last_level: info.last_level.to_native(),
                    nr_samples: info.nr_samples.to_native(),
                    flags: info.flags.to_native(),
                };

                self.virtio_gpu
                    .resource_create_3d(resource_id, resource_create_3d)
            }
            GpuCommand::TransferToHost3d(info) => {
                let ctx_id = info.hdr.ctx_id.to_native();
                let resource_id = info.resource_id.to_native();

                let transfer = Transfer3D {
                    x: info.box_.x.to_native(),
                    y: info.box_.y.to_native(),
                    z: info.box_.z.to_native(),
                    w: info.box_.w.to_native(),
                    h: info.box_.h.to_native(),
                    d: info.box_.d.to_native(),
                    level: info.level.to_native(),
                    stride: info.stride.to_native(),
                    layer_stride: info.layer_stride.to_native(),
                    offset: info.offset.to_native(),
                };

                self.virtio_gpu
                    .transfer_write(ctx_id, resource_id, transfer)
            }
            GpuCommand::TransferFromHost3d(info) => {
                let ctx_id = info.hdr.ctx_id.to_native();
                let resource_id = info.resource_id.to_native();

                let transfer = Transfer3D {
                    x: info.box_.x.to_native(),
                    y: info.box_.y.to_native(),
                    z: info.box_.z.to_native(),
                    w: info.box_.w.to_native(),
                    h: info.box_.h.to_native(),
                    d: info.box_.d.to_native(),
                    level: info.level.to_native(),
                    stride: info.stride.to_native(),
                    layer_stride: info.layer_stride.to_native(),
                    offset: info.offset.to_native(),
                };

                self.virtio_gpu
                    .transfer_read(ctx_id, resource_id, transfer, None)
            }
            GpuCommand::CmdSubmit3d(info) => {
                let cmd_size = info.size.to_native() as usize;
                if cmd_size > reader.available_bytes() {
                    return Err(GpuResponse::ErrInvalidParameter);
                }
                if cmd_size != 0 {
                    let mut cmd_buf = vec![0; cmd_size];
                    let ctx_id = info.hdr.ctx_id.to_native();

                    if reader.read_exact(&mut cmd_buf[..]).is_ok() {
                        self.virtio_gpu
                            .submit_command(ctx_id, &mut cmd_buf[..], &[])
                    } else {
                        Err(GpuResponse::ErrInvalidParameter)
                    }
                } else {
                    // Silently accept empty command buffers to allow for
                    // benchmarking.
                    Ok(GpuResponse::OkNoData)
                }
            }
            GpuCommand::ResourceCreateBlob(info) => {
                let resource_id = info.resource_id.to_native();
                let ctx_id = info.hdr.ctx_id.to_native();

                let resource_create_blob = ResourceCreateBlob {
                    blob_mem: info.blob_mem.to_native(),
                    blob_flags: info.blob_flags.to_native(),
                    blob_id: info.blob_id.to_native(),
                    size: info.size.to_native(),
                };

                let entry_count = info.nr_entries.to_native() as usize;
                let max_entries = reader.available_bytes() / size_of::<virtio_gpu_mem_entry>();
                if entry_count > max_entries {
                    return Err(GpuResponse::ErrUnspec);
                }

                let mut vecs = Vec::with_capacity(entry_count);
                for _ in 0..entry_count {
                    match reader.read_obj::<virtio_gpu_mem_entry>() {
                        Ok(entry) => {
                            let addr = GuestAddress(entry.addr.to_native());
                            let len = entry.length.to_native() as usize;
                            vecs.push((addr, len))
                        }
                        Err(_) => return Err(GpuResponse::ErrUnspec),
                    }
                }

                self.virtio_gpu.resource_create_blob(
                    ctx_id,
                    resource_id,
                    resource_create_blob,
                    vecs,
                    mem,
                )
            }
            GpuCommand::SetScanoutBlob(info) => {
                let scanout_id = info.scanout_id.to_native();
                let resource_id = info.resource_id.to_native();
                let virtio_gpu_format = info.format.to_native();
                let width = info.width.to_native();
                let height = info.height.to_native();
                let mut strides: [u32; 4] = [0; 4];
                let mut offsets: [u32; 4] = [0; 4];

                let Some(drm_format) = drm_format_from_virtio_gpu_format(virtio_gpu_format) else {
                    error!("unrecognized virtio-gpu format {}", virtio_gpu_format);
                    return Err(GpuResponse::ErrUnspec);
                };

                for plane_index in 0..PLANE_INFO_MAX_COUNT {
                    offsets[plane_index] = info.offsets[plane_index].to_native();
                    strides[plane_index] = info.strides[plane_index].to_native();
                }

                let scanout = VirtioScanoutBlobData {
                    width,
                    height,
                    drm_format: drm_format.into(),
                    strides,
                    offsets,
                };

                self.virtio_gpu
                    .set_scanout(info.r, scanout_id, resource_id, Some(scanout))
            }
            GpuCommand::ResourceMapBlob(info) => {
                let resource_id = info.resource_id.to_native();
                let offset = info.offset.to_native();
                self.virtio_gpu
                    .resource_map_blob(resource_id, offset)
                    .inspect_err(|e| {
                        // Log the details for triage.
                        error!(
                            "Failed to map blob, resource id {}, offset {}, error: {:#}",
                            resource_id, offset, e
                        );
                    })
                    .map_err(|e| match e.downcast::<GpuResponse>() {
                        Ok(response) => response,
                        Err(e) => {
                            warn!(
                                "No GPU response specified for {:?}, default to ErrUnspec",
                                e
                            );
                            GpuResponse::ErrUnspec
                        }
                    })
            }
            GpuCommand::ResourceUnmapBlob(info) => {
                let resource_id = info.resource_id.to_native();
                self.virtio_gpu.resource_unmap_blob(resource_id)
            }
            GpuCommand::GetEdid(info) => self.virtio_gpu.get_edid(info.scanout.to_native()),
        }
    }

    /// Processes virtio messages on `queue`.
    pub fn process_queue(&mut self, mem: &GuestMemory, queue: &dyn QueueReader) -> bool {
        let mut signal_used = false;
        while let Some(desc) = queue.pop() {
            if let Some(ret_desc) = self.process_descriptor(mem, desc) {
                queue.add_used(ret_desc.desc_chain, ret_desc.len);
                signal_used = true;
            }
        }

        signal_used
    }

    fn process_descriptor(
        &mut self,
        mem: &GuestMemory,
        mut desc_chain: DescriptorChain,
    ) -> Option<ReturnDescriptor> {
        let reader = &mut desc_chain.reader;
        let writer = &mut desc_chain.writer;
        let mut resp = Err(GpuResponse::ErrUnspec);
        let mut gpu_cmd = None;
        let mut len = 0;
        match GpuCommand::decode(reader) {
            Ok(cmd) => {
                resp = self.process_gpu_command(mem, cmd, reader);
                gpu_cmd = Some(cmd);
            }
            Err(e) => debug!("descriptor decode error: {}", e),
        }

        let mut gpu_response = match resp {
            Ok(gpu_response) => gpu_response,
            Err(gpu_response) => {
                if let Some(gpu_cmd) = gpu_cmd {
                    error!(
                        "error processing gpu command {:?}: {:?}",
                        gpu_cmd, gpu_response
                    );
                }
                gpu_response
            }
        };

        if writer.available_bytes() != 0 {
            let mut fence_id = 0;
            let mut ctx_id = 0;
            let mut flags = 0;
            let mut ring_idx = 0;
            if let Some(cmd) = gpu_cmd {
                let ctrl_hdr = cmd.ctrl_hdr();
                if ctrl_hdr.flags.to_native() & VIRTIO_GPU_FLAG_FENCE != 0 {
                    flags = ctrl_hdr.flags.to_native();
                    fence_id = ctrl_hdr.fence_id.to_native();
                    ctx_id = ctrl_hdr.ctx_id.to_native();
                    ring_idx = ctrl_hdr.ring_idx;

                    // Record the fence ID before `create_fence()` because synchronous backends
                    // invoke `fence_handler` inline during `create_fence()`. Missing entries
                    // default to 0, so zero fence IDs do not need to be stored.
                    if fence_id > 0 {
                        let ring = match flags & VIRTIO_GPU_FLAG_INFO_RING_IDX {
                            0 => VirtioGpuRing::Global,
                            _ => VirtioGpuRing::ContextSpecific { ctx_id, ring_idx },
                        };
                        self.fence_state
                            .lock()
                            .max_fence_ids
                            .entry(ring)
                            .and_modify(|id| *id = (*id).max(fence_id))
                            .or_insert(fence_id);
                    }

                    let fence = RutabagaFence {
                        flags,
                        fence_id,
                        ctx_id,
                        ring_idx,
                    };
                    gpu_response = match self.virtio_gpu.create_fence(fence) {
                        Ok(_) => gpu_response,
                        Err(fence_resp) => {
                            warn!("create_fence {} -> {:?}", fence_id, fence_resp);
                            fence_resp
                        }
                    };
                }
            }

            // Prepare the response now, even if it is going to wait until
            // fence is complete.
            match gpu_response.encode(flags, fence_id, ctx_id, ring_idx, writer) {
                Ok(l) => len = l,
                Err(e) => debug!("ctrl queue response encode error: {}", e),
            }

            if flags & VIRTIO_GPU_FLAG_FENCE != 0 {
                let ring = match flags & VIRTIO_GPU_FLAG_INFO_RING_IDX {
                    0 => VirtioGpuRing::Global,
                    _ => VirtioGpuRing::ContextSpecific { ctx_id, ring_idx },
                };

                // In case the fence is signaled immediately after creation, don't add a return
                // FenceDescriptor.
                let mut fence_state = self.fence_state.lock();
                if fence_id > *fence_state.completed_fences.get(&ring).unwrap_or(&0) {
                    fence_state.descs.push(FenceDescriptor {
                        ring,
                        fence_id,
                        desc_chain,
                        len,
                    });

                    return None;
                }
            }

            // No fence (or already completed fence), respond now.
        }
        Some(ReturnDescriptor { desc_chain, len })
    }

    pub fn event_poll(&self) {
        self.virtio_gpu.event_poll();
    }
}

#[derive(EventToken, PartialEq, Eq, Clone, Copy, Debug)]
enum WorkerToken {
    CtrlQueue,
    CursorQueue,
    Display,
    GpuControl,
    Sleep,
    Kill,
    ResourceBridge {
        index: usize,
    },
    VirtioGpuPoll,
    #[cfg(windows)]
    DisplayDescriptorRequest,
}

struct EventManager<'a> {
    pub wait_ctx: WaitContext<WorkerToken>,
    events: Vec<(&'a dyn AsRawDescriptor, WorkerToken)>,
}

impl<'a> EventManager<'a> {
    pub fn new() -> Result<EventManager<'a>> {
        Ok(EventManager {
            wait_ctx: WaitContext::new()?,
            events: vec![],
        })
    }

    pub fn build_with(
        triggers: &[(&'a dyn AsRawDescriptor, WorkerToken)],
    ) -> Result<EventManager<'a>> {
        let mut manager = EventManager::new()?;
        manager.wait_ctx.add_many(triggers)?;

        for (descriptor, token) in triggers {
            manager.events.push((*descriptor, *token));
        }
        Ok(manager)
    }

    pub fn add(&mut self, descriptor: &'a dyn AsRawDescriptor, token: WorkerToken) -> Result<()> {
        self.wait_ctx.add(descriptor, token)?;
        self.events.push((descriptor, token));
        Ok(())
    }

    pub fn delete(&mut self, token: WorkerToken) {
        self.events.retain(|event| {
            if event.1 == token {
                self.wait_ctx.delete(event.0).ok();
                return false;
            }
            true
        });
    }
}

#[derive(Serialize, Deserialize)]
struct WorkerSnapshot {
    fence_state_snapshot: FenceStateSnapshot,
    virtio_gpu_snapshot: VirtioGpuSnapshot,
}

struct WorkerActivateRequest {
    resources: GpuActivationResources,
}

enum WorkerRequest {
    Activate(WorkerActivateRequest),
    Suspend,
    Reset,
    Snapshot,
    Restore(WorkerSnapshot),
}

enum WorkerResponse {
    Ok,
    Suspend(GpuDeactivationResources),
    Snapshot(WorkerSnapshot),
}

struct GpuActivationResources {
    mem: GuestMemory,
    interrupt: Interrupt,
    ctrl_queue: SharedQueueReader,
    cursor_queue: LocalQueueReader,
}

struct GpuDeactivationResources {
    queues: Option<Vec<Queue>>,
}

struct Worker {
    request_receiver: mpsc::Receiver<WorkerRequest>,
    response_sender: mpsc::Sender<anyhow::Result<WorkerResponse>>,
    exit_evt_wrtube: SendTube,
    gpu_control_tube: Tube,
    resource_bridges: ResourceBridges,
    suspend_evt: Event,
    kill_evt: Event,
    state: Frontend,
    fence_state: Arc<Mutex<FenceState>>,
    fence_handler_resources: Arc<Mutex<Option<FenceHandlerActivationResources<SharedQueueReader>>>>,
    #[cfg(windows)]
    gpu_display_wait_descriptor_ctrl_rd: RecvTube,
    activation_resources: Option<GpuActivationResources>,
}

#[derive(Copy, Clone)]
enum WorkerStopReason {
    Sleep,
    Kill,
}

enum WorkerState {
    Inactive,
    Active,
    Error,
}

fn build_rutabaga(
    gpu_parameters: &GpuParameters,
    display_params: &[GpuDisplayParameters],
    rutabaga_component: RutabagaComponentType,
    rutabaga_paths: Vec<RutabagaPath>,
    rutabaga_server_descriptor: Option<RutabagaDescriptor>,
    fence_handler: RutabagaFenceHandler,
) -> RutabagaResult<Rutabaga> {
    let (display_width, display_height) = display_params[0].get_virtual_display_size();

    // Only allow virglrenderer to fork its own render server when explicitly requested.
    // Caller can enforce its own restrictions (e.g. not allowed when sandboxed) and set the
    // allow flag appropriately.
    let use_render_server =
        rutabaga_server_descriptor.is_some() || gpu_parameters.allow_implicit_render_server_exec;

    let rutabaga_wsi = match gpu_parameters.wsi {
        Some(GpuWsi::Vulkan) => RutabagaWsi::VulkanSwapchain,
        _ => RutabagaWsi::Surfaceless,
    };

    RutabagaBuilder::new(gpu_parameters.capset_mask, fence_handler)
        .set_remote_capset_mask(gpu_parameters.remote_capset_mask)
        .set_default_component(rutabaga_component)
        .set_display_width(display_width)
        .set_display_height(display_height)
        .set_rutabaga_paths(Some(rutabaga_paths))
        .set_use_egl(gpu_parameters.renderer_use_egl)
        .set_use_gles(gpu_parameters.renderer_use_gles)
        .set_use_surfaceless(gpu_parameters.renderer_use_surfaceless)
        .set_use_vulkan(gpu_parameters.use_vulkan.unwrap_or_default())
        .set_wsi(rutabaga_wsi)
        .set_use_external_blob(gpu_parameters.external_blob)
        .set_use_system_blob(gpu_parameters.system_blob)
        .set_use_render_server(use_render_server)
        .set_renderer_features(gpu_parameters.renderer_features.clone())
        .set_server_descriptor(rutabaga_server_descriptor)
        .build()
}

impl Worker {
    fn new(
        gpu_parameters: GpuParameters,
        rutabaga_paths: Vec<RutabagaPath>,
        rutabaga_component: RutabagaComponentType,
        rutabaga_server_descriptor: Option<RutabagaDescriptor>,
        display_backends: Vec<DisplayBackend>,
        display_params: Vec<GpuDisplayParameters>,
        display_event: Arc<DisplayEvent>,
        mapper: Arc<Mutex<Option<Box<dyn SharedMemoryMapper>>>>,
        event_devices: Vec<EventDevice>,
        external_blob: bool,
        fixed_blob_mapping: bool,
        udmabuf: bool,
        request_receiver: mpsc::Receiver<WorkerRequest>,
        response_sender: mpsc::Sender<anyhow::Result<WorkerResponse>>,
        exit_evt_wrtube: SendTube,
        gpu_control_tube: Tube,
        resource_bridges: ResourceBridges,
        suspend_evt: Event,
        kill_evt: Event,
        #[cfg(windows)] mut wndproc_thread: Option<WindowProcedureThread>,
        #[cfg(windows)] gpu_display_wait_descriptor_ctrl_rd: RecvTube,
        #[cfg(windows)] gpu_display_wait_descriptor_ctrl_wr: SendTube,
        snapshot_scratch_directory: Option<PathBuf>,
    ) -> anyhow::Result<Worker> {
        let fence_state = Arc::new(Mutex::new(Default::default()));
        let fence_handler_resources = Arc::new(Mutex::new(None));
        let fence_handler =
            create_fence_handler(fence_handler_resources.clone(), fence_state.clone());

        let rutabaga = build_rutabaga(
            &gpu_parameters,
            &display_params,
            rutabaga_component,
            rutabaga_paths,
            rutabaga_server_descriptor,
            fence_handler,
        )?;

        let mut virtio_gpu = build(
            &display_backends,
            display_params,
            display_event,
            rutabaga,
            mapper,
            external_blob,
            fixed_blob_mapping,
            #[cfg(windows)]
            &mut wndproc_thread,
            udmabuf,
            #[cfg(windows)]
            gpu_display_wait_descriptor_ctrl_wr,
            snapshot_scratch_directory,
        )
        .ok_or_else(|| anyhow!("failed to build virtio gpu"))?;

        for event_device in event_devices {
            virtio_gpu
                .import_event_device(event_device)
                // We lost the `EventDevice`, so fail hard.
                .context("failed to import event device")?;
        }

        Ok(Worker {
            request_receiver,
            response_sender,
            exit_evt_wrtube,
            gpu_control_tube,
            resource_bridges,
            suspend_evt,
            kill_evt,
            state: Frontend::new(virtio_gpu, fence_state.clone()),
            fence_state,
            fence_handler_resources,
            #[cfg(windows)]
            gpu_display_wait_descriptor_ctrl_rd,
            activation_resources: None,
        })
    }

    fn run(&mut self) {
        // This loop effectively only runs while the worker is inactive. Once activated via
        // a `WorkerRequest::Activate`, the worker will remain in `run_until_sleep_or_exit()`
        // until suspended via `kill_evt` or `suspend_evt` being signaled.
        loop {
            let request = match self.request_receiver.recv() {
                Ok(r) => r,
                Err(_) => {
                    info!("virtio gpu worker connection ended, exiting.");
                    return;
                }
            };

            match request {
                WorkerRequest::Activate(request) => {
                    let result = self.on_activate(request);
                    let activated = result.is_ok();
                    self.response_sender
                        .send(result.map(|_| WorkerResponse::Ok))
                        .expect("failed to send gpu worker response for activate");

                    if activated {
                        let stop_reason = self
                            .run_until_sleep_or_exit()
                            .expect("failed to run gpu worker processing");

                        if let WorkerStopReason::Kill = stop_reason {
                            break;
                        }
                    }
                }
                WorkerRequest::Suspend => {
                    let response = self.on_suspend().map(WorkerResponse::Suspend);
                    self.response_sender
                        .send(response)
                        .expect("failed to send gpu worker response for suspend");
                }
                WorkerRequest::Reset => {
                    self.on_reset();
                    self.response_sender
                        .send(Ok(WorkerResponse::Ok))
                        .expect("failed to send gpu worker response for reset");
                }
                WorkerRequest::Snapshot => {
                    let response = self.on_snapshot().map(WorkerResponse::Snapshot);
                    self.response_sender
                        .send(response)
                        .expect("failed to send gpu worker response for snapshot");
                }
                WorkerRequest::Restore(snapshot) => {
                    let response = self.on_restore(snapshot).map(|_| WorkerResponse::Ok);
                    self.response_sender
                        .send(response)
                        .expect("failed to send gpu worker response for restore");
                }
            }
        }
    }

    fn on_activate(&mut self, request: WorkerActivateRequest) -> anyhow::Result<()> {
        self.fence_handler_resources
            .lock()
            .replace(FenceHandlerActivationResources {
                mem: request.resources.mem.clone(),
                ctrl_queue: request.resources.ctrl_queue.clone(),
            });

        if let Err(e) = self
            .state
            .virtio_gpu
            .resume(&request.resources.mem)
            .context("gpu worker failed to activate virtio frontend")
        {
            self.fence_handler_resources.lock().take();
            return Err(e);
        }

        self.activation_resources = Some(request.resources);

        Ok(())
    }

    fn on_suspend(&mut self) -> anyhow::Result<GpuDeactivationResources> {
        self.state
            .virtio_gpu
            .suspend()
            .context("failed to suspend VirtioGpu")?;

        self.fence_handler_resources.lock().take();

        let queues = if let Some(activation_resources) = self.activation_resources.take() {
            Some(vec![
                match Arc::try_unwrap(activation_resources.ctrl_queue.queue) {
                    Ok(x) => x.into_inner(),
                    Err(_) => panic!("too many refs on ctrl_queue"),
                },
                activation_resources.cursor_queue.queue.into_inner(),
            ])
        } else {
            None
        };

        Ok(GpuDeactivationResources { queues })
    }

    fn on_reset(&mut self) {
        // Flush virglrenderer's poll eventfd, check pending queries, and wake vrend-sync.
        // Virglrenderer uses async fence callbacks (and other backends have a no-op
        // `event_poll()`), so this does not synchronously drain all pending completions before
        // `FenceState::reset()`. Late pre-reset completions above `max_fence_ids[ring]` are
        // dropped in the fence handler for both global and context-specific rings, though aliasing
        // within `1..=max_fence_ids[ring]` still requires ctx0/timeline reset in the renderer.
        self.state.event_poll();
        self.fence_state.lock().reset();
        self.state.virtio_gpu.reset();
        self.resource_bridges.reset();
    }

    fn on_snapshot(&mut self) -> anyhow::Result<WorkerSnapshot> {
        Ok(WorkerSnapshot {
            fence_state_snapshot: self.fence_state.lock().snapshot(),
            virtio_gpu_snapshot: self
                .state
                .virtio_gpu
                .snapshot()
                .context("failed to snapshot VirtioGpu")?,
        })
    }

    fn on_restore(&mut self, snapshot: WorkerSnapshot) -> anyhow::Result<()> {
        self.fence_state
            .lock()
            .restore(snapshot.fence_state_snapshot);

        self.state
            .virtio_gpu
            .restore(snapshot.virtio_gpu_snapshot)
            .context("failed to restore VirtioGpu")?;

        Ok(())
    }

    fn run_until_sleep_or_exit(&mut self) -> anyhow::Result<WorkerStopReason> {
        let activation_resources = self
            .activation_resources
            .as_ref()
            .context("virtio gpu worker missing activation resources")?;

        let display_desc =
            SafeDescriptor::try_from(&*self.state.display().borrow() as &dyn AsRawDescriptor)
                .context("failed getting event descriptor for display")?;

        let ctrl_evt = activation_resources
            .ctrl_queue
            .queue
            .lock()
            .event()
            .try_clone()
            .context("failed to clone queue event")?;
        let cursor_evt = activation_resources
            .cursor_queue
            .queue
            .borrow()
            .event()
            .try_clone()
            .context("failed to clone queue event")?;

        let mut event_manager = EventManager::build_with(&[
            (&ctrl_evt, WorkerToken::CtrlQueue),
            (&cursor_evt, WorkerToken::CursorQueue),
            (&display_desc, WorkerToken::Display),
            (
                self.gpu_control_tube.get_read_notifier(),
                WorkerToken::GpuControl,
            ),
            (&self.suspend_evt, WorkerToken::Sleep),
            (&self.kill_evt, WorkerToken::Kill),
            #[cfg(windows)]
            (
                self.gpu_display_wait_descriptor_ctrl_rd.get_read_notifier(),
                WorkerToken::DisplayDescriptorRequest,
            ),
        ])
        .context("failed creating gpu worker WaitContext")?;

        let poll_desc: SafeDescriptor;
        if let Some(desc) = self.state.virtio_gpu.poll_descriptor() {
            poll_desc = desc;
            event_manager
                .add(&poll_desc, WorkerToken::VirtioGpuPoll)
                .context("failed adding poll event to WaitContext")?;
        }

        self.resource_bridges
            .add_to_wait_context(&mut event_manager.wait_ctx);

        // TODO(davidriley): The entire main loop processing is somewhat racey and incorrect with
        // respect to cursor vs control queue processing.  As both currently and originally
        // written, while the control queue is only processed/read from after the the cursor queue
        // is finished, the entire queue will be processed at that time.  The end effect of this
        // racyiness is that control queue descriptors that are issued after cursors descriptors
        // might be handled first instead of the other way around.  In practice, the cursor queue
        // isn't used so this isn't a huge issue.

        loop {
            let events = event_manager
                .wait_ctx
                .wait()
                .context("failed polling for gpu worker events")?;

            let mut signal_used_cursor = false;
            let mut signal_used_ctrl = false;
            let mut ctrl_available = false;
            let mut display_available = false;
            let mut needs_config_interrupt = false;

            // Remove event triggers that have been hung-up to prevent unnecessary worker wake-ups
            // (see b/244486346#comment62 for context).
            for event in events.iter().filter(|e| e.is_hungup) {
                if event.token == WorkerToken::GpuControl {
                    return Ok(WorkerStopReason::Kill);
                }
                error!(
                    "unhandled virtio-gpu worker event hang-up detected: {:?}",
                    event.token
                );
                event_manager.delete(event.token);
            }

            for event in events.iter().filter(|e| e.is_readable) {
                match event.token {
                    WorkerToken::CtrlQueue => {
                        let _ = ctrl_evt.wait();
                        // Set flag that control queue is available to be read, but defer reading
                        // until rest of the events are processed.
                        ctrl_available = true;
                    }
                    WorkerToken::CursorQueue => {
                        let _ = cursor_evt.wait();
                        if self.state.process_queue(
                            &activation_resources.mem,
                            &activation_resources.cursor_queue,
                        ) {
                            signal_used_cursor = true;
                        }
                    }
                    WorkerToken::Display => {
                        // We only need to process_display once-per-wake, regardless of how many
                        // WorkerToken::Display events are received.
                        display_available = true;
                    }
                    #[cfg(windows)]
                    WorkerToken::DisplayDescriptorRequest => {
                        if let Ok(req) = self
                            .gpu_display_wait_descriptor_ctrl_rd
                            .recv::<ModifyWaitContext>()
                        {
                            match req {
                                ModifyWaitContext::Add(desc) => {
                                    if let Err(e) =
                                        event_manager.wait_ctx.add(&desc, WorkerToken::Display)
                                    {
                                        error!(
                                            "failed to add extra descriptor from display \
                                             to GPU worker wait context: {:?}",
                                            e
                                        )
                                    }
                                }
                            }
                        } else {
                            error!("failed to receive ModifyWaitContext request.")
                        }
                    }
                    WorkerToken::GpuControl => {
                        let req = self
                            .gpu_control_tube
                            .recv()
                            .context("failed to recv from gpu control socket")?;
                        let resp = self.state.process_gpu_control_command(req);

                        if let GpuControlResult::DisplaysUpdated = resp {
                            needs_config_interrupt = true;
                        }

                        self.gpu_control_tube
                            .send(&resp)
                            .context("failed to send gpu control socket response")?;
                    }
                    WorkerToken::ResourceBridge { index } => {
                        self.resource_bridges.set_should_process(index);
                    }
                    WorkerToken::VirtioGpuPoll => {
                        self.state.event_poll();
                    }
                    WorkerToken::Sleep => {
                        return Ok(WorkerStopReason::Sleep);
                    }
                    WorkerToken::Kill => {
                        return Ok(WorkerStopReason::Kill);
                    }
                }
            }

            if display_available {
                match self.state.process_display() {
                    ProcessDisplayResult::CloseRequested => {
                        let _ = self.exit_evt_wrtube.send::<VmEventType>(&VmEventType::Exit);
                    }
                    ProcessDisplayResult::Error(_e) => {
                        base::error!("Display processing failed, disabling display event handler.");
                        event_manager.delete(WorkerToken::Display);
                    }
                    ProcessDisplayResult::Success => (),
                };
            }

            if ctrl_available
                && self
                    .state
                    .process_queue(&activation_resources.mem, &activation_resources.ctrl_queue)
            {
                signal_used_ctrl = true;
            }

            // Process the entire control queue before the resource bridge in case a resource is
            // created or destroyed by the control queue. Processing the resource bridge first may
            // lead to a race condition.
            // TODO(davidriley): This is still inherently racey if both the control queue request
            // and the resource bridge request come in at the same time after the control queue is
            // processed above and before the corresponding bridge is processed below.
            self.resource_bridges
                .process_resource_bridges(&mut self.state, &mut event_manager.wait_ctx);

            if signal_used_ctrl {
                activation_resources.ctrl_queue.signal_used();
            }

            if signal_used_cursor {
                activation_resources.cursor_queue.signal_used();
            }

            if needs_config_interrupt {
                activation_resources.interrupt.signal_config_changed();
            }
        }
    }
}

/// Indicates a backend that should be tried for the gpu to use for display.
///
/// Several instances of this enum are used in an ordered list to give the gpu device many backends
/// to use as fallbacks in case some do not work.
#[derive(Clone)]
pub enum DisplayBackend {
    #[cfg(any(target_os = "android", target_os = "linux"))]
    /// Use the wayland backend with the given socket path if given.
    Wayland(Option<PathBuf>),
    #[cfg(any(target_os = "android", target_os = "linux"))]
    /// Open a connection to the X server at the given display if given.
    X(Option<String>),
    /// Emulate a display without actually displaying it.
    Stub,
    #[cfg(windows)]
    /// Open a window using WinAPI.
    WinApi,
    #[cfg(feature = "android_display")]
    /// The display buffer is backed by an Android surface. The surface is set via an AIDL service
    /// that the backend hosts. Currently, the AIDL service is registered to the service manager
    /// using the name given here. The entity holding the surface is expected to locate the service
    /// via this name, and pass the surface to it.
    Android(String),
}

impl DisplayBackend {
    fn build(
        &self,
        #[cfg(windows)] wndproc_thread: &mut Option<WindowProcedureThread>,
        #[cfg(windows)] gpu_display_wait_descriptor_ctrl: SendTube,
    ) -> std::result::Result<GpuDisplay, GpuDisplayError> {
        match self {
            #[cfg(any(target_os = "android", target_os = "linux"))]
            DisplayBackend::Wayland(path) => GpuDisplay::open_wayland(path.as_ref()),
            #[cfg(any(target_os = "android", target_os = "linux"))]
            DisplayBackend::X(display) => GpuDisplay::open_x(display.as_deref()),
            DisplayBackend::Stub => GpuDisplay::open_stub(),
            #[cfg(windows)]
            DisplayBackend::WinApi => match wndproc_thread.take() {
                Some(wndproc_thread) => GpuDisplay::open_winapi(
                    wndproc_thread,
                    /* win_metrics= */ None,
                    gpu_display_wait_descriptor_ctrl,
                    None,
                ),
                None => {
                    error!("wndproc_thread is none");
                    Err(GpuDisplayError::Allocate)
                }
            },
            #[cfg(feature = "android_display")]
            DisplayBackend::Android(service_name) => GpuDisplay::open_android(service_name),
        }
    }
}

pub struct Gpu {
    exit_evt_wrtube: SendTube,
    pub gpu_control_tube: Option<Tube>,
    mapper: Arc<Mutex<Option<Box<dyn SharedMemoryMapper>>>>,
    resource_bridges: Option<ResourceBridges>,
    event_devices: Option<Vec<EventDevice>>,
    worker_suspend_evt: Option<Event>,
    worker_request_sender: Option<mpsc::Sender<WorkerRequest>>,
    worker_response_receiver: Option<mpsc::Receiver<anyhow::Result<WorkerResponse>>>,
    worker_state: WorkerState,
    worker_thread: Option<WorkerThread<()>>,
    display_backends: Vec<DisplayBackend>,
    display_params: Vec<GpuDisplayParameters>,
    display_event: Arc<DisplayEvent>,
    gpu_parameters: GpuParameters,
    rutabaga_paths: Vec<RutabagaPath>,
    pci_address: Option<PciAddress>,
    pci_bar_size: u64,
    external_blob: bool,
    fixed_blob_mapping: bool,
    rutabaga_component: RutabagaComponentType,
    #[cfg(windows)]
    wndproc_thread: Option<WindowProcedureThread>,
    base_features: u64,
    udmabuf: bool,
    rutabaga_server_descriptor: Option<SafeDescriptor>,
    #[cfg(windows)]
    /// Because the Windows GpuDisplay can't expose an epollfd, it has to inform the GPU worker
    /// which descriptors to add to its wait context. That's what this Tube is used for (it is
    /// provided to each display backend.
    gpu_display_wait_descriptor_ctrl_wr: SendTube,
    #[cfg(windows)]
    /// The GPU worker uses this Tube to receive the descriptors that should be added to its wait
    /// context.
    gpu_display_wait_descriptor_ctrl_rd: Option<RecvTube>,
    capset_mask: u64,
    remote_capset_mask: u64,
    #[cfg(any(target_os = "android", target_os = "linux"))]
    gpu_cgroup_path: Option<PathBuf>,
    snapshot_scratch_directory: Option<PathBuf>,
}

impl Gpu {
    pub fn new(
        exit_evt_wrtube: SendTube,
        gpu_control_tube: Tube,
        resource_bridges: Vec<Tube>,
        display_backends: Vec<DisplayBackend>,
        gpu_parameters: &GpuParameters,
        rutabaga_server_descriptor: Option<SafeDescriptor>,
        event_devices: Vec<EventDevice>,
        base_features: u64,
        paths: &BTreeMap<String, PathBuf>,
        #[cfg(windows)] wndproc_thread: WindowProcedureThread,
        #[cfg(any(target_os = "android", target_os = "linux"))] gpu_cgroup_path: Option<&PathBuf>,
    ) -> Gpu {
        let mut display_params = gpu_parameters.display_params.clone();
        if display_params.is_empty() {
            display_params.push(Default::default());
        }

        let mut rutabaga_paths: Vec<RutabagaPath> = Vec::new();
        for (name, path) in paths {
            match &name[..] {
                "" => rutabaga_paths.push(RutabagaPath {
                    path: path.clone(),
                    path_type: RUTABAGA_PATH_TYPE_WAYLAND,
                }),
                _ => error!("unknown rutabaga path"),
            }
        }

        let component = match gpu_parameters.mode {
            GpuMode::Mode2D => RutabagaComponentType::Rutabaga2D,
            GpuMode::ModeVirglRenderer => RutabagaComponentType::VirglRenderer,
            GpuMode::ModeGfxstream => RutabagaComponentType::Gfxstream,
        };

        #[cfg(windows)]
        let (gpu_display_wait_descriptor_ctrl_wr, gpu_display_wait_descriptor_ctrl_rd) =
            Tube::directional_pair().expect("failed to create wait descriptor control pair.");

        Gpu {
            exit_evt_wrtube,
            gpu_control_tube: Some(gpu_control_tube),
            mapper: Arc::new(Mutex::new(None)),
            resource_bridges: Some(ResourceBridges::new(resource_bridges)),
            event_devices: Some(event_devices),
            worker_request_sender: None,
            worker_response_receiver: None,
            worker_suspend_evt: None,
            worker_state: WorkerState::Inactive,
            worker_thread: None,
            display_backends,
            display_params,
            display_event: Arc::new(DisplayEvent::default()),
            gpu_parameters: gpu_parameters.clone(),
            rutabaga_paths,
            pci_address: gpu_parameters.pci_address,
            pci_bar_size: gpu_parameters.pci_bar_size,
            external_blob: gpu_parameters.external_blob,
            fixed_blob_mapping: gpu_parameters.fixed_blob_mapping,
            rutabaga_component: component,
            #[cfg(windows)]
            wndproc_thread: Some(wndproc_thread),
            base_features,
            udmabuf: gpu_parameters.udmabuf,
            rutabaga_server_descriptor,
            #[cfg(windows)]
            gpu_display_wait_descriptor_ctrl_wr,
            #[cfg(windows)]
            gpu_display_wait_descriptor_ctrl_rd: Some(gpu_display_wait_descriptor_ctrl_rd),
            capset_mask: gpu_parameters.capset_mask,
            remote_capset_mask: gpu_parameters.remote_capset_mask,
            #[cfg(any(target_os = "android", target_os = "linux"))]
            gpu_cgroup_path: gpu_cgroup_path.cloned(),
            snapshot_scratch_directory: gpu_parameters.snapshot_scratch_path.clone(),
        }
    }

    /// Initializes the internal device state so that it can begin processing virtqueues.
    ///
    /// Only used by vhost-user GPU.
    pub fn initialize_frontend(
        &mut self,
        fence_state: Arc<Mutex<FenceState>>,
        fence_handler: RutabagaFenceHandler,
        mapper: Arc<Mutex<Option<Box<dyn SharedMemoryMapper>>>>,
    ) -> Option<Frontend> {
        let rutabaga_server_descriptor = self.rutabaga_server_descriptor.as_ref().map(|d| {
            to_rutabaga_descriptor(d.try_clone().expect("failed to clone server descriptor"))
        });

        let rutabaga = build_rutabaga(
            &self.gpu_parameters,
            &self.display_params,
            self.rutabaga_component,
            self.rutabaga_paths.clone(),
            rutabaga_server_descriptor,
            fence_handler,
        )
        .map_err(|e| error!("failed to build rutabaga {}", e))
        .ok()?;

        let mut virtio_gpu = build(
            &self.display_backends,
            self.display_params.clone(),
            self.display_event.clone(),
            rutabaga,
            mapper,
            self.external_blob,
            self.fixed_blob_mapping,
            #[cfg(windows)]
            &mut self.wndproc_thread,
            self.udmabuf,
            #[cfg(windows)]
            self.gpu_display_wait_descriptor_ctrl_wr
                .try_clone()
                .expect("failed to clone wait context control channel"),
            self.snapshot_scratch_directory.clone(),
        )?;

        for event_device in self.event_devices.take().unwrap_or_default() {
            virtio_gpu
                .import_event_device(event_device)
                // We lost the `EventDevice`, so fail hard.
                .expect("failed to import event device");
        }

        Some(Frontend::new(virtio_gpu, fence_state))
    }

    // This is not invoked when running with vhost-user GPU.
    fn start_worker_thread(&mut self) {
        let suspend_evt = Event::new().unwrap();
        let suspend_evt_copy = suspend_evt
            .try_clone()
            .context("error cloning suspend event")
            .unwrap();

        let exit_evt_wrtube = self
            .exit_evt_wrtube
            .try_clone()
            .context("error cloning exit tube")
            .unwrap();

        let gpu_control_tube = self
            .gpu_control_tube
            .take()
            .context("gpu_control_tube is none")
            .unwrap();

        let resource_bridges = self
            .resource_bridges
            .take()
            .context("resource_bridges is none")
            .unwrap();

        let display_backends = self.display_backends.clone();
        let display_params = self.display_params.clone();
        let display_event = self.display_event.clone();
        let event_devices = self.event_devices.take().expect("missing event_devices");
        let external_blob = self.external_blob;
        let fixed_blob_mapping = self.fixed_blob_mapping;
        let udmabuf = self.udmabuf;
        let snapshot_scratch_directory = self.snapshot_scratch_directory.clone();

        #[cfg(windows)]
        let mut wndproc_thread = self.wndproc_thread.take();

        #[cfg(windows)]
        let gpu_display_wait_descriptor_ctrl_wr = self
            .gpu_display_wait_descriptor_ctrl_wr
            .try_clone()
            .expect("failed to clone wait context ctrl channel");

        #[cfg(windows)]
        let gpu_display_wait_descriptor_ctrl_rd = self
            .gpu_display_wait_descriptor_ctrl_rd
            .take()
            .expect("failed to take gpu_display_wait_descriptor_ctrl_rd");

        #[cfg(any(target_os = "android", target_os = "linux"))]
        let gpu_cgroup_path = self.gpu_cgroup_path.clone();

        let mapper = Arc::clone(&self.mapper);

        let gpu_parameters = self.gpu_parameters.clone();
        let rutabaga_paths = self.rutabaga_paths.clone();
        let rutabaga_component = self.rutabaga_component;
        let rutabaga_server_descriptor = self.rutabaga_server_descriptor.as_ref().map(|d| {
            to_rutabaga_descriptor(d.try_clone().expect("failed to clone server descriptor"))
        });

        let (init_finished_tx, init_finished_rx) = mpsc::channel();

        let (worker_request_sender, worker_request_receiver) = mpsc::channel();
        let (worker_response_sender, worker_response_receiver) = mpsc::channel();

        let worker_thread = WorkerThread::start("v_gpu", move |kill_evt| {
            #[cfg(any(target_os = "android", target_os = "linux"))]
            if let Some(cgroup_path) = gpu_cgroup_path {
                move_task_to_cgroup(cgroup_path, base::gettid())
                    .expect("Failed to move v_gpu into requested cgroup");
            }

            let mut worker = Worker::new(
                gpu_parameters,
                rutabaga_paths,
                rutabaga_component,
                rutabaga_server_descriptor,
                display_backends,
                display_params,
                display_event,
                mapper,
                event_devices,
                external_blob,
                fixed_blob_mapping,
                udmabuf,
                worker_request_receiver,
                worker_response_sender,
                exit_evt_wrtube,
                gpu_control_tube,
                resource_bridges,
                suspend_evt_copy,
                kill_evt,
                #[cfg(windows)]
                wndproc_thread,
                #[cfg(windows)]
                gpu_display_wait_descriptor_ctrl_rd,
                #[cfg(windows)]
                gpu_display_wait_descriptor_ctrl_wr,
                snapshot_scratch_directory,
            )
            .expect("Failed to create virtio gpu worker thread");

            // Tell the parent thread that the init phase is complete.
            let _ = init_finished_tx.send(());

            worker.run()
        });

        self.worker_request_sender = Some(worker_request_sender);
        self.worker_response_receiver = Some(worker_response_receiver);
        self.worker_suspend_evt = Some(suspend_evt);
        self.worker_state = WorkerState::Inactive;
        self.worker_thread = Some(worker_thread);

        match init_finished_rx.recv() {
            Ok(()) => {}
            Err(mpsc::RecvError) => panic!("virtio-gpu worker thread init failed"),
        }
    }

    fn stop_worker_thread(&mut self) {
        self.worker_request_sender.take();
        self.worker_response_receiver.take();
        self.worker_suspend_evt.take();
        if let Some(worker_thread) = self.worker_thread.take() {
            worker_thread.stop();
        }
    }

    fn get_config(&self, display_event_pending: bool) -> virtio_gpu_config {
        let mut events_read = 0;

        if display_event_pending {
            events_read |= VIRTIO_GPU_EVENT_DISPLAY;
        }

        let capset_mask = self.capset_mask | self.remote_capset_mask;
        let num_capsets = match capset_mask {
            0 => match self.rutabaga_component {
                RutabagaComponentType::Rutabaga2D => 0,
                RutabagaComponentType::VirglRenderer => 3,
                RutabagaComponentType::Gfxstream => 1,
                _ => unimplemented!(),
            },
            _ => capset_mask.count_ones(),
        };

        virtio_gpu_config {
            events_read: Le32::from(events_read),
            events_clear: Le32::from(0),
            num_scanouts: Le32::from(VIRTIO_GPU_MAX_SCANOUTS as u32),
            num_capsets: Le32::from(num_capsets),
        }
    }

    /// Send a request to exit the process to VMM.
    pub fn send_exit_evt(&self) -> anyhow::Result<()> {
        self.exit_evt_wrtube
            .send::<VmEventType>(&VmEventType::Exit)
            .context("failed to send exit event")
    }
}

impl VirtioDevice for Gpu {
    fn keep_rds(&self) -> Vec<RawDescriptor> {
        let mut keep_rds = Vec::new();

        // To find the RawDescriptor associated with stdout and stderr on Windows is difficult.
        // Resource bridges are used only for Wayland displays. There is also no meaningful way
        // casting the underlying DMA buffer wrapped in File to a copyable RawDescriptor.
        // TODO(davidriley): Remove once virgl has another path to include
        // debugging logs.
        #[cfg(any(target_os = "android", target_os = "linux"))]
        if cfg!(debug_assertions) {
            keep_rds.push(libc::STDOUT_FILENO);
            keep_rds.push(libc::STDERR_FILENO);
        }

        if let Some(ref mapper) = *self.mapper.lock() {
            if let Some(descriptor) = mapper.as_raw_descriptor() {
                keep_rds.push(descriptor);
            }
        }

        if let Some(ref rutabaga_server_descriptor) = self.rutabaga_server_descriptor {
            keep_rds.push(rutabaga_server_descriptor.as_raw_descriptor());
        }

        keep_rds.push(self.exit_evt_wrtube.as_raw_descriptor());

        if let Some(gpu_control_tube) = &self.gpu_control_tube {
            keep_rds.push(gpu_control_tube.as_raw_descriptor());
        }

        if let Some(resource_bridges) = &self.resource_bridges {
            resource_bridges.append_raw_descriptors(&mut keep_rds);
        }

        for event_device in self.event_devices.iter().flatten() {
            keep_rds.push(event_device.as_raw_descriptor());
        }

        keep_rds
    }

    fn device_type(&self) -> DeviceType {
        DeviceType::Gpu
    }

    fn queue_max_sizes(&self) -> &[u16] {
        QUEUE_SIZES
    }

    fn features(&self) -> u64 {
        let mut virtio_gpu_features = 1 << VIRTIO_GPU_F_EDID | 1 << VIRTIO_GPU_F_RESOURCE_BLOB;

        // If a non-2D component is specified, enable 3D features.  It is possible to run display
        // contexts without 3D backend (i.e, gfxstream / virglrender), so check for that too.
        let capset_mask = self.capset_mask | self.remote_capset_mask;
        if self.rutabaga_component != RutabagaComponentType::Rutabaga2D || capset_mask != 0 {
            virtio_gpu_features |= 1 << VIRTIO_GPU_F_VIRGL
                | 1 << VIRTIO_GPU_F_RESOURCE_UUID
                | 1 << VIRTIO_GPU_F_CONTEXT_INIT;

            if self.udmabuf {
                virtio_gpu_features |= 1 << VIRTIO_GPU_F_CREATE_GUEST_HANDLE;
            }
        }

        self.base_features | virtio_gpu_features
    }

    fn ack_features(&mut self, value: u64) {
        let _ = value;
    }

    fn read_config(&self, offset: u64, data: &mut [u8]) {
        // Only a guest read of `events_read` observes the display event.
        let display_event_pending = if offset < std::mem::size_of::<Le32>() as u64 {
            self.display_event.observe_and_is_pending()
        } else {
            self.display_event.is_pending()
        };
        copy_config(
            data,
            0,
            self.get_config(display_event_pending).as_bytes(),
            offset,
        );
    }

    fn write_config(&mut self, offset: u64, data: &[u8]) {
        let mut cfg = virtio_gpu_config::default();
        copy_config(cfg.as_mut_bytes(), offset, data, 0);
        if (cfg.events_clear.to_native() & VIRTIO_GPU_EVENT_DISPLAY) != 0 {
            self.display_event.acknowledge_observed();
        }
    }

    fn on_device_sandboxed(&mut self) {
        // Unlike most Virtio devices which start their worker thread in activate(),
        // the Gpu's worker thread is started earlier here so that rutabaga and the
        // underlying render server have a chance to initialize before the guest OS
        // starts. This is needed because the Virtio GPU kernel module has a timeout
        // for some calls during initialization and some host GPU drivers have been
        // observed to be extremely slow to initialize on fresh GCE instances. The
        // entire worker thread is started here (as opposed to just initializing
        // rutabaga and the underlying render server) as OpenGL based renderers may
        // expect to be initialized on the same thread that later processes commands.
        self.start_worker_thread();
    }

    fn activate(
        &mut self,
        mem: GuestMemory,
        interrupt: Interrupt,
        mut queues: BTreeMap<usize, Queue>,
    ) -> anyhow::Result<()> {
        match self.worker_state {
            WorkerState::Error => {
                return Err(anyhow!(
                    "failed to activate virtio gpu worker which is in error state"
                ));
            }
            WorkerState::Active => {
                return Err(anyhow!(
                    "failed to activate virtio gpu worker which is already active"
                ));
            }
            WorkerState::Inactive => (),
        }

        if queues.len() != QUEUE_SIZES.len() {
            return Err(anyhow!(
                "expected {} queues, got {}",
                QUEUE_SIZES.len(),
                queues.len()
            ));
        }

        let (Some(worker_request_sender), Some(worker_response_receiver)) =
            (&self.worker_request_sender, &self.worker_response_receiver)
        else {
            return Err(anyhow!("worker thread missing on activate?"));
        };

        let ctrl_queue = SharedQueueReader::new(queues.remove(&0).unwrap());
        let cursor_queue = LocalQueueReader::new(queues.remove(&1).unwrap());

        // Assume Error until activation succeeds so any early `?` poisons worker_state.
        self.worker_state = WorkerState::Error;

        worker_request_sender
            .send(WorkerRequest::Activate(WorkerActivateRequest {
                resources: GpuActivationResources {
                    mem,
                    interrupt,
                    ctrl_queue,
                    cursor_queue,
                },
            }))
            .map_err(|e| anyhow!("failed to send virtio gpu worker activate request: {:?}", e))?;

        worker_response_receiver
            .recv()
            .context("failed to receive response for virtio gpu worker resume request")??;

        self.worker_state = WorkerState::Active;
        Ok(())
    }

    fn pci_address(&self) -> Option<PciAddress> {
        self.pci_address
    }

    fn get_shared_memory_region(&self) -> Option<SharedMemoryRegion> {
        Some(SharedMemoryRegion {
            id: VIRTIO_GPU_SHM_ID_HOST_VISIBLE,
            length: self.pci_bar_size,
        })
    }

    fn set_shared_memory_mapper(&mut self, mapper: Box<dyn SharedMemoryMapper>) {
        self.mapper.lock().replace(mapper);
    }

    fn expose_shmem_descriptors_with_viommu(&self) -> bool {
        // TODO(b/323368701): integrate with fixed_blob_mapping so this can always return true.
        !self.fixed_blob_mapping
    }

    fn get_shared_memory_prepare_type(&mut self) -> SharedMemoryPrepareType {
        if self.fixed_blob_mapping {
            SharedMemoryPrepareType::fixed_blob_mapping()
        } else {
            SharedMemoryPrepareType::DynamicPerMapping
        }
    }

    // Notes on sleep/wake/snapshot/restore functionality.
    //
    //   * Only 2d mode is supported so far.
    //   * We only snapshot the state relevant to the virtio-gpu 2d mode protocol (i.e. scanouts,
    //     resources, fences).
    //   * The GpuDisplay is recreated from scratch, we don't want to snapshot the state of a
    //     Wayland socket (for example).
    //   * No state about pending virtio requests needs to be snapshotted because the 2d backend
    //     completes them synchronously.
    fn virtio_sleep(&mut self) -> anyhow::Result<Option<BTreeMap<usize, Queue>>> {
        match self.worker_state {
            WorkerState::Error => {
                return Err(anyhow!(
                    "failed to sleep virtio gpu worker which is in error state"
                ));
            }
            WorkerState::Inactive => {
                return Ok(None);
            }
            _ => (),
        };

        if let (
            Some(worker_request_sender),
            Some(worker_response_receiver),
            Some(worker_suspend_evt),
        ) = (
            &self.worker_request_sender,
            &self.worker_response_receiver,
            &self.worker_suspend_evt,
        ) {
            // Assume Error until every suspend step succeeds so any early `?` poisons worker_state.
            self.worker_state = WorkerState::Error;

            worker_request_sender
                .send(WorkerRequest::Suspend)
                .map_err(|e| {
                    anyhow!(
                        "failed to send suspend request to virtio gpu worker: {:?}",
                        e
                    )
                })?;

            worker_suspend_evt
                .signal()
                .context("failed to signal virtio gpu worker suspend event")?;

            let response = worker_response_receiver
                .recv()
                .context("failed to receive response for virtio gpu worker suspend request")??;

            worker_suspend_evt
                .reset()
                .context("failed to reset virtio gpu worker suspend event")?;

            self.worker_state = WorkerState::Inactive;

            match response {
                WorkerResponse::Suspend(deactivation_resources) => Ok(deactivation_resources
                    .queues
                    .map(|q| q.into_iter().enumerate().collect())),
                _ => {
                    panic!("unexpected response from virtio gpu worker sleep request");
                }
            }
        } else {
            Err(anyhow!("virtio gpu worker not available for sleep"))
        }
    }

    fn virtio_wake(
        &mut self,
        queues_state: Option<(GuestMemory, Interrupt, BTreeMap<usize, Queue>)>,
    ) -> anyhow::Result<()> {
        match self.worker_state {
            WorkerState::Error => {
                return Err(anyhow!(
                    "failed to wake virtio gpu worker which is in error state"
                ));
            }
            WorkerState::Active => {
                return Ok(());
            }
            _ => (),
        };

        match queues_state {
            None => Ok(()),
            Some((mem, interrupt, queues)) => {
                // TODO(khei): activate is just what we want at the moment, but we should probably
                // move it into a "start workers" function to make it obvious that it isn't
                // strictly used for activate events.
                self.activate(mem, interrupt, queues)?;
                Ok(())
            }
        }
    }

    fn virtio_snapshot(&mut self) -> anyhow::Result<AnySnapshot> {
        match self.worker_state {
            WorkerState::Error => {
                return Err(anyhow!(
                    "failed to snapshot virtio gpu worker which is in error state"
                ));
            }
            WorkerState::Active => {
                return Err(anyhow!(
                    "failed to snapshot virtio gpu worker which is in active state"
                ));
            }
            _ => (),
        };

        if let (Some(worker_request_sender), Some(worker_response_receiver)) =
            (&self.worker_request_sender, &self.worker_response_receiver)
        {
            worker_request_sender
                .send(WorkerRequest::Snapshot)
                .map_err(|e| {
                    anyhow!(
                        "failed to send snapshot request to virtio gpu worker: {:?}",
                        e
                    )
                })?;

            match worker_response_receiver
                .recv()
                .inspect_err(|_| self.worker_state = WorkerState::Error)
                .context("failed to receive response for virtio gpu worker suspend request")??
            {
                WorkerResponse::Snapshot(snapshot) => Ok(AnySnapshot::to_any(snapshot)?),
                _ => {
                    panic!("unexpected response from virtio gpu worker sleep request");
                }
            }
        } else {
            Err(anyhow!("virtio gpu worker not available for snapshot"))
        }
    }

    fn virtio_restore(&mut self, data: AnySnapshot) -> anyhow::Result<()> {
        match self.worker_state {
            WorkerState::Error => {
                return Err(anyhow!(
                    "failed to restore virtio gpu worker which is in error state"
                ));
            }
            WorkerState::Active => {
                return Err(anyhow!(
                    "failed to restore virtio gpu worker which is in active state"
                ));
            }
            _ => (),
        };

        let snapshot: WorkerSnapshot = AnySnapshot::from_any(data)?;

        if let (Some(worker_request_sender), Some(worker_response_receiver)) =
            (&self.worker_request_sender, &self.worker_response_receiver)
        {
            worker_request_sender
                .send(WorkerRequest::Restore(snapshot))
                .map_err(|e| {
                    anyhow!(
                        "failed to send suspend request to virtio gpu worker: {:?}",
                        e
                    )
                })?;

            let response = worker_response_receiver
                .recv()
                .inspect_err(|_| self.worker_state = WorkerState::Error)
                .context("failed to receive response for virtio gpu worker suspend request")??;

            match response {
                WorkerResponse::Ok => Ok(()),
                _ => {
                    panic!("unexpected response from virtio gpu worker sleep request");
                }
            }
        } else {
            Err(anyhow!("virtio gpu worker not available for restore"))
        }
    }

    fn reset(&mut self) -> anyhow::Result<()> {
        // Keep the one-shot worker thread alive across guest resets (e.g. UEFI -> OS handoff)
        // because `start_worker_thread()` consumes single-owner tubes/devices in
        // `on_device_sandboxed()` and OpenGL renderers remain bound to this thread.
        let _ = self.virtio_sleep()?;

        let (Some(worker_request_sender), Some(worker_response_receiver)) =
            (&self.worker_request_sender, &self.worker_response_receiver)
        else {
            // Reset called before `on_device_sandboxed()` started the worker thread.
            self.display_event.clear();
            return Ok(());
        };

        self.worker_state = WorkerState::Error;

        worker_request_sender
            .send(WorkerRequest::Reset)
            .map_err(|e| anyhow!("failed to send reset request to virtio gpu worker: {:?}", e))?;

        let response = worker_response_receiver
            .recv()
            .context("failed to receive response for virtio gpu worker reset request")??;

        self.worker_state = WorkerState::Inactive;

        match response {
            WorkerResponse::Ok => Ok(()),
            _ => panic!("unexpected response from virtio gpu worker reset request"),
        }
    }
}

impl Drop for Gpu {
    fn drop(&mut self) {
        self.stop_worker_thread();
    }
}

/// This struct takes the ownership of resource bridges and tracks which ones should be processed.
struct ResourceBridges {
    resource_bridges: Vec<Tube>,
    should_process: Vec<bool>,
}

impl ResourceBridges {
    pub fn new(resource_bridges: Vec<Tube>) -> Self {
        #[cfg(windows)]
        assert!(
            resource_bridges.is_empty(),
            "resource bridges are not supported on Windows"
        );

        let mut resource_bridges = Self {
            resource_bridges,
            should_process: Default::default(),
        };
        resource_bridges.reset_should_process();
        resource_bridges
    }

    // Appends raw descriptors of all resource bridges to the given vector.
    pub fn append_raw_descriptors(&self, rds: &mut Vec<RawDescriptor>) {
        for bridge in &self.resource_bridges {
            rds.push(bridge.as_raw_descriptor());
        }
    }

    /// Adds all resource bridges to WaitContext.
    pub fn add_to_wait_context(&self, wait_ctx: &mut WaitContext<WorkerToken>) {
        for (index, bridge) in self.resource_bridges.iter().enumerate() {
            if let Err(e) = wait_ctx.add(bridge, WorkerToken::ResourceBridge { index }) {
                error!("failed to add resource bridge to WaitContext: {}", e);
            }
        }
    }

    /// Marks that the resource bridge at the given index should be processed when
    /// `process_resource_bridges()` is called.
    pub fn set_should_process(&mut self, index: usize) {
        self.should_process[index] = true;
    }

    /// Processes all resource bridges that have been marked as should be processed.  The markings
    /// will be cleared before returning. Faulty resource bridges will be removed from WaitContext.
    pub fn process_resource_bridges(
        &mut self,
        state: &mut Frontend,
        wait_ctx: &mut WaitContext<WorkerToken>,
    ) {
        for (bridge, &should_process) in self.resource_bridges.iter().zip(&self.should_process) {
            if should_process {
                if let Err(e) = state.process_resource_bridge(bridge) {
                    error!("Failed to process resource bridge: {:#}", e);
                    error!("Removing that resource bridge from the wait context.");
                    wait_ctx.delete(bridge).unwrap_or_else(|e| {
                        error!("Failed to remove faulty resource bridge: {:#}", e)
                    });
                }
            }
        }
        self.reset_should_process();
    }

    /// Clears pending flags and non-blockingly drains queued requests with
    /// `ResourceResponse::Invalid` so stale pre-reset requests are not served after reactivation.
    /// Bridges that are hung up, fail during drain, or still have queued requests after
    /// `RESOURCE_BRIDGE_RESET_DRAIN_LIMIT` replies are closed and removed so peers unblock cleanly
    /// and stale pre-reset requests cannot cross reset.
    pub fn reset(&mut self) {
        self.resource_bridges.retain(|bridge| {
            Self::reset_bridge(bridge).unwrap_or_else(|e| {
                error!("closing resource bridge during reset: {:#}", e);
                false
            })
        });
        self.reset_should_process();
    }

    /// Drains queued requests from a single resource bridge during guest reset.
    ///
    /// Returns `Ok(true)` to keep the bridge, `Ok(false)` if the peer already disconnected, or
    /// `Err` if draining failed or hit `RESOURCE_BRIDGE_RESET_DRAIN_LIMIT`.
    fn reset_bridge(bridge: &Tube) -> anyhow::Result<bool> {
        let wait_ctx =
            WaitContext::build_with(&[(bridge, ())]).context("failed to register bridge")?;

        bridge
            .set_send_timeout(Some(RESOURCE_BRIDGE_RESET_SEND_TIMEOUT))
            .context("failed to set send timeout")?;

        for drained in 0.. {
            let events = wait_ctx
                .wait_timeout(Duration::ZERO)
                .context("failed to poll bridge")?;
            let Some(event) = events.iter().next() else {
                break;
            };
            if event.is_hungup {
                return Ok(false);
            }
            if !event.is_readable {
                return Err(anyhow!("unexpected non-readable poll event"));
            }
            if drained >= RESOURCE_BRIDGE_RESET_DRAIN_LIMIT {
                return Err(anyhow!(
                    "bridge still has queued requests after reset drain limit ({})",
                    RESOURCE_BRIDGE_RESET_DRAIN_LIMIT
                ));
            }

            match bridge.recv::<ResourceRequest>() {
                Ok(_) => {}
                Err(TubeError::Disconnected) => return Ok(false),
                Err(e) => return Err(e).context("failed to receive request"),
            }
            bridge
                .send(&ResourceResponse::Invalid)
                .context("failed to send invalid response")?;
        }

        bridge
            .set_send_timeout(None)
            .context("failed to restore send timeout")?;
        Ok(true)
    }

    fn reset_should_process(&mut self) {
        self.should_process.clear();
        self.should_process
            .resize(self.resource_bridges.len(), false);
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs::File;
    use std::mem::offset_of;
    use std::time::Instant;

    use base::EventWaitResult;
    use base::RecvTube;
    use hypervisor::MemCacheType;

    use super::*;
    use crate::virtio::create_descriptor_chain;
    use crate::virtio::descriptor_chain::VIRTQ_DESC_F_NEXT;
    use crate::virtio::descriptor_chain::VIRTQ_DESC_F_WRITE;
    use crate::virtio::Desc;
    use crate::virtio::DescriptorType;
    use crate::virtio::QueueConfig;
    use crate::IrqEdgeEvent;

    fn create_test_gpu_with_bridges(
        fixed_blob_mapping: bool,
        resource_bridges: Vec<Tube>,
    ) -> (Gpu, RecvTube, Tube) {
        let (exit_evt_wrtube, exit_evt_rdtube) = Tube::directional_pair().unwrap();
        let (gpu_control_tube, gpu_control_client) = Tube::pair().unwrap();
        let gpu_params = GpuParameters {
            fixed_blob_mapping,
            ..Default::default()
        };
        let gpu = Gpu::new(
            exit_evt_wrtube,
            gpu_control_tube,
            resource_bridges,
            vec![DisplayBackend::Stub],
            &gpu_params,
            None,
            Vec::new(),
            0,
            &BTreeMap::new(),
            #[cfg(any(target_os = "android", target_os = "linux"))]
            None,
        );
        (gpu, exit_evt_rdtube, gpu_control_client)
    }

    fn create_test_gpu(fixed_blob_mapping: bool) -> Gpu {
        create_test_gpu_with_bridges(fixed_blob_mapping, Vec::new()).0
    }

    const CTRL_DESC_ADDR: u64 = 0x0000;
    const CTRL_AVAIL_ADDR: u64 = 0x2000;
    const CTRL_USED_ADDR: u64 = 0x3000;
    const CTRL_CMD_ADDR: u64 = 0x4000;
    const CTRL_RESP_ADDR: u64 = 0x4100;

    fn activate_test_gpu(gpu: &mut Gpu) -> anyhow::Result<(GuestMemory, Event, Event)> {
        let mem = GuestMemory::new(&[(GuestAddress(0), 0x10000)]).unwrap();
        let irq_evt = IrqEdgeEvent::new().unwrap();
        let irq_trigger = irq_evt.get_trigger().try_clone().unwrap();
        let interrupt = Interrupt::new_mmio(irq_evt, false);
        let ctrl_kick_evt = Event::new().unwrap();
        let queues = QUEUE_SIZES
            .iter()
            .enumerate()
            .map(|(idx, &size)| {
                let mut queue_cfg = QueueConfig::new(size, 0);
                let kick_evt = if idx == 0 {
                    queue_cfg.set_desc_table(GuestAddress(CTRL_DESC_ADDR));
                    queue_cfg.set_avail_ring(GuestAddress(CTRL_AVAIL_ADDR));
                    queue_cfg.set_used_ring(GuestAddress(CTRL_USED_ADDR));
                    ctrl_kick_evt.try_clone().unwrap()
                } else {
                    queue_cfg.set_desc_table(GuestAddress(0x6000));
                    queue_cfg.set_avail_ring(GuestAddress(0x6100));
                    queue_cfg.set_used_ring(GuestAddress(0x6200));
                    Event::new().unwrap()
                };
                queue_cfg.set_ready(true);
                let queue = queue_cfg
                    .activate(&mem, kick_evt, interrupt.clone())
                    .unwrap();
                (idx, queue)
            })
            .collect();
        gpu.activate(mem.clone(), interrupt, queues)?;
        Ok((mem, ctrl_kick_evt, irq_trigger))
    }

    fn read_config_u32(gpu: &Gpu, offset: u64) -> u32 {
        let mut data = [0u8; 4];
        gpu.read_config(offset, &mut data);
        u32::from_le_bytes(data)
    }

    #[test]
    fn config_events_clear_acknowledges_only_observed_display_event() {
        let mut gpu = create_test_gpu(false);
        let events_read = offset_of!(virtio_gpu_config, events_read) as u64;
        let events_clear = offset_of!(virtio_gpu_config, events_clear) as u64;
        let num_scanouts = offset_of!(virtio_gpu_config, num_scanouts) as u64;
        let display = VIRTIO_GPU_EVENT_DISPLAY.to_le_bytes();

        gpu.display_event.signal();

        // Reading another field does not observe the event, so clearing it is a no-op.
        assert_eq!(
            read_config_u32(&gpu, num_scanouts),
            VIRTIO_GPU_MAX_SCANOUTS as u32
        );
        gpu.write_config(events_clear, &display);
        assert!(gpu.display_event.is_pending());

        assert_eq!(read_config_u32(&gpu, events_read), VIRTIO_GPU_EVENT_DISPLAY);
        // Clearing other events keeps the display event.
        gpu.write_config(events_clear, &0u32.to_le_bytes());
        assert!(gpu.display_event.is_pending());
        gpu.write_config(events_clear, &display);
        assert!(!gpu.display_event.is_pending());
        assert_eq!(read_config_u32(&gpu, events_read), 0);
    }

    #[test]
    fn shared_memory_prepare_type_forces_when_fixed_blob_mapping_enabled() {
        let mut gpu_dynamic = create_test_gpu(false);
        assert_eq!(
            gpu_dynamic.get_shared_memory_prepare_type(),
            SharedMemoryPrepareType::DynamicPerMapping
        );

        let mut gpu_fixed = create_test_gpu(true);
        let expected_cache_type = if cfg!(feature = "noncoherent-dma") {
            MemCacheType::CacheNonCoherent
        } else {
            MemCacheType::CacheCoherent
        };
        assert_eq!(
            gpu_fixed.get_shared_memory_prepare_type(),
            SharedMemoryPrepareType::SingleMappingOnFirst {
                cache_type: expected_cache_type,
                force: true,
            }
        );
    }

    #[test]
    fn scanout_blob_drm_formats() {
        // The format pairs of the Android common kernel virtio-gpu driver (virtgpu_plane.c).
        for (virtio_gpu_format, fourcc) in [
            (VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM, b"XR24"),
            (VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM, b"AR24"),
            (VIRTIO_GPU_FORMAT_X8R8G8B8_UNORM, b"BX24"),
            (VIRTIO_GPU_FORMAT_A8R8G8B8_UNORM, b"BA24"),
            (VIRTIO_GPU_FORMAT_R8G8B8X8_UNORM, b"XB24"),
            (VIRTIO_GPU_FORMAT_R8G8B8A8_UNORM, b"AB24"),
            (VIRTIO_GPU_FORMAT_X8B8G8R8_UNORM, b"RX24"),
            (VIRTIO_GPU_FORMAT_A8B8G8R8_UNORM, b"RA24"),
        ] {
            assert_eq!(
                drm_format_from_virtio_gpu_format(virtio_gpu_format).map(|f| f.to_bytes()),
                Some(*fourcc),
            );
        }
        assert!(drm_format_from_virtio_gpu_format(0).is_none());
    }

    #[test]
    fn reset_keeps_worker_alive_for_reactivation() {
        let (mut gpu, _exit_evt_rdtube, _gpu_control_client) =
            create_test_gpu_with_bridges(false, Vec::new());

        // Reset before `on_device_sandboxed()` must succeed and clear pending display events.
        gpu.display_event.signal();
        gpu.reset().unwrap();
        assert!(!gpu.display_event.is_pending());

        gpu.on_device_sandboxed();
        // Reset while inactive before first activation must also succeed.
        gpu.reset().unwrap();

        activate_test_gpu(&mut gpu).unwrap();
        // Reset while active must also clear pending display events via `WorkerRequest::Reset`.
        gpu.display_event.signal();
        gpu.reset().unwrap();
        assert!(!gpu.display_event.is_pending());
        // Repeated reset while inactive must remain idempotent.
        gpu.reset().unwrap();
        assert!(matches!(gpu.worker_state, WorkerState::Inactive));
        assert!(gpu.worker_thread.is_some());

        // Previously failed with "worker thread missing on activate?".
        let (mem, ctrl_kick_evt, irq_trigger) = activate_test_gpu(&mut gpu).unwrap();
        assert!(matches!(gpu.worker_state, WorkerState::Active));
        // Double-activating an already-active worker must fail instead of deadlocking.
        assert!(activate_test_gpu(&mut gpu).is_err());

        // Prove the reactivated worker stays awake (e.g. `suspend_evt` was cleared) and handles a
        // real ctrl-queue command.
        let cmd = virtio_gpu_ctrl_hdr {
            type_: Le32::from(VIRTIO_GPU_CMD_GET_DISPLAY_INFO),
            ..Default::default()
        };
        mem.write_obj_at_addr(cmd, GuestAddress(CTRL_CMD_ADDR))
            .unwrap();
        mem.write_obj_at_addr(virtio_gpu_ctrl_hdr::default(), GuestAddress(CTRL_RESP_ADDR))
            .unwrap();
        let descs = [
            Desc {
                addr: Le64::from(CTRL_CMD_ADDR),
                len: Le32::from(size_of::<virtio_gpu_ctrl_hdr>() as u32),
                flags: Le16::from(VIRTQ_DESC_F_NEXT),
                next: Le16::from(1),
            },
            Desc {
                addr: Le64::from(CTRL_RESP_ADDR),
                len: Le32::from(size_of::<virtio_gpu_resp_display_info>() as u32),
                flags: Le16::from(VIRTQ_DESC_F_WRITE),
                next: Le16::from(0),
            },
        ];
        mem.write_obj_at_addr(descs, GuestAddress(CTRL_DESC_ADDR))
            .unwrap();
        mem.write_obj_at_addr(Le16::from(0), GuestAddress(CTRL_AVAIL_ADDR + 4))
            .unwrap();
        mem.write_obj_at_addr(Le16::from(1), GuestAddress(CTRL_AVAIL_ADDR + 2))
            .unwrap();
        ctrl_kick_evt.signal().unwrap();

        assert_eq!(
            irq_trigger.wait_timeout(Duration::from_secs(5)).unwrap(),
            EventWaitResult::Signaled
        );
        let used_idx = mem
            .read_obj_from_addr::<Le16>(GuestAddress(CTRL_USED_ADDR + 2))
            .unwrap()
            .to_native();
        assert_eq!(used_idx, 1);
        let resp = mem
            .read_obj_from_addr::<virtio_gpu_ctrl_hdr>(GuestAddress(CTRL_RESP_ADDR))
            .unwrap();
        assert_eq!(resp.type_.to_native(), VIRTIO_GPU_RESP_OK_DISPLAY_INFO);

        // Dropping `Gpu` must still stop and join the worker thread cleanly.
        drop(gpu);
    }

    #[test]
    fn reset_returns_error_when_worker_in_error_state() {
        let mut gpu = create_test_gpu(false);
        gpu.worker_state = WorkerState::Error;
        assert!(gpu.reset().is_err());
        assert!(activate_test_gpu(&mut gpu).is_err());
    }

    fn test_fence(ring: &VirtioGpuRing, fence_id: u64) -> RutabagaFence {
        match *ring {
            VirtioGpuRing::Global => RutabagaFence {
                flags: VIRTIO_GPU_FLAG_FENCE,
                fence_id,
                ctx_id: 0,
                ring_idx: 0,
            },
            VirtioGpuRing::ContextSpecific { ctx_id, ring_idx } => RutabagaFence {
                flags: VIRTIO_GPU_FLAG_FENCE | VIRTIO_GPU_FLAG_INFO_RING_IDX,
                fence_id,
                ctx_id,
                ring_idx,
            },
        }
    }

    fn setup_test_fence_handler() -> (GuestMemory, Arc<Mutex<FenceState>>, RutabagaFenceHandler) {
        let mem = GuestMemory::new(&[(GuestAddress(0), 0x10000)]).unwrap();
        let mut queue_cfg = QueueConfig::new(16, 0);
        queue_cfg.set_desc_table(GuestAddress(0x0000));
        queue_cfg.set_avail_ring(GuestAddress(0x0100));
        queue_cfg.set_used_ring(GuestAddress(0x0200));
        queue_cfg.set_ready(true);
        let ctrl_queue = SharedQueueReader::new(
            queue_cfg
                .activate(&mem, Event::new().unwrap(), Interrupt::new_for_test())
                .unwrap(),
        );
        let fence_state = Arc::new(Mutex::new(FenceState::default()));
        let fence_handler_resources = Arc::new(Mutex::new(Some(FenceHandlerActivationResources {
            mem: mem.clone(),
            ctrl_queue,
        })));
        let fence_handler = create_fence_handler(fence_handler_resources, fence_state.clone());
        (mem, fence_state, fence_handler)
    }

    fn new_gpu_with_channels(
        worker_state: WorkerState,
        suspend_evt: Event,
    ) -> (
        Gpu,
        mpsc::Receiver<WorkerRequest>,
        mpsc::Sender<anyhow::Result<WorkerResponse>>,
    ) {
        let mut gpu = create_test_gpu(false);
        let (req_tx, req_rx) = mpsc::channel();
        let (resp_tx, resp_rx) = mpsc::channel();
        gpu.worker_request_sender = Some(req_tx);
        gpu.worker_response_receiver = Some(resp_rx);
        gpu.worker_suspend_evt = Some(suspend_evt);
        gpu.worker_state = worker_state;
        (gpu, req_rx, resp_tx)
    }

    fn drain_invalid_until_disconnected(client: &Tube) -> (usize, bool) {
        let mut invalid_replies = 0usize;
        let mut saw_reset = false;
        loop {
            match client.recv::<ResourceResponse>() {
                Ok(ResourceResponse::Invalid) => invalid_replies += 1,
                Err(TubeError::Recv(e)) if e.kind() == std::io::ErrorKind::ConnectionReset => {
                    saw_reset = true;
                }
                Err(TubeError::Disconnected) => return (invalid_replies, saw_reset),
                Ok(_) => panic!("unexpected non-Invalid response from closed bridge"),
                Err(e) => panic!("unexpected error from closed bridge: {e:#}"),
            }
        }
    }

    #[test]
    fn fence_state_reset_clears_completed_fences() {
        let mem = GuestMemory::new(&[(GuestAddress(0), 0x1000)]).unwrap();
        let desc_chain = create_descriptor_chain(
            &mem,
            GuestAddress(0),
            GuestAddress(0x100),
            vec![(DescriptorType::Writable, 16)],
            0,
        )
        .unwrap();
        let mut fence_state = FenceState::default();
        fence_state
            .completed_fences
            .insert(VirtioGpuRing::Global, 5);
        fence_state.max_fence_ids.insert(VirtioGpuRing::Global, 6);
        fence_state.descs.push(FenceDescriptor {
            ring: VirtioGpuRing::Global,
            fence_id: 6,
            desc_chain,
            len: 16,
        });
        assert!(!fence_state.descs.is_empty());

        fence_state.reset();
        assert!(fence_state.completed_fences.is_empty());
        assert!(fence_state.descs.is_empty());
        assert!(fence_state.max_fence_ids.is_empty());
    }

    #[test]
    fn fence_handler_ignores_stale_fences_after_reset() {
        let (mem, fence_state, fence_handler) = setup_test_fence_handler();
        let completed =
            |ring: &VirtioGpuRing| fence_state.lock().completed_fences.get(ring).copied();

        let rutabaga = RutabagaBuilder::new(0, fence_handler.clone())
            .set_default_component(RutabagaComponentType::Rutabaga2D)
            .build()
            .unwrap();
        let virtio_gpu = build(
            &[DisplayBackend::Stub],
            vec![GpuDisplayParameters::default_with_mode(
                GpuDisplayMode::Windowed(800, 600),
            )],
            Arc::new(DisplayEvent::default()),
            rutabaga,
            Arc::new(Mutex::new(None)),
            /* external_blob= */ false,
            /* fixed_blob_mapping= */ false,
            /* udmabuf= */ false,
            /* snapshot_scratch_directory= */ None,
        )
        .unwrap();
        let mut frontend = Frontend::new(virtio_gpu, fence_state.clone());

        let submit_fenced_get_display_info =
            |frontend: &mut Frontend, ring: &VirtioGpuRing, fence_id: u64| {
                let f = test_fence(ring, fence_id);
                let cmd = virtio_gpu_ctrl_hdr {
                    type_: Le32::from(VIRTIO_GPU_CMD_GET_DISPLAY_INFO),
                    flags: Le32::from(f.flags),
                    fence_id: Le64::from(f.fence_id),
                    ctx_id: Le32::from(f.ctx_id),
                    ring_idx: f.ring_idx,
                    ..Default::default()
                };
                mem.write_obj_at_addr(cmd, GuestAddress(0x1000)).unwrap();
                let chain = create_descriptor_chain(
                    &mem,
                    GuestAddress(0x0800),
                    GuestAddress(0x1000),
                    vec![
                        (
                            DescriptorType::Readable,
                            size_of::<virtio_gpu_ctrl_hdr>() as u32,
                        ),
                        (
                            DescriptorType::Writable,
                            size_of::<virtio_gpu_resp_display_info>() as u32,
                        ),
                    ],
                    0,
                )
                .unwrap();
                frontend.process_descriptor(&mem, chain)
            };

        let ctx_ring = VirtioGpuRing::ContextSpecific {
            ctx_id: 1,
            ring_idx: 0,
        };
        assert!(
            submit_fenced_get_display_info(&mut frontend, &VirtioGpuRing::Global, 50).is_some()
        );
        // Rutabaga2D does not implement per-context `create_fence`, so submitting on `ctx_ring`
        // records `max_fence_ids[ctx_ring] = 99` and queues a pending descriptor until the fence
        // handler fires.
        assert!(submit_fenced_get_display_info(&mut frontend, &ctx_ring, 99).is_none());
        assert_eq!(fence_state.lock().descs.len(), 1);
        fence_handler.call(test_fence(&ctx_ring, 99));
        assert!(fence_state.lock().descs.is_empty());
        assert_eq!(completed(&VirtioGpuRing::Global), Some(50));
        assert_eq!(completed(&ctx_ring), Some(99));

        let snap = fence_state.lock().snapshot();
        fence_state.lock().reset();

        // Stale pre-reset global and context-specific completions must be ignored instead of
        // pinning `completed_fences`.
        fence_handler.call(test_fence(&VirtioGpuRing::Global, 50));
        fence_handler.call(test_fence(&ctx_ring, 99));
        assert!(fence_state.lock().completed_fences.is_empty());

        // Post-reset fences on both rings bump `max_fence_ids` before `create_fence()` and can
        // complete normally.
        assert!(submit_fenced_get_display_info(&mut frontend, &VirtioGpuRing::Global, 1).is_some());
        assert!(submit_fenced_get_display_info(&mut frontend, &ctx_ring, 1).is_none());
        fence_handler.call(test_fence(&ctx_ring, 1));
        assert!(fence_state.lock().descs.is_empty());
        assert_eq!(completed(&VirtioGpuRing::Global), Some(1));
        assert_eq!(completed(&ctx_ring), Some(1));

        // Stale completions above `max_fence_ids[ring]` must not complete newer pending
        // descriptors on either global or reused context-specific rings.
        let pending_global = create_descriptor_chain(
            &mem,
            GuestAddress(0x0900),
            GuestAddress(0x2000),
            vec![(DescriptorType::Writable, 16)],
            0,
        )
        .unwrap();
        let pending_ctx = create_descriptor_chain(
            &mem,
            GuestAddress(0x0a00),
            GuestAddress(0x2100),
            vec![(DescriptorType::Writable, 16)],
            0,
        )
        .unwrap();
        {
            let mut state = fence_state.lock();
            state.descs.push(FenceDescriptor {
                ring: VirtioGpuRing::Global,
                fence_id: 2,
                desc_chain: pending_global,
                len: 16,
            });
            state.descs.push(FenceDescriptor {
                ring: ctx_ring.clone(),
                fence_id: 2,
                desc_chain: pending_ctx,
                len: 16,
            });
        }
        fence_handler.call(test_fence(&VirtioGpuRing::Global, 50));
        fence_handler.call(test_fence(&ctx_ring, 99));
        assert_eq!(fence_state.lock().descs.len(), 2);
        assert_eq!(completed(&VirtioGpuRing::Global), Some(1));
        assert_eq!(completed(&ctx_ring), Some(1));

        // Restoring a snapshot seeds per-ring high-water marks from the restored completed fences.
        fence_state.lock().reset();
        fence_state.lock().restore(snap);
        fence_handler.call(test_fence(&VirtioGpuRing::Global, 51));
        fence_handler.call(test_fence(&ctx_ring, 100));
        assert_eq!(completed(&VirtioGpuRing::Global), Some(50));
        assert_eq!(completed(&ctx_ring), Some(99));

        // Zero fence IDs are equivalent to absent entries (default 0) and should not be stored
        // in `max_fence_ids` or `completed_fences`.
        fence_state.lock().reset();
        let zero_ctx_ring = VirtioGpuRing::ContextSpecific {
            ctx_id: 7,
            ring_idx: 2,
        };
        assert!(submit_fenced_get_display_info(&mut frontend, &VirtioGpuRing::Global, 0).is_some());
        assert!(submit_fenced_get_display_info(&mut frontend, &zero_ctx_ring, 0).is_some());
        fence_handler.call(test_fence(&zero_ctx_ring, 0));
        assert!(fence_state.lock().max_fence_ids.is_empty());
        assert!(fence_state.lock().completed_fences.is_empty());

        let mut zero_snap_map = BTreeMap::new();
        zero_snap_map.insert(zero_ctx_ring.clone(), 0);
        zero_snap_map.insert(VirtioGpuRing::Global, 5);
        fence_state.lock().restore(FenceStateSnapshot {
            completed_fences: zero_snap_map,
        });
        assert!(!fence_state
            .lock()
            .max_fence_ids
            .contains_key(&zero_ctx_ring));
        assert_eq!(
            fence_state.lock().max_fence_ids.get(&VirtioGpuRing::Global),
            Some(&5)
        );

        assert!(submit_fenced_get_display_info(&mut frontend, &VirtioGpuRing::Global, 6).is_some());
        assert_eq!(
            fence_state.lock().max_fence_ids.get(&VirtioGpuRing::Global),
            Some(&6)
        );
        assert_eq!(completed(&VirtioGpuRing::Global), Some(6));
    }

    #[test]
    fn reset_drains_queued_resource_bridge_requests_with_invalid() {
        let (gpu_bridge, client_bridge) = Tube::pair().unwrap();
        let (closed_gpu_bridge, closed_client_bridge) = Tube::pair().unwrap();
        let (sent_closed_gpu_bridge, sent_closed_client_bridge) = Tube::pair().unwrap();
        drop(closed_client_bridge);
        sent_closed_client_bridge
            .send(&ResourceRequest::GetBuffer { id: 9 })
            .unwrap();
        drop(sent_closed_client_bridge);

        let (mut gpu, _exit_evt_rdtube, _gpu_control_client) = create_test_gpu_with_bridges(
            false,
            vec![gpu_bridge, closed_gpu_bridge, sent_closed_gpu_bridge],
        );
        gpu.on_device_sandboxed();

        client_bridge
            .send(&ResourceRequest::GetBuffer { id: 1 })
            .unwrap();
        client_bridge
            .send(&ResourceRequest::GetFence { seqno: 7 })
            .unwrap();

        gpu.reset().unwrap();

        let wait_ctx = WaitContext::build_with(&[(&client_bridge, ())]).unwrap();
        for _ in 0..2 {
            let events = wait_ctx.wait_timeout(Duration::from_secs(1)).unwrap();
            assert_eq!(events.len(), 1);
            assert!(matches!(
                client_bridge.recv::<ResourceResponse>().unwrap(),
                ResourceResponse::Invalid
            ));
        }

        // Draining empty and already-hung-up bridges on a subsequent reset must not block.
        gpu.reset().unwrap();

        // Direct check that `should_process` is also cleared when resetting a marked bridge.
        let (marked_bridge, marked_client) = Tube::pair().unwrap();
        let mut bridges = ResourceBridges::new(vec![marked_bridge]);
        bridges.set_should_process(0);
        marked_client
            .send(&ResourceRequest::GetBuffer { id: 3 })
            .unwrap();
        bridges.reset();
        assert!(!bridges.should_process[0]);
        assert!(matches!(
            marked_client.recv::<ResourceResponse>().unwrap(),
            ResourceResponse::Invalid
        ));
    }

    #[test]
    fn reset_marks_worker_error_and_fails_retry_when_suspend_fails() {
        let (mut gpu, req_rx, resp_tx) =
            new_gpu_with_channels(WorkerState::Active, Event::new().unwrap());

        resp_tx
            .send(Err(anyhow!("simulated suspend failure")))
            .unwrap();
        assert!(gpu.reset().is_err());
        assert!(matches!(req_rx.try_recv(), Ok(WorkerRequest::Suspend)));
        assert!(matches!(gpu.worker_state, WorkerState::Error));

        // Retrying reset or re-activating must fail immediately instead of issuing Reset/Activate.
        assert!(gpu.reset().is_err());
        assert!(activate_test_gpu(&mut gpu).is_err());
        assert!(matches!(req_rx.try_recv(), Err(mpsc::TryRecvError::Empty)));
    }

    #[test]
    fn reset_marks_worker_error_when_suspend_send_or_signal_fails() {
        // Case 1: send(WorkerRequest::Suspend) fails after the worker channel closed.
        let (mut gpu, req_rx, _resp_tx) =
            new_gpu_with_channels(WorkerState::Active, Event::new().unwrap());
        drop(req_rx);

        assert!(gpu.reset().is_err());
        assert!(matches!(gpu.worker_state, WorkerState::Error));
        assert!(gpu.virtio_wake(None).is_err());
        assert!(gpu.reset().is_err());

        // Case 2: worker_suspend_evt.signal() fails after Suspend was queued.
        // A read-only fd fails `write()` in `Event::signal()` with EBADF.
        let unwritable_evt = Event::from(SafeDescriptor::from(File::open("/dev/null").unwrap()));
        let (mut gpu, req_rx, _resp_tx) =
            new_gpu_with_channels(WorkerState::Active, unwritable_evt);

        assert!(gpu.reset().is_err());
        assert!(matches!(req_rx.try_recv(), Ok(WorkerRequest::Suspend)));
        assert!(matches!(gpu.worker_state, WorkerState::Error));

        // Retry must fail immediately rather than queuing a second Suspend ahead of Reset.
        assert!(gpu.reset().is_err());
        assert!(matches!(req_rx.try_recv(), Err(mpsc::TryRecvError::Empty)));
    }

    #[test]
    fn activate_marks_worker_error_when_worker_fails() {
        // Case 1: the worker reports that activation failed.
        let (mut gpu, req_rx, resp_tx) =
            new_gpu_with_channels(WorkerState::Inactive, Event::new().unwrap());
        resp_tx
            .send(Err(anyhow!("simulated activate failure")))
            .unwrap();
        assert!(activate_test_gpu(&mut gpu).is_err());
        assert!(matches!(req_rx.try_recv(), Ok(WorkerRequest::Activate(_))));
        assert!(matches!(gpu.worker_state, WorkerState::Error));

        // Case 2: send(WorkerRequest::Activate) fails after the worker channel closed.
        let (mut gpu, req_rx, _resp_tx) =
            new_gpu_with_channels(WorkerState::Inactive, Event::new().unwrap());
        drop(req_rx);
        assert!(activate_test_gpu(&mut gpu).is_err());
        assert!(matches!(gpu.worker_state, WorkerState::Error));
    }

    #[test]
    fn fence_handler_keeps_completed_fences_monotonic() {
        let (_mem, fence_state, fence_handler) = setup_test_fence_handler();
        let completed =
            |ring: &VirtioGpuRing| fence_state.lock().completed_fences.get(ring).copied();
        let ctx_ring = VirtioGpuRing::ContextSpecific {
            ctx_id: 1,
            ring_idx: 0,
        };
        {
            let mut state = fence_state.lock();
            state.max_fence_ids.insert(VirtioGpuRing::Global, 5);
            state.max_fence_ids.insert(ctx_ring.clone(), 99);
        }

        // Complete post-reset global fence 5, then deliver a stale pre-reset global fence 2
        // (<= max_fence_ids[Global]); high-water mark must stay at 5.
        fence_handler.call(test_fence(&VirtioGpuRing::Global, 5));
        fence_handler.call(test_fence(&VirtioGpuRing::Global, 2));
        assert_eq!(completed(&VirtioGpuRing::Global), Some(5));

        // Same monotonicity guarantee for context-specific rings (e.g. reused gfxstream ctx_id).
        fence_handler.call(test_fence(&ctx_ring, 99));
        fence_handler.call(test_fence(&ctx_ring, 12));
        assert_eq!(completed(&ctx_ring), Some(99));
    }

    fn try_get_send_timeout(tube: &Tube) -> Option<(libc::time_t, libc::suseconds_t)> {
        // Initialize with non-zero sentinels so a no-op getsockopt() cannot falsely pass.
        let mut tv = libc::timeval {
            tv_sec: -1,
            tv_usec: -1,
        };
        let mut len = size_of::<libc::timeval>() as libc::socklen_t;
        // SAFETY: `tube` owns a valid Unix socket descriptor and `tv`/`len` point to properly
        // aligned writable storage of size `size_of::<libc::timeval>()`.
        let ret = unsafe {
            libc::getsockopt(
                tube.as_raw_descriptor(),
                libc::SOL_SOCKET,
                libc::SO_SNDTIMEO,
                (&mut tv as *mut libc::timeval).cast(),
                &mut len,
            )
        };
        if ret == 0 && len as usize == size_of::<libc::timeval>() {
            Some((tv.tv_sec, tv.tv_usec))
        } else {
            None
        }
    }

    #[test]
    fn reset_caps_resource_bridge_drain_and_restores_send_timeout() {
        // Case 1: a live bridge that still has queued requests after the drain limit is closed so
        // stale pre-reset requests cannot cross reset, while healthy sibling bridges are drained,
        // kept, and have `SO_SNDTIMEO` restored to `None`.
        let (capped_gpu, capped_client) = Tube::pair().unwrap();
        let (other_gpu, other_client) = Tube::pair().unwrap();
        for id in 0..=RESOURCE_BRIDGE_RESET_DRAIN_LIMIT {
            capped_client
                .send(&ResourceRequest::GetBuffer { id: id as u32 })
                .unwrap();
        }
        other_client
            .send(&ResourceRequest::GetBuffer { id: 42 })
            .unwrap();

        let mut bridges = ResourceBridges::new(vec![capped_gpu, other_gpu]);
        bridges.reset();

        assert_eq!(bridges.resource_bridges.len(), 1);
        assert_eq!(bridges.should_process.len(), 1);
        // Closing `capped_gpu` while request #65 is still unread triggers `ECONNRESET` on Linux
        // Unix seqpacket sockets (clearing `sk_err` on first recv, after which the 64 buffered
        // `Invalid` replies and EOF/`Disconnected` follow). Drain until `Disconnected` and verify
        // all 64 `Invalid` replies were sent and the peer observes the close.
        let (capped_invalid_replies, capped_saw_reset) =
            drain_invalid_until_disconnected(&capped_client);
        assert_eq!(capped_invalid_replies, RESOURCE_BRIDGE_RESET_DRAIN_LIMIT);
        assert!(capped_saw_reset);
        assert!(matches!(
            other_client.recv::<ResourceResponse>().unwrap(),
            ResourceResponse::Invalid
        ));

        // Deterministically verify `SO_SNDTIMEO` was restored to `None` (0) on the kept bridge.
        // Cross-arch unit tests under qemu-user (`qemu-aarch64` / `qemu-riscv64`) have broken
        // `getsockopt(SO_SNDTIMEO)` emulation (returning `len == 0` or leaving `timeval`
        // untouched), so probe round-trip support on a scratch tube first.
        let (probe_tube, _probe_peer) = Tube::pair().unwrap();
        probe_tube
            .set_send_timeout(Some(Duration::from_millis(25)))
            .unwrap();
        let getsockopt_works = matches!(
            try_get_send_timeout(&probe_tube),
            Some((sec, usec)) if (sec == 0 && usec > 0) || sec > 0
        );
        #[cfg(target_arch = "x86_64")]
        assert!(
            getsockopt_works,
            "expected getsockopt(SO_SNDTIMEO) to work on native x86_64"
        );
        if getsockopt_works {
            assert_eq!(
                try_get_send_timeout(&bridges.resource_bridges[0]),
                Some((0, 0))
            );
        }

        // A subsequent reset on the now-idle bridge must keep it and leave `SO_SNDTIMEO` cleared.
        bridges.reset();
        assert_eq!(bridges.resource_bridges.len(), 1);
        if getsockopt_works {
            assert_eq!(
                try_get_send_timeout(&bridges.resource_bridges[0]),
                Some((0, 0))
            );
        }

        // Case 2: an unresponsive peer whose receive buffer is full must not hang `reset()`; the
        // stalled bridge is closed/removed so the peer unblocks with `Disconnected` instead of
        // hanging or desyncing.
        let (stalled_gpu, stalled_client) = Tube::pair().unwrap();
        stalled_gpu
            .set_send_timeout(Some(Duration::from_millis(1)))
            .unwrap();
        let mut filled = false;
        for _ in 0..4096 {
            if stalled_gpu.send(&ResourceResponse::Invalid).is_err() {
                filled = true;
                break;
            }
        }
        assert!(filled, "expected response buffer to fill");
        stalled_gpu.set_send_timeout(None).unwrap();

        for id in 1..=3 {
            stalled_client
                .send(&ResourceRequest::GetBuffer { id })
                .unwrap();
        }

        let mut stalled_bridges = ResourceBridges::new(vec![stalled_gpu]);
        let start = Instant::now();
        stalled_bridges.reset();
        assert!(start.elapsed() < Duration::from_secs(2));
        assert!(stalled_bridges.resource_bridges.is_empty());
        assert!(stalled_bridges.should_process.is_empty());

        drain_invalid_until_disconnected(&stalled_client);
    }

    #[test]
    fn reset_closes_hungup_resource_bridge_with_queued_requests() {
        let (hungup_gpu, hungup_client) = Tube::pair().unwrap();
        for id in 0..(RESOURCE_BRIDGE_RESET_DRAIN_LIMIT + 5) {
            hungup_client
                .send(&ResourceRequest::GetBuffer { id: id as u32 })
                .unwrap();
        }
        drop(hungup_client);

        let mut bridges = ResourceBridges::new(vec![hungup_gpu]);
        bridges.reset();

        assert!(bridges.resource_bridges.is_empty());
        assert!(bridges.should_process.is_empty());
    }
}
