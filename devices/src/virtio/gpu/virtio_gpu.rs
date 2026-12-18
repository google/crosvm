// Copyright 2020 The ChromiumOS Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use std::cell::RefCell;
use std::collections::BTreeMap as Map;
use std::collections::BTreeSet as Set;
use std::io::IoSliceMut;
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::rc::Rc;
use std::result::Result;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use anyhow::Context;
use base::error;
use base::FromRawDescriptor;
use base::IntoRawDescriptor;
use base::Protection;
use base::SafeDescriptor;
use base::VolatileSlice;
use gpu_display::*;
use hypervisor::MemCacheType;
use libc::c_void;
use rutabaga_gfx::Resource3DInfo;
use rutabaga_gfx::ResourceCreate3D;
use rutabaga_gfx::ResourceCreateBlob;
use rutabaga_gfx::Rutabaga;
use rutabaga_gfx::RutabagaDescriptor;
#[cfg(windows)]
use rutabaga_gfx::RutabagaError;
use rutabaga_gfx::RutabagaFence;
use rutabaga_gfx::RutabagaFromRawDescriptor;
use rutabaga_gfx::RutabagaHandle;
use rutabaga_gfx::RutabagaIntoRawDescriptor;
use rutabaga_gfx::RutabagaIovec;
use rutabaga_gfx::RutabagaMagmaHandle;
#[cfg(windows)]
use rutabaga_gfx::RutabagaUnsupported;
use rutabaga_gfx::Transfer3D;
use rutabaga_gfx::RUTABAGA_HANDLE_TYPE_MEM_DMABUF;
use rutabaga_gfx::RUTABAGA_HANDLE_TYPE_MEM_OPAQUE_FD;
use rutabaga_gfx::RUTABAGA_MAP_ACCESS_MASK;
use rutabaga_gfx::RUTABAGA_MAP_ACCESS_READ;
use rutabaga_gfx::RUTABAGA_MAP_ACCESS_RW;
use rutabaga_gfx::RUTABAGA_MAP_ACCESS_WRITE;
use rutabaga_gfx::RUTABAGA_MAP_CACHE_CACHED;
use rutabaga_gfx::RUTABAGA_MAP_CACHE_MASK;
use serde::Deserialize;
use serde::Serialize;
use sync::Mutex;
use vm_control::gpu::DisplayMode;
use vm_control::gpu::DisplayParameters;
use vm_control::gpu::GpuControlCommand;
use vm_control::gpu::GpuControlResult;
use vm_control::gpu::MouseMode;
use vm_control::VmMemorySource;
use vm_memory::udmabuf::UdmabufDriver;
use vm_memory::udmabuf::UdmabufDriverTrait;
use vm_memory::GuestAddress;
use vm_memory::GuestMemory;

use super::protocol::virtio_gpu_rect;
use super::protocol::GpuResponse;
use super::protocol::GpuResponse::*;
use super::protocol::GpuResponsePlaneInfo;
use super::protocol::VirtioGpuResult;
use super::protocol::VIRTIO_GPU_BLOB_FLAG_CREATE_GUEST_HANDLE;
use super::protocol::VIRTIO_GPU_BLOB_FLAG_USE_MAPPABLE;
use super::protocol::VIRTIO_GPU_BLOB_MEM_HOST3D;
use super::VirtioScanoutBlobData;
use crate::virtio::gpu::edid::DisplayInfo;
use crate::virtio::gpu::edid::EdidBytes;
use crate::virtio::gpu::snapshot::pack_directory_to_snapshot;
use crate::virtio::gpu::snapshot::unpack_snapshot_to_directory;
use crate::virtio::gpu::snapshot::DirectorySnapshot;
use crate::virtio::gpu::GpuDisplayParameters;
use crate::virtio::gpu::VIRTIO_GPU_MAX_SCANOUTS;
use crate::virtio::resource_bridge::BufferInfo;
use crate::virtio::resource_bridge::PlaneInfo;
use crate::virtio::resource_bridge::ResourceInfo;
use crate::virtio::resource_bridge::ResourceResponse;
use crate::virtio::SharedMemoryMapper;

pub fn to_rutabaga_descriptor(s: SafeDescriptor) -> RutabagaDescriptor {
    // SAFETY:
    // Safe because we own the SafeDescriptor at this point.
    unsafe { RutabagaDescriptor::from_raw_descriptor(s.into_raw_descriptor()) }
}

fn to_safe_descriptor(r: RutabagaDescriptor) -> SafeDescriptor {
    // SAFETY:
    // Safe because we own the SafeDescriptor at this point.
    unsafe { SafeDescriptor::from_raw_descriptor(r.into_raw_descriptor()) }
}

struct VirtioGpuResource {
    resource_id: u32,
    width: u32,
    height: u32,
    size: u64,
    shmem_offset: Option<u64>,
    scanout_data: Option<VirtioScanoutBlobData>,
    /// Maps display `surface_id` to `import_id`.
    display_import: Map<u32, u32>,
    rutabaga_external_mapping: bool,
    guest_cpu_mappable: bool,

    // Only saved for snapshotting, so that we can re-attach backing iovecs with the correct new
    // host addresses.
    backing_iovecs: Option<Vec<(GuestAddress, usize)>>,
}

#[derive(Serialize, Deserialize)]
struct VirtioGpuResourceSnapshot {
    resource_id: u32,
    width: u32,
    height: u32,
    size: u64,

    backing_iovecs: Option<Vec<(GuestAddress, usize)>>,
    shmem_offset: Option<u64>,
    scanout_data: Option<VirtioScanoutBlobData>,
    guest_cpu_mappable: bool,
}

impl VirtioGpuResource {
    /// Creates a new VirtioGpuResource with the given metadata.  Width and height are used by the
    /// display, while size is useful for hypervisor mapping.
    pub fn new(
        resource_id: u32,
        width: u32,
        height: u32,
        size: u64,
        guest_cpu_mappable: bool,
        backing_iovecs: Option<Vec<(GuestAddress, usize)>>,
    ) -> VirtioGpuResource {
        VirtioGpuResource {
            resource_id,
            width,
            height,
            size,
            shmem_offset: None,
            scanout_data: None,
            display_import: Map::new(),
            rutabaga_external_mapping: false,
            guest_cpu_mappable,
            backing_iovecs,
        }
    }

    fn snapshot(&self) -> VirtioGpuResourceSnapshot {
        // Only the 2D backend is fully supported and it doesn't use these fields. 3D is WIP.
        assert!(self.display_import.is_empty());

        VirtioGpuResourceSnapshot {
            resource_id: self.resource_id,
            width: self.width,
            height: self.height,
            size: self.size,
            backing_iovecs: self.backing_iovecs.clone(),
            shmem_offset: self.shmem_offset,
            scanout_data: self.scanout_data,
            guest_cpu_mappable: self.guest_cpu_mappable,
        }
    }

    fn restore(s: VirtioGpuResourceSnapshot) -> Self {
        let mut resource = VirtioGpuResource::new(
            s.resource_id,
            s.width,
            s.height,
            s.size,
            s.guest_cpu_mappable,
            s.backing_iovecs,
        );
        resource.scanout_data = s.scanout_data;
        resource
    }
}

struct VirtioGpuScanout {
    width: u32,
    height: u32,
    scanout_type: SurfaceType,
    // If this scanout is a primary scanout, the scanout id.
    scanout_id: Option<u32>,
    // If this scanout is a primary scanout, the display properties.
    display_params: Option<GpuDisplayParameters>,
    // If this scanout is a cursor scanout, the scanout that this is cursor is overlayed onto.
    parent_surface_id: Option<u32>,

    surface_id: Option<u32>,
    parent_scanout_id: Option<u32>,

    resource_id: Option<NonZeroU32>,
    position: Option<(u32, u32)>,
}

#[derive(Serialize, Deserialize)]
struct VirtioGpuScanoutSnapshot {
    width: u32,
    height: u32,
    scanout_type: SurfaceType,
    scanout_id: Option<u32>,
    display_params: Option<GpuDisplayParameters>,

    // The surface IDs aren't guest visible. Instead of storing them and then having to fix up
    // `gpu_display` internals, we'll allocate new ones on restore. So, we just need to store
    // whether a surface was allocated and the parent's scanout ID.
    has_surface: bool,
    parent_scanout_id: Option<u32>,

    resource_id: Option<NonZeroU32>,
    position: Option<(u32, u32)>,
}

impl VirtioGpuScanout {
    fn new_primary(scanout_id: u32, params: GpuDisplayParameters) -> VirtioGpuScanout {
        let (width, height) = params.get_virtual_display_size();
        VirtioGpuScanout {
            width,
            height,
            scanout_type: SurfaceType::Scanout,
            scanout_id: Some(scanout_id),
            display_params: Some(params),
            parent_surface_id: None,
            surface_id: None,
            parent_scanout_id: None,
            resource_id: None,
            position: None,
        }
    }

    fn new_cursor() -> VirtioGpuScanout {
        // Per virtio spec: "The mouse cursor image is a normal resource, except that it must be
        // 64x64 in size."
        VirtioGpuScanout {
            width: 64,
            height: 64,
            scanout_type: SurfaceType::Cursor,
            scanout_id: None,
            display_params: None,
            parent_surface_id: None,
            surface_id: None,
            parent_scanout_id: None,
            resource_id: None,
            position: None,
        }
    }

    fn snapshot(&self) -> VirtioGpuScanoutSnapshot {
        VirtioGpuScanoutSnapshot {
            width: self.width,
            height: self.height,
            has_surface: self.surface_id.is_some(),
            resource_id: self.resource_id,
            scanout_type: self.scanout_type,
            scanout_id: self.scanout_id,
            display_params: self.display_params.clone(),
            parent_scanout_id: self.parent_scanout_id,
            position: self.position,
        }
    }

    fn restore(
        &mut self,
        snapshot: VirtioGpuScanoutSnapshot,
        parent_surface_id: Option<u32>,
        display: &Rc<RefCell<GpuDisplay>>,
    ) -> VirtioGpuResult {
        // Scanouts are mainly controlled by the host, we just need to make sure it looks same,
        // restore the resource_id association, and create a surface in the display.

        assert_eq!(self.width, snapshot.width);
        assert_eq!(self.height, snapshot.height);
        assert_eq!(self.scanout_type, snapshot.scanout_type);
        assert_eq!(self.scanout_id, snapshot.scanout_id);
        assert_eq!(self.display_params, snapshot.display_params);

        self.resource_id = snapshot.resource_id;
        if snapshot.has_surface {
            self.create_surface(display, parent_surface_id, None)?;
        } else {
            self.release_surface(display);
        }
        if let Some((x, y)) = snapshot.position {
            self.set_position(display, x, y)?;
        }

        Ok(OkNoData)
    }

    fn will_recreate_surface(
        &self,
        new_parent_surface_id: Option<u32>,
        new_scanout_rect: Option<virtio_gpu_rect>,
    ) -> bool {
        self.surface_id.is_none()
            || self.parent_surface_id != new_parent_surface_id
            || new_scanout_rect.is_some_and(|rect| {
                self.width != rect.width.to_native() || self.height != rect.height.to_native()
            })
    }

    fn create_surface(
        &mut self,
        display: &Rc<RefCell<GpuDisplay>>,
        new_parent_surface_id: Option<u32>,
        new_scanout_rect: Option<virtio_gpu_rect>,
    ) -> VirtioGpuResult {
        let need_to_create = self.will_recreate_surface(new_parent_surface_id, new_scanout_rect);

        if let Some(new_scanout_rect) = new_scanout_rect {
            // The guest may request a new scanout size when modesetting happens (i.e. display
            // resolution change). Detect when that happens and re-allocate a surface with the new
            // size.
            //
            // Note that we do NOT update |self.display_params|, which is sourced from user input
            // (initial display parameters), and (as of the time of writing) only matters to EDID
            // information. EDID info shall remain the same for a given display even if the active
            // resolution has changed.
            self.width = new_scanout_rect.width.to_native();
            self.height = new_scanout_rect.height.to_native();
        }

        if !need_to_create {
            return Ok(OkNoData);
        }

        self.release_surface(display);

        let mut display = display.borrow_mut();

        let display_params = match self.display_params.clone() {
            Some(mut params) => {
                // The sizes in |self.display_params| doesn't necessarily match the requested
                // surface size (see above note about when guest modesetting happens). Always
                // override display mode to match the requested size.
                params.mode = DisplayMode::Windowed(self.width, self.height);
                params
            }
            None => {
                DisplayParameters::default_with_mode(DisplayMode::Windowed(self.width, self.height))
            }
        };
        let surface_id = display.create_surface(
            new_parent_surface_id,
            self.scanout_id,
            &display_params,
            self.scanout_type,
        )?;

        self.surface_id = Some(surface_id);
        self.parent_surface_id = new_parent_surface_id;

        Ok(OkNoData)
    }

    fn release_surface(&mut self, display: &Rc<RefCell<GpuDisplay>>) {
        if let Some(surface_id) = self.surface_id {
            display.borrow_mut().release_surface(surface_id);
        }

        self.surface_id = None;
        self.parent_surface_id = None;
    }

    fn set_mouse_mode(
        &mut self,
        display: &Rc<RefCell<GpuDisplay>>,
        mouse_mode: MouseMode,
    ) -> VirtioGpuResult {
        if let Some(surface_id) = self.surface_id {
            display
                .borrow_mut()
                .set_mouse_mode(surface_id, mouse_mode)?;
        }
        Ok(OkNoData)
    }

    fn set_position(
        &mut self,
        display: &Rc<RefCell<GpuDisplay>>,
        x: u32,
        y: u32,
    ) -> VirtioGpuResult {
        if let Some(surface_id) = self.surface_id {
            display.borrow_mut().set_position(surface_id, x, y)?;
        }
        self.position = Some((x, y));
        Ok(OkNoData)
    }

    fn commit(&self, display: &Rc<RefCell<GpuDisplay>>) -> VirtioGpuResult {
        if let Some(surface_id) = self.surface_id {
            display.borrow_mut().commit(surface_id)?;
        }
        Ok(OkNoData)
    }

    fn flush(
        &mut self,
        display: &Rc<RefCell<GpuDisplay>>,
        resource: &mut VirtioGpuResource,
        rutabaga: &mut Rutabaga,
    ) -> VirtioGpuResult {
        let surface_id = match self.surface_id {
            Some(id) => id,
            _ => return Ok(OkNoData),
        };

        if let Some(import_id) =
            VirtioGpuScanout::import_resource_to_display(display, surface_id, resource, rutabaga)
        {
            display
                .borrow_mut()
                .flip_to(surface_id, import_id, None, None, None)
                .map_err(|e| {
                    error!("flip_to failed: {:#}", e);
                    ErrUnspec
                })?;
            return Ok(OkNoData);
        }

        // Import failed, fall back to a copy.
        let mut display = display.borrow_mut();

        // Prevent overwriting a buffer that is currently being used by the compositor.
        if display.next_buffer_in_use(surface_id) {
            return Ok(OkNoData);
        }

        let fb = display
            .framebuffer_region(surface_id, 0, 0, self.width, self.height)
            .ok_or(ErrUnspec)?;

        let mut transfer = Transfer3D::new_2d(0, 0, self.width, self.height, 0);
        transfer.stride = fb.stride();
        let fb_slice = fb.as_volatile_slice();
        let buf = IoSliceMut::new(
            // SAFETY: trivially safe
            unsafe { std::slice::from_raw_parts_mut(fb_slice.as_mut_ptr(), fb_slice.size()) },
        );
        rutabaga.transfer_read(0, resource.resource_id, transfer, Some(buf))?;

        display.flip(surface_id);
        Ok(OkNoData)
    }

    fn import_resource_to_display(
        display: &Rc<RefCell<GpuDisplay>>,
        surface_id: u32,
        resource: &mut VirtioGpuResource,
        rutabaga: &mut Rutabaga,
    ) -> Option<u32> {
        if let Some(&import_id) = resource.display_import.get(&surface_id) {
            return Some(import_id);
        }
        let blob = rutabaga.export_blob(resource.resource_id).ok()?;

        let handle = match blob {
            RutabagaHandle::AhbInfo(info) => {
                let import_id = display
                    .borrow_mut()
                    .import_resource(
                        surface_id,
                        DisplayExternalResourceImport::AHardwareBuffer { info },
                    )
                    .ok()?;
                resource.display_import.insert(surface_id, import_id);
                return Some(import_id);
            }
            other => RutabagaMagmaHandle::try_from(other).ok()?,
        };
        if handle.handle_type != rutabaga_gfx::RUTABAGA_HANDLE_TYPE_MEM_DMABUF {
            return None;
        }
        let dmabuf = to_safe_descriptor(handle.os_handle);

        let (width, height, format, stride, offset, modifier) = match resource.scanout_data {
            Some(data) => (
                data.width,
                data.height,
                data.drm_format,
                data.strides[0],
                data.offsets[0],
                DRM_FORMAT_MOD_INVALID,
            ),
            None => {
                let query = rutabaga.resource3d_info(resource.resource_id).ok()?;
                (
                    resource.width,
                    resource.height,
                    query.drm_fourcc,
                    query.strides[0],
                    query.offsets[0],
                    query.modifier,
                )
            }
        };

        let import_id = display
            .borrow_mut()
            .import_resource(
                surface_id,
                DisplayExternalResourceImport::Dmabuf {
                    descriptor: &dmabuf,
                    offset,
                    stride,
                    modifiers: modifier,
                    width,
                    height,
                    fourcc: format,
                },
            )
            .ok()?;
        resource.display_import.insert(surface_id, import_id);
        Some(import_id)
    }
}

/// Pending state of the `VIRTIO_GPU_EVENT_DISPLAY` config event.
///
/// The guest reads `events_read`, queries the display info and then writes `events_clear`. A
/// display change landing between that read and write must stay pending, or the guest never learns
/// about it. So the event is a generation counter, and `events_clear` only acknowledges the
/// generation the guest saw in `events_read`.
#[derive(Default)]
pub struct DisplayEvent {
    /// Incremented on every display change.
    generation: AtomicU64,
    /// Generation current when the guest last read `events_read`.
    observed: AtomicU64,
    /// Generation last acknowledged by the guest through `events_clear`.
    acked: AtomicU64,
}

impl DisplayEvent {
    /// Records a display change to report to the guest.
    pub fn signal(&self) {
        self.generation.fetch_add(1, Ordering::SeqCst);
    }

    /// Returns whether there is a display change the guest has not acknowledged.
    pub fn is_pending(&self) -> bool {
        self.generation.load(Ordering::SeqCst) != self.acked.load(Ordering::SeqCst)
    }

    /// Records the current generation for a later `events_clear` and returns whether it is
    /// pending (called when the guest reads `events_read`). Both come from a single load of the
    /// generation, so the guest acknowledges exactly the state reported to it.
    pub fn observe_and_is_pending(&self) -> bool {
        let generation = self.generation.load(Ordering::SeqCst);
        self.observed.store(generation, Ordering::SeqCst);
        generation != self.acked.load(Ordering::SeqCst)
    }

    /// Acknowledges up to the generation last seen by `observe_and_is_pending` (called when the
    /// guest writes `VIRTIO_GPU_EVENT_DISPLAY` to `events_clear`).
    pub fn acknowledge_observed(&self) {
        self.acked
            .fetch_max(self.observed.load(Ordering::SeqCst), Ordering::SeqCst);
    }

    /// Clears any pending display event (e.g. on device reset).
    pub fn clear(&self) {
        let generation = self.generation.load(Ordering::SeqCst);
        self.observed.store(generation, Ordering::SeqCst);
        self.acked.store(generation, Ordering::SeqCst);
    }

    /// Restores the pending state from a snapshot, which only stores a `bool`.
    ///
    /// When `pending` is `true`, `observed` stays behind `generation`, so an `events_clear` in
    /// flight across snapshot/restore does not drop the event.
    fn set_pending(&self, pending: bool) {
        if pending == self.is_pending() {
            return;
        }
        if pending {
            self.signal();
        } else {
            self.clear();
        }
    }
}

/// Handles functionality related to displays, input events and hypervisor memory management.
pub struct VirtioGpu {
    display: Rc<RefCell<GpuDisplay>>,
    scanouts: Map<u32, VirtioGpuScanout>,
    scanouts_updated: Arc<DisplayEvent>,
    cursor_scanout: VirtioGpuScanout,
    mapper: Arc<Mutex<Option<Box<dyn SharedMemoryMapper>>>>,
    rutabaga: Rutabaga,
    resources: Map<u32, VirtioGpuResource>,
    context_ids: Set<u32>,
    external_blob: bool,
    fixed_blob_mapping: bool,
    udmabuf_driver: Option<UdmabufDriver>,
    snapshot_scratch_directory: Option<PathBuf>,
    deferred_snapshot_load: Option<VirtioGpuSnapshot>,
}

// Only the 2D mode is supported. Notes on `VirtioGpu` fields:
//
//   * display: re-initialized from scratch using the scanout snapshots
//   * scanouts: snapshot'd
//   * scanouts_updated: snapshot'd
//   * cursor_scanout: snapshot'd
//   * mapper: not needed for 2d mode
//   * rutabaga: re-initialized from scatch using the resource snapshots
//   * resources: snapshot'd
//   * external_blob: not needed for 2d mode
//   * udmabuf_driver: not needed for 2d mode
#[derive(Serialize, Deserialize)]
pub struct VirtioGpuSnapshot {
    scanouts: Map<u32, VirtioGpuScanoutSnapshot>,
    scanouts_updated: bool,
    cursor_scanout: VirtioGpuScanoutSnapshot,
    rutabaga: DirectorySnapshot,
    resources: Map<u32, VirtioGpuResourceSnapshot>,
    #[serde(default)]
    context_ids: Set<u32>,
}

#[derive(Serialize, Deserialize)]
struct RutabagaResourceSnapshotSerializable {
    resource_id: u32,

    width: u32,
    height: u32,
    host_mem_size: usize,

    backing_iovecs: Option<Vec<(GuestAddress, usize)>>,
    component_mask: u8,
    size: u64,
}

fn sglist_to_rutabaga_iovecs(
    vecs: &[(GuestAddress, usize)],
    mem: &GuestMemory,
) -> Result<Vec<RutabagaIovec>, ()> {
    if vecs
        .iter()
        .any(|&(addr, len)| mem.get_slice_at_addr(addr, len).is_err())
    {
        return Err(());
    }

    let mut rutabaga_iovecs: Vec<RutabagaIovec> = Vec::new();
    for &(addr, len) in vecs {
        let slice = mem.get_slice_at_addr(addr, len).unwrap();
        rutabaga_iovecs.push(RutabagaIovec {
            base: slice.as_mut_ptr() as *mut c_void,
            len,
        });
    }
    Ok(rutabaga_iovecs)
}

pub enum ProcessDisplayResult {
    Success,
    CloseRequested,
    Error(GpuDisplayError),
}

impl VirtioGpu {
    /// Creates a new instance of the VirtioGpu state tracker.
    pub fn new(
        display: GpuDisplay,
        display_params: Vec<GpuDisplayParameters>,
        display_event: Arc<DisplayEvent>,
        rutabaga: Rutabaga,
        mapper: Arc<Mutex<Option<Box<dyn SharedMemoryMapper>>>>,
        external_blob: bool,
        fixed_blob_mapping: bool,
        udmabuf: bool,
        snapshot_scratch_directory: Option<PathBuf>,
    ) -> Option<VirtioGpu> {
        let mut udmabuf_driver = None;
        if udmabuf {
            udmabuf_driver = Some(
                UdmabufDriver::new()
                    .map_err(|e| error!("failed to initialize udmabuf: {}", e))
                    .ok()?,
            );
        }

        let scanouts = display_params
            .iter()
            .enumerate()
            .map(|(display_index, display_param)| {
                (
                    display_index as u32,
                    VirtioGpuScanout::new_primary(display_index as u32, display_param.clone()),
                )
            })
            .collect::<Map<_, _>>();
        let cursor_scanout = VirtioGpuScanout::new_cursor();

        Some(VirtioGpu {
            display: Rc::new(RefCell::new(display)),
            scanouts,
            scanouts_updated: display_event,
            cursor_scanout,
            mapper,
            rutabaga,
            resources: Default::default(),
            context_ids: Default::default(),
            external_blob,
            fixed_blob_mapping,
            udmabuf_driver,
            deferred_snapshot_load: None,
            snapshot_scratch_directory,
        })
    }

    /// Imports the event device
    pub fn import_event_device(&mut self, event_device: EventDevice) -> VirtioGpuResult {
        let mut display = self.display.borrow_mut();
        let _event_device_id = display.import_event_device(event_device)?;
        Ok(OkNoData)
    }

    /// Gets a reference to the display passed into `new`.
    pub fn display(&mut self) -> &Rc<RefCell<GpuDisplay>> {
        &self.display
    }

    /// Gets the list of supported display resolutions as a slice of `(width, height, enabled)`
    /// tuples.
    pub fn display_info(&self) -> Vec<(u32, u32, bool)> {
        (0..VIRTIO_GPU_MAX_SCANOUTS)
            .map(|scanout_id| scanout_id as u32)
            .map(|scanout_id| {
                self.scanouts
                    .get(&scanout_id)
                    .map_or((0, 0, false), |scanout| {
                        (scanout.width, scanout.height, true)
                    })
            })
            .collect::<Vec<_>>()
    }

    // Connects new displays to the device.
    fn add_displays(&mut self, displays: Vec<DisplayParameters>) -> GpuControlResult {
        let requested_num_scanouts = self.scanouts.len() + displays.len();
        if requested_num_scanouts > VIRTIO_GPU_MAX_SCANOUTS {
            return GpuControlResult::TooManyDisplays {
                allowed: VIRTIO_GPU_MAX_SCANOUTS,
                requested: requested_num_scanouts,
            };
        }

        let mut available_scanout_ids = (0..VIRTIO_GPU_MAX_SCANOUTS)
            .map(|s| s as u32)
            .collect::<Set<u32>>();

        self.scanouts.keys().for_each(|scanout_id| {
            available_scanout_ids.remove(scanout_id);
        });

        for display_params in displays.into_iter() {
            let new_scanout_id = *available_scanout_ids.iter().next().unwrap();
            available_scanout_ids.remove(&new_scanout_id);

            self.scanouts.insert(
                new_scanout_id,
                VirtioGpuScanout::new_primary(new_scanout_id, display_params),
            );
        }

        self.scanouts_updated.signal();

        GpuControlResult::DisplaysUpdated
    }

    /// Returns the list of displays currently connected to the device.
    fn list_displays(&self) -> GpuControlResult {
        GpuControlResult::DisplayList {
            displays: self
                .scanouts
                .iter()
                .filter_map(|(scanout_id, scanout)| {
                    scanout
                        .display_params
                        .as_ref()
                        .cloned()
                        .map(|display_params| (*scanout_id, display_params))
                })
                .collect(),
        }
    }

    /// Removes the specified displays from the device.
    fn remove_displays(&mut self, display_ids: Vec<u32>) -> GpuControlResult {
        for display_id in display_ids {
            if let Some(mut scanout) = self.scanouts.remove(&display_id) {
                // Release the cursor along with the display it is on.
                if self.cursor_scanout.parent_scanout_id == Some(display_id) {
                    self.cursor_scanout.release_surface(&self.display);
                    self.cursor_scanout.resource_id = None;
                    self.cursor_scanout.parent_scanout_id = None;
                }
                scanout.release_surface(&self.display);
            } else {
                return GpuControlResult::NoSuchDisplay { display_id };
            }
        }

        self.scanouts_updated.signal();
        GpuControlResult::DisplaysUpdated
    }

    fn set_display_mouse_mode(
        &mut self,
        display_id: u32,
        mouse_mode: MouseMode,
    ) -> GpuControlResult {
        match self.scanouts.get_mut(&display_id) {
            Some(scanout) => match scanout.set_mouse_mode(&self.display, mouse_mode) {
                Ok(_) => GpuControlResult::DisplayMouseModeSet,
                Err(e) => GpuControlResult::ErrString(e.to_string()),
            },
            None => GpuControlResult::NoSuchDisplay { display_id },
        }
    }

    /// Performs the given command to interact with or modify the device.
    pub fn process_gpu_control_command(&mut self, cmd: GpuControlCommand) -> GpuControlResult {
        match cmd {
            GpuControlCommand::AddDisplays { displays } => self.add_displays(displays),
            GpuControlCommand::ListDisplays => self.list_displays(),
            GpuControlCommand::RemoveDisplays { display_ids } => self.remove_displays(display_ids),
            GpuControlCommand::SetDisplayMouseMode {
                display_id,
                mouse_mode,
            } => self.set_display_mouse_mode(display_id, mouse_mode),
        }
    }

    /// Processes the internal `display` events and returns `true` if any display was closed.
    pub fn process_display(&mut self) -> ProcessDisplayResult {
        let mut display = self.display.borrow_mut();
        let result = display.dispatch_events();
        match result {
            Ok(_) => (),
            Err(e) => {
                error!("failed to dispatch events: {}", e);
                return ProcessDisplayResult::Error(e);
            }
        }

        for scanout in self.scanouts.values() {
            let close_requested = scanout
                .surface_id
                .map(|surface_id| display.close_requested(surface_id))
                .unwrap_or(false);

            if close_requested {
                return ProcessDisplayResult::CloseRequested;
            }
        }

        ProcessDisplayResult::Success
    }

    /// Sets the given resource id as the source of scanout to the display.
    pub fn set_scanout(
        &mut self,
        scanout_rect: virtio_gpu_rect,
        scanout_id: u32,
        resource_id: u32,
        scanout_data: Option<VirtioScanoutBlobData>,
    ) -> VirtioGpuResult {
        self.update_scanout_resource(
            SurfaceType::Scanout,
            Some(scanout_rect),
            scanout_id,
            scanout_data,
            resource_id,
        )
    }

    /// If the resource is the scanout resource, flush it to the display.
    pub fn flush_resource(&mut self, resource_id: u32) -> VirtioGpuResult {
        if resource_id == 0 {
            return Ok(OkNoData);
        }

        #[cfg(windows)]
        match self.rutabaga.resource_flush(resource_id) {
            Ok(_) => return Ok(OkNoData),
            Err(RutabagaError::MagmaGpuError(RutabagaUnsupported)) => {}
            Err(e) => return Err(ErrRutabaga(e)),
        }

        let resource = self
            .resources
            .get_mut(&resource_id)
            .ok_or(ErrInvalidResourceId)?;

        // `resource_id` has already been verified to be non-zero
        let resource_id = match NonZeroU32::new(resource_id) {
            Some(id) => Some(id),
            None => return Ok(OkNoData),
        };

        for scanout in self.scanouts.values_mut() {
            if scanout.resource_id == resource_id {
                scanout.flush(&self.display, resource, &mut self.rutabaga)?;
            }
        }
        if self.cursor_scanout.resource_id == resource_id {
            self.cursor_scanout
                .flush(&self.display, resource, &mut self.rutabaga)?;
        }

        Ok(OkNoData)
    }

    /// Updates the cursor's memory to the given resource_id, and sets its position to the given
    /// coordinates.
    pub fn update_cursor(
        &mut self,
        resource_id: u32,
        scanout_id: u32,
        x: u32,
        y: u32,
    ) -> VirtioGpuResult {
        self.update_scanout_resource(SurfaceType::Cursor, None, scanout_id, None, resource_id)?;
        if resource_id == 0 {
            // The cursor is disabled, or it is on another scanout and must not move.
            return Ok(OkNoData);
        }

        self.cursor_scanout.set_position(&self.display, x, y)?;

        self.flush_resource(resource_id)
    }

    /// Moves the cursor's position to the given coordinates.
    pub fn move_cursor(&mut self, _scanout_id: u32, x: u32, y: u32) -> VirtioGpuResult {
        self.cursor_scanout.set_position(&self.display, x, y)?;
        self.cursor_scanout.commit(&self.display)?;
        Ok(OkNoData)
    }

    /// Returns a uuid for the resource.
    pub fn resource_assign_uuid(&self, resource_id: u32) -> VirtioGpuResult {
        if !self.resources.contains_key(&resource_id) {
            return Err(ErrInvalidResourceId);
        }

        // TODO(stevensd): use real uuids once the virtio wayland protocol is updated to
        // handle more than 32 bits. For now, the virtwl driver knows that the uuid is
        // actually just the resource id.
        let mut uuid: [u8; 16] = [0; 16];
        for (idx, byte) in resource_id.to_be_bytes().iter().enumerate() {
            uuid[12 + idx] = *byte;
        }
        Ok(OkResourceUuid { uuid })
    }

    /// If supported, export the resource with the given `resource_id` to a file.
    pub fn export_resource(&mut self, resource_id: u32) -> ResourceResponse {
        let handle = match self.rutabaga.export_blob(resource_id) {
            Ok(handle) => {
                let Ok(handle) = RutabagaMagmaHandle::try_from(handle) else {
                    return ResourceResponse::Invalid;
                };
                to_safe_descriptor(handle.os_handle)
            }
            Err(_) => return ResourceResponse::Invalid,
        };

        let q = match self.rutabaga.resource3d_info(resource_id) {
            Ok(query) => query,
            Err(_) => return ResourceResponse::Invalid,
        };

        // Use tracked `guest_cpu_mappable` from `VirtioGpuResource` because `rutabaga` has
        // deprecated and unimplemented the `guest_cpu_mappable` method.
        let guest_cpu_mappable = self
            .resources
            .get(&resource_id)
            .map(|r| r.guest_cpu_mappable)
            .unwrap_or(false);

        ResourceResponse::Resource(ResourceInfo::Buffer(BufferInfo {
            handle,
            planes: [
                PlaneInfo {
                    offset: q.offsets[0],
                    stride: q.strides[0],
                },
                PlaneInfo {
                    offset: q.offsets[1],
                    stride: q.strides[1],
                },
                PlaneInfo {
                    offset: q.offsets[2],
                    stride: q.strides[2],
                },
                PlaneInfo {
                    offset: q.offsets[3],
                    stride: q.strides[3],
                },
            ],
            modifier: q.modifier,
            guest_cpu_mappable,
        }))
    }

    /// If supported, export the fence with the given `fence_id` to a file.
    pub fn export_fence(&mut self, fence_id: u64) -> ResourceResponse {
        match self.rutabaga.export_fence(fence_id) {
            Ok(handle) => ResourceResponse::Resource(ResourceInfo::Fence {
                handle: to_safe_descriptor(handle.os_handle),
            }),
            Err(_) => ResourceResponse::Invalid,
        }
    }

    /// Gets rutabaga's capset information associated with `index`.
    pub fn get_capset_info(&self, index: u32) -> VirtioGpuResult {
        if let Ok((capset_id, version, size)) = self.rutabaga.get_capset_info(index) {
            Ok(OkCapsetInfo {
                capset_id,
                version,
                size,
            })
        } else {
            // Any capset_id > 63 is invalid according to the virtio-gpu spec, so we can
            // intentionally poison the capset without stalling the guest kernel driver.
            base::warn!(
                "virtio-gpu get_capset_info(index={}) failed. intentionally poisoning response",
                index
            );
            Ok(OkCapsetInfo {
                capset_id: u32::MAX,
                version: 0,
                size: 0,
            })
        }
    }

    /// Gets a capset from rutabaga.
    pub fn get_capset(&self, capset_id: u32, version: u32) -> VirtioGpuResult {
        let capset = self.rutabaga.get_capset(capset_id, version)?;
        Ok(OkCapset(capset))
    }

    /// Forces rutabaga to use it's default context.
    pub fn force_ctx_0(&self) {
        self.rutabaga.force_ctx_0()
    }

    /// Creates a fence with the RutabagaFence that can be used to determine when the previous
    /// command completed.
    pub fn create_fence(&mut self, rutabaga_fence: RutabagaFence) -> VirtioGpuResult {
        self.rutabaga.create_fence(rutabaga_fence)?;
        Ok(OkNoData)
    }

    /// Polls the Rutabaga backend.
    pub fn event_poll(&self) {
        self.rutabaga.event_poll();
    }

    /// Gets a pollable eventfd that signals the device to wakeup and poll the
    /// Rutabaga backend.
    pub fn poll_descriptor(&self) -> Option<SafeDescriptor> {
        self.rutabaga.poll_descriptor().map(to_safe_descriptor)
    }

    /// Creates a 3D resource with the given properties and resource_id.
    pub fn resource_create_3d(
        &mut self,
        resource_id: u32,
        resource_create_3d: ResourceCreate3D,
    ) -> VirtioGpuResult {
        self.rutabaga
            .resource_create_3d(resource_id, resource_create_3d)?;

        let resource = VirtioGpuResource::new(
            resource_id,
            resource_create_3d.width,
            resource_create_3d.height,
            0,
            false,
            None,
        );

        // Rely on rutabaga to check for duplicate resource ids.
        self.resources.insert(resource_id, resource);
        Ok(self.result_from_query(resource_id))
    }

    /// Attaches backing memory to the given resource, represented by a `Vec` of `(address, size)`
    /// tuples in the guest's physical address space. Converts to RutabagaIovec from the memory
    /// mapping.
    pub fn attach_backing(
        &mut self,
        resource_id: u32,
        mem: &GuestMemory,
        vecs: Vec<(GuestAddress, usize)>,
    ) -> VirtioGpuResult {
        let resource = self
            .resources
            .get_mut(&resource_id)
            .ok_or(ErrInvalidResourceId)?;

        let rutabaga_iovecs = sglist_to_rutabaga_iovecs(&vecs[..], mem).map_err(|_| ErrUnspec)?;
        self.rutabaga.attach_backing(resource_id, rutabaga_iovecs)?;
        resource.backing_iovecs = Some(vecs);
        Ok(OkNoData)
    }

    /// Detaches any previously attached iovecs from the resource.
    pub fn detach_backing(&mut self, resource_id: u32) -> VirtioGpuResult {
        let resource = self
            .resources
            .get_mut(&resource_id)
            .ok_or(ErrInvalidResourceId)?;

        self.rutabaga.detach_backing(resource_id)?;
        resource.backing_iovecs = None;
        Ok(OkNoData)
    }

    /// Releases guest kernel reference on the resource.
    pub fn unref_resource(&mut self, resource_id: u32) -> VirtioGpuResult {
        let resource = self
            .resources
            .remove(&resource_id)
            .ok_or(ErrInvalidResourceId)?;

        let mut display = self.display.borrow_mut();
        for (surface_id, import_id) in resource.display_import {
            display.release_import(surface_id, import_id);
        }

        if let Some(shmem_offset) = resource.shmem_offset {
            if let Some(mapper) = self.mapper.lock().as_mut() {
                if let Err(e) = mapper.remove_mapping(shmem_offset) {
                    error!("failed to remove memory mapping: {:#}", e);
                }
            }
        }

        if resource.rutabaga_external_mapping {
            if let Err(e) = self.rutabaga.unmap(resource_id) {
                error!(
                    "failed to unmap resource {} from rutabaga: {:#}",
                    resource_id, e
                );
            }
        }

        self.rutabaga.unref_resource(resource_id)?;
        Ok(OkNoData)
    }

    /// Copies data to host resource from the attached iovecs. Can also be used to flush caches.
    pub fn transfer_write(
        &mut self,
        ctx_id: u32,
        resource_id: u32,
        transfer: Transfer3D,
    ) -> VirtioGpuResult {
        self.rutabaga
            .transfer_write(ctx_id, resource_id, transfer, None)?;
        Ok(OkNoData)
    }

    /// Copies data from the host resource to:
    ///    1) To the optional volatile slice
    ///    2) To the host resource's attached iovecs
    ///
    /// Can also be used to invalidate caches.
    pub fn transfer_read(
        &mut self,
        ctx_id: u32,
        resource_id: u32,
        transfer: Transfer3D,
        buf: Option<VolatileSlice>,
    ) -> VirtioGpuResult {
        let buf = buf.map(|vs| {
            IoSliceMut::new(
                // SAFETY: trivially safe
                unsafe { std::slice::from_raw_parts_mut(vs.as_mut_ptr(), vs.size()) },
            )
        });
        self.rutabaga
            .transfer_read(ctx_id, resource_id, transfer, buf)?;
        Ok(OkNoData)
    }

    /// Creates a blob resource using rutabaga.
    pub fn resource_create_blob(
        &mut self,
        ctx_id: u32,
        resource_id: u32,
        resource_create_blob: ResourceCreateBlob,
        vecs: Vec<(GuestAddress, usize)>,
        mem: &GuestMemory,
    ) -> VirtioGpuResult {
        let mut descriptor = None;
        let mut rutabaga_iovecs = None;
        let mut backing_iovecs = None;

        if resource_create_blob.blob_flags & VIRTIO_GPU_BLOB_FLAG_CREATE_GUEST_HANDLE != 0 {
            descriptor = match self.udmabuf_driver {
                Some(ref driver) => Some(driver.create_udmabuf(mem, &vecs[..])?),
                None => return Err(ErrUnspec),
            }
        } else if resource_create_blob.blob_mem != VIRTIO_GPU_BLOB_MEM_HOST3D {
            rutabaga_iovecs =
                Some(sglist_to_rutabaga_iovecs(&vecs[..], mem).map_err(|_| ErrUnspec)?);
            backing_iovecs = Some(vecs);
        }

        self.rutabaga.resource_create_blob(
            ctx_id,
            resource_id,
            resource_create_blob,
            rutabaga_iovecs,
            descriptor.map(|descriptor| {
                RutabagaMagmaHandle {
                    os_handle: to_rutabaga_descriptor(descriptor),
                    handle_type: RUTABAGA_HANDLE_TYPE_MEM_DMABUF,
                }
                .into()
            }),
        )?;

        let guest_cpu_mappable =
            (resource_create_blob.blob_flags & VIRTIO_GPU_BLOB_FLAG_USE_MAPPABLE) != 0;
        let resource = VirtioGpuResource::new(
            resource_id,
            0,
            0,
            resource_create_blob.size,
            guest_cpu_mappable,
            backing_iovecs,
        );

        // Rely on rutabaga to check for duplicate resource ids.
        self.resources.insert(resource_id, resource);
        Ok(self.result_from_query(resource_id))
    }

    /// Uses the hypervisor to map the rutabaga blob resource.
    ///
    /// When sandboxing is disabled, external_blob is unset and opaque fds are mapped by
    /// rutabaga as ExternalMapping.
    /// When sandboxing is enabled, external_blob is set and opaque fds must be mapped in the
    /// hypervisor process by Vulkano using metadata provided by Rutabaga::vulkan_info().
    pub fn resource_map_blob(
        &mut self,
        resource_id: u32,
        offset: u64,
    ) -> anyhow::Result<GpuResponse> {
        let resource = self
            .resources
            .get_mut(&resource_id)
            .with_context(|| format!("can't find the resource with id {resource_id}"))
            .context(ErrInvalidResourceId)?;

        let map_info = self
            .rutabaga
            .map_info(resource_id)
            .context("failed to retrieve the map info for the resource")
            .context(ErrUnspec)?;

        let mut source: Option<VmMemorySource> = None;
        if let Ok(export) = self.rutabaga.export_blob(resource_id) {
            let export = RutabagaMagmaHandle::try_from(export)
                .context("failed to retrieve the handle info")
                .context(ErrUnspec)?;
            // Prefer descriptor handling even in the presence `vulkan_info` to avoid
            // the need for a vulkan instance in the main crosvm process.
            if export.handle_type != RUTABAGA_HANDLE_TYPE_MEM_OPAQUE_FD {
                source = Some(VmMemorySource::Descriptor {
                    descriptor: to_safe_descriptor(export.os_handle),
                    offset: 0,
                    size: resource.size,
                });
            } else if let Ok(vulkan_info) = self.rutabaga.vulkan_info(resource_id) {
                source = Some(VmMemorySource::Vulkan {
                    descriptor: to_safe_descriptor(export.os_handle),
                    handle_type: export.handle_type,
                    memory_idx: vulkan_info.memory_idx,
                    device_uuid: vulkan_info.device_id.device_uuid,
                    driver_uuid: vulkan_info.device_id.driver_uuid,
                    size: resource.size,
                });
            }
        }

        // fallback to ExternalMapping via rutabaga if sandboxing (hence external_blob) and fixed
        // mapping are both disabled as neither is currently compatible.
        if source.is_none() {
            anyhow::ensure!(
                !self.external_blob,
                "can't fallback to external mapping with external blob enabled"
            );
            anyhow::ensure!(
                !self.fixed_blob_mapping,
                "can't fallback to external mapping with fixed blob mapping enabled"
            );

            let mapping = self.rutabaga.map(resource_id).map_err(|e| {
                anyhow::anyhow!("failed to map via rutabaga").context(GpuResponse::ErrRutabaga(e))
            })?;
            // resources mapped via rutabaga must also be marked for unmap via rutabaga.
            resource.rutabaga_external_mapping = true;
            source = Some(VmMemorySource::ExternalMapping {
                ptr: mapping.ptr,
                size: mapping.size,
            });
        };

        let prot = match map_info & RUTABAGA_MAP_ACCESS_MASK {
            RUTABAGA_MAP_ACCESS_READ => Protection::read(),
            RUTABAGA_MAP_ACCESS_WRITE => Protection::write(),
            RUTABAGA_MAP_ACCESS_RW => Protection::read_write(),
            access_flags => {
                return Err(anyhow::anyhow!(
                    "unrecognized access flags {:#x}",
                    access_flags
                ))
                .context(ErrUnspec)
            }
        };

        let cache = if cfg!(feature = "noncoherent-dma")
            && map_info & RUTABAGA_MAP_CACHE_MASK != RUTABAGA_MAP_CACHE_CACHED
        {
            MemCacheType::CacheNonCoherent
        } else {
            MemCacheType::CacheCoherent
        };

        self.mapper
            .lock()
            .as_mut()
            .expect("No backend request connection found")
            .add_mapping(source.unwrap(), offset, prot, cache)
            .context("failed to add the memory mapping")
            .context(ErrUnspec)?;

        resource.shmem_offset = Some(offset);
        // Access flags not a part of the virtio-gpu spec.
        Ok(OkMapInfo {
            map_info: map_info & RUTABAGA_MAP_CACHE_MASK,
        })
    }

    /// Uses the hypervisor to unmap the blob resource.
    pub fn resource_unmap_blob(&mut self, resource_id: u32) -> VirtioGpuResult {
        let resource = self
            .resources
            .get_mut(&resource_id)
            .ok_or(ErrInvalidResourceId)?;

        let shmem_offset = resource.shmem_offset.ok_or(ErrUnspec)?;
        self.mapper
            .lock()
            .as_mut()
            .expect("No backend request connection found")
            .remove_mapping(shmem_offset)
            .map_err(|_| ErrUnspec)?;
        resource.shmem_offset = None;

        if resource.rutabaga_external_mapping {
            self.rutabaga.unmap(resource_id)?;
            resource.rutabaga_external_mapping = false;
        }

        Ok(OkNoData)
    }

    /// Gets the EDID for the specified scanout ID. If that scanout is not enabled, it would return
    /// the EDID of a default display.
    pub fn get_edid(&self, scanout_id: u32) -> VirtioGpuResult {
        let display_info = match self.scanouts.get(&scanout_id) {
            Some(scanout) => {
                // Primary scanouts should always have display params.
                let params = scanout.display_params.as_ref().unwrap();
                DisplayInfo::new(params)
            }
            None => DisplayInfo::new(&Default::default()),
        };
        EdidBytes::new(&display_info)
    }

    /// Creates a rutabaga context.
    pub fn create_context(
        &mut self,
        ctx_id: u32,
        context_init: u32,
        context_name: Option<&str>,
    ) -> VirtioGpuResult {
        self.rutabaga
            .create_context(ctx_id, context_init, context_name)?;
        self.context_ids.insert(ctx_id);
        Ok(OkNoData)
    }

    /// Destroys a rutabaga context.
    pub fn destroy_context(&mut self, ctx_id: u32) -> VirtioGpuResult {
        self.rutabaga.destroy_context(ctx_id)?;
        self.context_ids.remove(&ctx_id);
        Ok(OkNoData)
    }

    /// Attaches a resource to a rutabaga context.
    pub fn context_attach_resource(&mut self, ctx_id: u32, resource_id: u32) -> VirtioGpuResult {
        self.rutabaga.context_attach_resource(ctx_id, resource_id)?;
        Ok(OkNoData)
    }

    /// Detaches a resource from a rutabaga context.
    pub fn context_detach_resource(&mut self, ctx_id: u32, resource_id: u32) -> VirtioGpuResult {
        self.rutabaga.context_detach_resource(ctx_id, resource_id)?;
        Ok(OkNoData)
    }

    /// Submits a command buffer to a rutabaga context.
    pub fn submit_command(
        &mut self,
        ctx_id: u32,
        commands: &mut [u8],
        fence_ids: &[u64],
    ) -> VirtioGpuResult {
        self.rutabaga.submit_command(ctx_id, commands, fence_ids)?;
        Ok(OkNoData)
    }

    // Non-public function -- no doc comment needed!
    fn result_from_query(&mut self, resource_id: u32) -> GpuResponse {
        match self.rutabaga.resource3d_info(resource_id) {
            Ok(query) => {
                let mut plane_info = Vec::with_capacity(4);
                for plane_index in 0..4 {
                    plane_info.push(GpuResponsePlaneInfo {
                        stride: query.strides[plane_index],
                        offset: query.offsets[plane_index],
                    });
                }
                let format_modifier = query.modifier;
                OkResourcePlaneInfo {
                    format_modifier,
                    plane_info,
                }
            }
            Err(_) => OkNoData,
        }
    }

    fn sync_cursor_with_scanout(
        &mut self,
        scanout_id: u32,
        scanout_surface_id: Option<u32>,
    ) -> VirtioGpuResult {
        if self.cursor_scanout.parent_scanout_id != Some(scanout_id)
            || self.cursor_scanout.parent_surface_id == scanout_surface_id
        {
            return Ok(OkNoData);
        }

        let Some(cursor_res_id) = self.cursor_scanout.resource_id else {
            return Ok(OkNoData);
        };
        let Some(cursor_resource) = self.resources.get_mut(&cursor_res_id.get()) else {
            self.cursor_scanout.resource_id = None;
            self.cursor_scanout.parent_scanout_id = None;
            return Ok(OkNoData);
        };

        self.cursor_scanout
            .create_surface(&self.display, scanout_surface_id, None)?;
        if let Some((x, y)) = self.cursor_scanout.position {
            self.cursor_scanout.set_position(&self.display, x, y)?;
        }
        self.cursor_scanout
            .flush(&self.display, cursor_resource, &mut self.rutabaga)
    }

    fn update_scanout_resource(
        &mut self,
        scanout_type: SurfaceType,
        scanout_rect: Option<virtio_gpu_rect>,
        scanout_id: u32,
        scanout_data: Option<VirtioScanoutBlobData>,
        resource_id: u32,
    ) -> VirtioGpuResult {
        if scanout_id as usize >= VIRTIO_GPU_MAX_SCANOUTS {
            return Err(ErrInvalidScanoutId);
        }

        // Virtio spec: "The driver can use resource_id = 0 to disable a scanout."
        //
        // This does not require the scanout to still exist: the guest may disable a scanout after
        // the host has already removed the display, e.g. while handling a display hotplug.
        if resource_id == 0 {
            match scanout_type {
                SurfaceType::Cursor => {
                    // All scanouts share one cursor, so only disable it from the scanout it is on.
                    if self.cursor_scanout.parent_scanout_id == Some(scanout_id) {
                        if self.cursor_scanout.resource_id.take().is_some() {
                            self.cursor_scanout.release_surface(&self.display);
                        }
                        self.cursor_scanout.parent_scanout_id = None;
                    }
                }
                SurfaceType::Scanout => {
                    if let Some(scanout) = self.scanouts.get_mut(&scanout_id) {
                        // Ignore any initial set_scanout(..., resource_id: 0) calls.
                        if scanout.resource_id.take().is_some() {
                            if self.cursor_scanout.parent_scanout_id == Some(scanout_id) {
                                self.cursor_scanout.release_surface(&self.display);
                            }
                            scanout.release_surface(&self.display);
                        }
                    }
                }
            }
            return Ok(OkNoData);
        }

        let scanout = match scanout_type {
            SurfaceType::Cursor => {
                let scanout_parent_surface_id = self
                    .scanouts
                    .get(&scanout_id)
                    .ok_or(ErrInvalidScanoutId)?
                    .surface_id;
                if !self.resources.contains_key(&resource_id) {
                    return Err(ErrInvalidResourceId);
                }
                if let Some(scanout_parent_surface_id) = scanout_parent_surface_id {
                    self.cursor_scanout.create_surface(
                        &self.display,
                        Some(scanout_parent_surface_id),
                        scanout_rect,
                    )?;
                } else {
                    self.cursor_scanout.release_surface(&self.display);
                }
                self.cursor_scanout.parent_scanout_id = Some(scanout_id);
                &mut self.cursor_scanout
            }
            SurfaceType::Scanout => {
                let scanout = self
                    .scanouts
                    .get_mut(&scanout_id)
                    .ok_or(ErrInvalidScanoutId)?;
                if !self.resources.contains_key(&resource_id) {
                    return Err(ErrInvalidResourceId);
                }
                if self.cursor_scanout.parent_scanout_id == Some(scanout_id)
                    && scanout.will_recreate_surface(None, scanout_rect)
                {
                    self.cursor_scanout.release_surface(&self.display);
                }
                scanout.create_surface(&self.display, None, scanout_rect)?;
                scanout
            }
        };

        let resource = self
            .resources
            .get_mut(&resource_id)
            .ok_or(ErrInvalidResourceId)?;

        let info = scanout_data.map(|scanout_data| Resource3DInfo {
            width: scanout_data.width,
            height: scanout_data.height,
            drm_fourcc: scanout_data.drm_format,
            strides: scanout_data.strides,
            offsets: scanout_data.offsets,
            modifier: 0,
        });

        let _ = self.rutabaga.set_scanout(scanout_id, resource_id, info);

        resource.scanout_data = scanout_data;

        // `resource_id` has already been verified to be non-zero
        let resource_id = match NonZeroU32::new(resource_id) {
            Some(id) => id,
            None => return Ok(OkNoData),
        };
        scanout.resource_id = Some(resource_id);
        let scanout_surface_id = scanout.surface_id;

        if scanout_type == SurfaceType::Scanout {
            if let Err(e) = self.sync_cursor_with_scanout(scanout_id, scanout_surface_id) {
                self.cursor_scanout.release_surface(&self.display);
                self.cursor_scanout.resource_id = None;
                self.cursor_scanout.parent_scanout_id = None;
                error!("failed to sync cursor with scanout {}: {}", scanout_id, e);
            }
        }

        Ok(OkNoData)
    }

    /// Resets guest-driven GPU state while preserving the host display connection and rutabaga
    /// instance so the device can be re-activated after a guest reset (e.g. UEFI -> OS handoff).
    pub fn reset(&mut self) {
        self.cursor_scanout.release_surface(&self.display);
        self.cursor_scanout = VirtioGpuScanout::new_cursor();

        for (&scanout_id, scanout) in self.scanouts.iter_mut() {
            scanout.release_surface(&self.display);
            // Primary scanouts should always have display params.
            let params = scanout.display_params.take().unwrap();
            *scanout = VirtioGpuScanout::new_primary(scanout_id, params);
        }

        // Destroying tracked contexts frees IDs for reuse and clears queued per-context fences in
        // virglrenderer via `vrend_free_fences_for_context()`. On gfxstream,
        // `VirtioGpuFrontend::destroyContext()` erases from `mContexts` without purging pending
        // entries for that `ctx_id` from `mVirtioGpuTimelines`, so a stale async per-context fence
        // can still fire after reactivation if the next driver reuses the same `ctx_id` (requires
        // a follow-up in gfxstream).
        for ctx_id in std::mem::take(&mut self.context_ids) {
            if let Err(e) = self.rutabaga.destroy_context(ctx_id) {
                error!("failed to destroy context {} during reset: {}", ctx_id, e);
            }
        }

        let resource_ids: Vec<u32> = self.resources.keys().copied().collect();
        for resource_id in resource_ids {
            if let Err(e) = self.unref_resource(resource_id) {
                error!(
                    "failed to unref resource {} during reset: {}",
                    resource_id, e
                );
            }
        }

        self.scanouts_updated.clear();
        self.deferred_snapshot_load = None;
    }

    pub fn suspend(&self) -> anyhow::Result<()> {
        self.rutabaga
            .suspend()
            .context("failed to suspend rutabaga")
    }

    pub fn snapshot(&self) -> anyhow::Result<VirtioGpuSnapshot> {
        let snapshot_directory_tempdir = if let Some(dir) = &self.snapshot_scratch_directory {
            tempfile::tempdir_in(dir).with_context(|| {
                format!(
                    "failed to create tempdir in {} for gpu rutabaga snapshot",
                    dir.display()
                )
            })?
        } else {
            tempfile::tempdir().context("failed to create tempdir for gpu rutabaga snapshot")?
        };
        let snapshot_directory = snapshot_directory_tempdir.path();

        Ok(VirtioGpuSnapshot {
            scanouts: self
                .scanouts
                .iter()
                .map(|(i, s)| (*i, s.snapshot()))
                .collect(),
            scanouts_updated: self.scanouts_updated.is_pending(),
            cursor_scanout: self.cursor_scanout.snapshot(),
            rutabaga: {
                self.rutabaga
                    .snapshot(snapshot_directory)
                    .context("failed to snapshot rutabaga")?;

                pack_directory_to_snapshot(snapshot_directory).with_context(|| {
                    format!(
                        "failed to pack rutabaga snapshot from {}",
                        snapshot_directory.display()
                    )
                })?
            },
            resources: self
                .resources
                .iter()
                .map(|(i, r)| (*i, r.snapshot()))
                .collect(),
            context_ids: self.context_ids.clone(),
        })
    }

    pub fn restore(&mut self, snapshot: VirtioGpuSnapshot) -> anyhow::Result<()> {
        self.deferred_snapshot_load = Some(snapshot);
        Ok(())
    }

    pub fn resume(&mut self, mem: &GuestMemory) -> anyhow::Result<()> {
        if let Some(snapshot) = self.deferred_snapshot_load.take() {
            assert!(self.scanouts.keys().eq(snapshot.scanouts.keys()));
            for (i, s) in snapshot.scanouts.into_iter() {
                self.scanouts
                    .get_mut(&i)
                    .unwrap()
                    .restore(
                        s,
                        // Only the cursor scanout can have a parent.
                        None,
                        &self.display,
                    )
                    .context("failed to restore scanouts")?;
            }
            self.scanouts_updated.set_pending(snapshot.scanouts_updated);

            let cursor_parent_surface_id = snapshot
                .cursor_scanout
                .parent_scanout_id
                .and_then(|i| self.scanouts.get(&i).unwrap().surface_id);
            self.cursor_scanout
                .restore(
                    snapshot.cursor_scanout,
                    cursor_parent_surface_id,
                    &self.display,
                )
                .context("failed to restore cursor scanout")?;

            let snapshot_directory_tempdir = if let Some(dir) = &self.snapshot_scratch_directory {
                tempfile::tempdir_in(dir).with_context(|| {
                    format!(
                        "failed to create tempdir in {} for gpu rutabaga snapshot",
                        dir.display()
                    )
                })?
            } else {
                tempfile::tempdir().context("failed to create tempdir for gpu rutabaga snapshot")?
            };
            let snapshot_directory = snapshot_directory_tempdir.path();

            unpack_snapshot_to_directory(snapshot_directory, snapshot.rutabaga).with_context(
                || {
                    format!(
                        "failed to unpack rutabaga snapshot to {}",
                        snapshot_directory.display()
                    )
                },
            )?;
            self.rutabaga
                .restore(snapshot_directory)
                .context("failed to restore rutabaga")?;
            self.context_ids = snapshot.context_ids;

            for (id, s) in snapshot.resources.into_iter() {
                let backing_iovecs = s.backing_iovecs.clone();
                let shmem_offset = s.shmem_offset;
                self.resources.insert(id, VirtioGpuResource::restore(s));
                if let Some(backing_iovecs) = backing_iovecs {
                    self.attach_backing(id, mem, backing_iovecs)
                        .context("failed to restore resource backing")?;
                }
                if let Some(shmem_offset) = shmem_offset {
                    self.resource_map_blob(id, shmem_offset)
                        .context("failed to restore resource mapping")?;
                }
            }
        }

        self.rutabaga.resume().context("failed to resume rutabaga")
    }
}

#[cfg(all(test, unix))]
mod tests {
    use base::SharedMemory;
    use cros_async::MemRegion;
    use rutabaga_gfx::RutabagaBuilder;
    use rutabaga_gfx::RutabagaComponentType;
    use rutabaga_gfx::RutabagaError;
    use rutabaga_gfx::RutabagaFenceHandler;
    use rutabaga_gfx::RUTABAGA_CAPSET_CROSS_DOMAIN;
    use rutabaga_gfx::RUTABAGA_PIPE_BIND_RENDER_TARGET;
    use rutabaga_gfx::RUTABAGA_PIPE_TEXTURE_2D;
    use smallvec::smallvec;

    use super::*;
    use crate::virtio::gpu::protocol::virtio_gpu_cmd_submit;
    use crate::virtio::gpu::protocol::virtio_gpu_resource_attach_backing;
    use crate::virtio::gpu::protocol::virtio_gpu_resource_create_blob;
    use crate::virtio::gpu::protocol::GpuCommand;
    use crate::virtio::gpu::protocol::VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM;
    use crate::virtio::gpu::FenceState;
    use crate::virtio::gpu::Frontend;
    use crate::virtio::gpu::VIRTIO_GPU_BLOB_FLAG_USE_SHAREABLE;
    use crate::virtio::gpu::VIRTIO_GPU_BLOB_MEM_GUEST;
    use crate::virtio::Reader;

    fn new_test_virtio_gpu() -> VirtioGpu {
        let display = GpuDisplay::open_stub().unwrap();
        let display_params = vec![
            GpuDisplayParameters::default_with_mode(DisplayMode::Windowed(800, 600)),
            GpuDisplayParameters::default_with_mode(DisplayMode::Windowed(800, 600)),
        ];
        let rutabaga = RutabagaBuilder::new(
            1 << RUTABAGA_CAPSET_CROSS_DOMAIN,
            RutabagaFenceHandler::new(|_| {}),
        )
        .set_default_component(RutabagaComponentType::CrossDomain)
        .build()
        .unwrap();
        VirtioGpu::new(
            display,
            display_params,
            Arc::new(DisplayEvent::default()),
            rutabaga,
            Arc::new(Mutex::new(None)),
            /* external_blob= */ false,
            /* fixed_blob_mapping= */ false,
            /* udmabuf= */ false,
            /* snapshot_scratch_directory= */ None,
        )
        .unwrap()
    }

    fn create_exportable_resource(virtio_gpu: &mut VirtioGpu, resource_id: u32) {
        let ctx_id = resource_id;
        let query_ring_id = 100 + resource_id;
        let mut ring_buf = vec![0u8; 4096];
        virtio_gpu.rutabaga.create_context(ctx_id, 0, None).unwrap();
        virtio_gpu
            .rutabaga
            .resource_create_blob(
                0,
                query_ring_id,
                ResourceCreateBlob {
                    blob_mem: VIRTIO_GPU_BLOB_MEM_GUEST,
                    blob_flags: VIRTIO_GPU_BLOB_FLAG_USE_MAPPABLE,
                    blob_id: 0,
                    size: ring_buf.len() as u64,
                },
                Some(vec![RutabagaIovec {
                    base: ring_buf.as_mut_ptr() as *mut c_void,
                    len: ring_buf.len(),
                }]),
                None,
            )
            .unwrap();
        virtio_gpu
            .rutabaga
            .context_attach_resource(ctx_id, query_ring_id)
            .unwrap();

        // Submit CrossDomainInitV1 (cmd=1, size=20) + CrossDomainGetImageRequirements (cmd=2,
        // size=24).
        let cmd_words: [u32; 11] = [
            1 | (20 << 16),
            0,
            query_ring_id,
            0,
            0,
            2 | (24 << 16),
            0,
            800,
            600,
            0x34325258,
            1 << 4,
        ];
        let mut cmd_bytes: Vec<u8> = cmd_words.iter().flat_map(|w| w.to_le_bytes()).collect();
        virtio_gpu
            .rutabaga
            .submit_command(ctx_id, &mut cmd_bytes, &[])
            .unwrap();
        let req_size = u64::from_le_bytes(ring_buf[40..48].try_into().unwrap());
        let req_blob_id = u32::from_le_bytes(ring_buf[48..52].try_into().unwrap());

        let shm = SharedMemory::new("test_scanout_blob", req_size).unwrap();
        let handle = RutabagaMagmaHandle {
            os_handle: to_rutabaga_descriptor(shm.into()),
            handle_type: RUTABAGA_HANDLE_TYPE_MEM_DMABUF,
        }
        .into();
        virtio_gpu
            .rutabaga
            .resource_create_blob(
                ctx_id,
                resource_id,
                ResourceCreateBlob {
                    blob_mem: VIRTIO_GPU_BLOB_MEM_HOST3D,
                    blob_flags: VIRTIO_GPU_BLOB_FLAG_USE_SHAREABLE,
                    blob_id: req_blob_id as u64,
                    size: req_size,
                },
                None,
                Some(handle),
            )
            .unwrap();
        let resource = VirtioGpuResource::new(resource_id, 800, 600, req_size, false, None);
        virtio_gpu.resources.insert(resource_id, resource);
    }

    fn scanout_rect(width: u32, height: u32) -> virtio_gpu_rect {
        virtio_gpu_rect {
            x: 0.into(),
            y: 0.into(),
            width: width.into(),
            height: height.into(),
        }
    }

    #[test]
    fn scanout_surface_update_reimports_resource() {
        let mut virtio_gpu = new_test_virtio_gpu();
        let resource_id = 1;
        create_exportable_resource(&mut virtio_gpu, resource_id);

        virtio_gpu
            .set_scanout(scanout_rect(800, 600), 0, resource_id, None)
            .unwrap();
        let surface_id_1 = virtio_gpu.scanouts[&0].surface_id.unwrap();

        virtio_gpu.flush_resource(resource_id).unwrap();
        let import_id_1 = virtio_gpu.resources[&resource_id].display_import[&surface_id_1];

        // Flushing again on the same surface reuses the existing import.
        virtio_gpu.flush_resource(resource_id).unwrap();
        assert_eq!(
            virtio_gpu.resources[&resource_id].display_import[&surface_id_1],
            import_id_1
        );

        // Changing the scanout resolution recreates the surface with a new surface_id and
        // triggers a new resource import on flush.
        virtio_gpu
            .set_scanout(scanout_rect(1024, 768), 0, resource_id, None)
            .unwrap();
        let surface_id_2 = virtio_gpu.scanouts[&0].surface_id.unwrap();
        assert_ne!(surface_id_1, surface_id_2);

        virtio_gpu.flush_resource(resource_id).unwrap();
        let import_id_2 = virtio_gpu.resources[&resource_id].display_import[&surface_id_2];
        assert_ne!(import_id_1, import_id_2);

        // Flushing the same resource on a second scanout imports it for that scanout's surface
        // without evicting the first scanout's import.
        virtio_gpu
            .set_scanout(scanout_rect(800, 600), 1, resource_id, None)
            .unwrap();
        let surface_id_3 = virtio_gpu.scanouts[&1].surface_id.unwrap();
        virtio_gpu.flush_resource(resource_id).unwrap();
        let import_id_3 = virtio_gpu.resources[&resource_id].display_import[&surface_id_3];
        assert_eq!(
            virtio_gpu.resources[&resource_id]
                .display_import
                .get(&surface_id_2),
            Some(&import_id_2)
        );

        virtio_gpu.unref_resource(resource_id).unwrap();
        assert!(virtio_gpu
            .display
            .borrow_mut()
            .flip_to(surface_id_1, import_id_1, None, None, None)
            .is_err());
        assert!(virtio_gpu
            .display
            .borrow_mut()
            .flip_to(surface_id_2, import_id_2, None, None, None)
            .is_err());
        assert!(virtio_gpu
            .display
            .borrow_mut()
            .flip_to(surface_id_3, import_id_3, None, None, None)
            .is_err());
    }

    #[test]
    fn unref_resource_releases_display_imports() {
        let mut virtio_gpu = new_test_virtio_gpu();
        let resource_id = 1;
        create_exportable_resource(&mut virtio_gpu, resource_id);

        virtio_gpu
            .set_scanout(scanout_rect(800, 600), 0, resource_id, None)
            .unwrap();
        let surface_id_1 = virtio_gpu.scanouts[&0].surface_id.unwrap();
        virtio_gpu
            .set_scanout(scanout_rect(800, 600), 1, resource_id, None)
            .unwrap();
        let surface_id_2 = virtio_gpu.scanouts[&1].surface_id.unwrap();

        virtio_gpu.flush_resource(resource_id).unwrap();
        let import_id_1 = virtio_gpu.resources[&resource_id].display_import[&surface_id_1];
        let import_id_2 = virtio_gpu.resources[&resource_id].display_import[&surface_id_2];

        assert!(virtio_gpu
            .display
            .borrow_mut()
            .flip_to(surface_id_1, import_id_1, None, None, None)
            .is_ok());
        assert!(virtio_gpu
            .display
            .borrow_mut()
            .flip_to(surface_id_2, import_id_2, None, None, None)
            .is_ok());

        virtio_gpu.unref_resource(resource_id).unwrap();

        assert!(virtio_gpu
            .display
            .borrow_mut()
            .flip_to(surface_id_1, import_id_1, None, None, None)
            .is_err());
        assert!(virtio_gpu
            .display
            .borrow_mut()
            .flip_to(surface_id_2, import_id_2, None, None, None)
            .is_err());
    }

    fn create_test_frontend() -> Frontend {
        Frontend::new(
            new_test_virtio_gpu(),
            Arc::new(Mutex::new(FenceState::default())),
        )
    }

    fn create_test_reader(mem: &GuestMemory) -> Reader {
        Reader::new_from_regions(mem, smallvec![MemRegion { offset: 0, len: 16 }])
    }

    #[test]
    fn process_gpu_command_resource_attach_backing_oversized() {
        let mut frontend = create_test_frontend();
        let mem = GuestMemory::new(&[(GuestAddress(0), 0x1000)]).unwrap();
        let mut reader = create_test_reader(&mem);
        let cmd = GpuCommand::ResourceAttachBacking(virtio_gpu_resource_attach_backing {
            nr_entries: u32::MAX.into(),
            ..Default::default()
        });
        let res = frontend.process_gpu_command(&mem, cmd, &mut reader);
        assert!(matches!(res, Err(GpuResponse::ErrUnspec)));
    }

    #[test]
    fn process_gpu_command_cmd_submit_3d_oversized() {
        let mut frontend = create_test_frontend();
        let mem = GuestMemory::new(&[(GuestAddress(0), 0x1000)]).unwrap();
        let mut reader = create_test_reader(&mem);
        let cmd = GpuCommand::CmdSubmit3d(virtio_gpu_cmd_submit {
            size: u32::MAX.into(),
            ..Default::default()
        });
        let res = frontend.process_gpu_command(&mem, cmd, &mut reader);
        assert!(matches!(res, Err(GpuResponse::ErrInvalidParameter)));
    }

    #[test]
    fn process_gpu_command_cmd_submit_3d_empty_reader_nonzero_size() {
        let mut frontend = create_test_frontend();
        let mem = GuestMemory::new(&[(GuestAddress(0), 0x1000)]).unwrap();
        let mut reader = Reader::new_from_regions(&mem, smallvec![]);
        let cmd = GpuCommand::CmdSubmit3d(virtio_gpu_cmd_submit {
            size: 16.into(),
            ..Default::default()
        });
        let res = frontend.process_gpu_command(&mem, cmd, &mut reader);
        assert!(matches!(res, Err(GpuResponse::ErrInvalidParameter)));
    }

    #[test]
    fn process_gpu_command_cmd_submit_3d_zero_size() {
        let mut frontend = create_test_frontend();
        let mem = GuestMemory::new(&[(GuestAddress(0), 0x1000)]).unwrap();
        for mut reader in [
            Reader::new_from_regions(&mem, smallvec![]),
            create_test_reader(&mem),
        ] {
            let cmd = GpuCommand::CmdSubmit3d(virtio_gpu_cmd_submit {
                size: 0.into(),
                ..Default::default()
            });
            let res = frontend.process_gpu_command(&mem, cmd, &mut reader);
            assert!(matches!(res, Ok(GpuResponse::OkNoData)));
        }
    }

    #[test]
    fn process_gpu_command_resource_create_blob_oversized() {
        let mut frontend = create_test_frontend();
        let mem = GuestMemory::new(&[(GuestAddress(0), 0x1000)]).unwrap();
        let mut reader = create_test_reader(&mem);
        let cmd = GpuCommand::ResourceCreateBlob(virtio_gpu_resource_create_blob {
            nr_entries: u32::MAX.into(),
            ..Default::default()
        });
        let res = frontend.process_gpu_command(&mem, cmd, &mut reader);
        assert!(matches!(res, Err(GpuResponse::ErrUnspec)));
    }

    #[test]
    fn display_event_clear_acknowledges_only_observed_changes() {
        let event = DisplayEvent::default();
        assert!(!event.is_pending());

        event.signal();
        assert!(event.observe_and_is_pending());
        // A display change lands after the guest read `events_read` but before it wrote
        // `events_clear`.
        event.signal();
        event.acknowledge_observed();
        assert!(event.is_pending());

        assert!(event.observe_and_is_pending());
        event.acknowledge_observed();
        assert!(!event.is_pending());
        assert!(!event.observe_and_is_pending());

        // Clearing without reading first does not acknowledge anything.
        event.signal();
        event.acknowledge_observed();
        assert!(event.is_pending());
    }

    #[test]
    fn display_event_set_pending() {
        let event = DisplayEvent::default();
        event.set_pending(true);
        assert!(event.is_pending());
        event.set_pending(true);
        assert!(event.observe_and_is_pending());
        event.acknowledge_observed();
        assert!(!event.is_pending());

        event.signal();
        event.set_pending(false);
        assert!(!event.is_pending());
    }

    #[test]
    fn display_hotplug_during_events_clear_stays_pending() {
        let mut virtio_gpu = new_test_virtio_gpu();
        let event = virtio_gpu.scanouts_updated.clone();

        // Resize the display by adding the new display before removing the old one.
        assert!(matches!(
            virtio_gpu.process_gpu_control_command(GpuControlCommand::AddDisplays {
                displays: vec![DisplayParameters::default_with_mode(DisplayMode::Windowed(
                    1024, 768,
                ))],
            }),
            GpuControlResult::DisplaysUpdated
        ));
        assert!(event.observe_and_is_pending());
        assert!(matches!(
            virtio_gpu.process_gpu_control_command(GpuControlCommand::RemoveDisplays {
                display_ids: vec![0],
            }),
            GpuControlResult::DisplaysUpdated
        ));
        event.acknowledge_observed();
        assert!(event.is_pending());

        assert!(event.observe_and_is_pending());
        assert_eq!(
            virtio_gpu.display_info()[..3],
            [(0, 0, false), (800, 600, true), (1024, 768, true)]
        );
        event.acknowledge_observed();
        assert!(!event.is_pending());
    }

    #[test]
    fn disable_removed_scanout() {
        let mut virtio_gpu = new_test_virtio_gpu();
        let resource_id = 1;
        create_exportable_resource(&mut virtio_gpu, resource_id);

        virtio_gpu
            .set_scanout(scanout_rect(800, 600), 0, resource_id, None)
            .unwrap();
        assert!(virtio_gpu.scanouts[&0].surface_id.is_some());
        assert!(matches!(
            virtio_gpu.process_gpu_control_command(GpuControlCommand::RemoveDisplays {
                display_ids: vec![0],
            }),
            GpuControlResult::DisplaysUpdated
        ));

        // The guest disables the scanout of a display the host already removed.
        virtio_gpu
            .set_scanout(scanout_rect(0, 0), 0, 0, None)
            .unwrap();

        // Disabling a scanout that never existed is also a no-op.
        virtio_gpu
            .set_scanout(scanout_rect(0, 0), 5, 0, None)
            .unwrap();

        // A scanout id the device never reports is rejected.
        assert!(matches!(
            virtio_gpu.set_scanout(scanout_rect(0, 0), VIRTIO_GPU_MAX_SCANOUTS as u32, 0, None),
            Err(ErrInvalidScanoutId)
        ));

        // Enabling a removed scanout is still rejected.
        assert!(matches!(
            virtio_gpu.set_scanout(scanout_rect(800, 600), 0, resource_id, None),
            Err(ErrInvalidScanoutId)
        ));

        // The remaining scanout keeps working.
        virtio_gpu
            .set_scanout(scanout_rect(800, 600), 1, resource_id, None)
            .unwrap();
        assert!(virtio_gpu.scanouts[&1].surface_id.is_some());
    }

    #[test]
    fn disable_cursor_only_from_its_scanout() {
        let mut virtio_gpu = new_test_virtio_gpu();
        let scanout_resource_id = 1;
        let cursor_resource_id = 2;
        create_exportable_resource(&mut virtio_gpu, scanout_resource_id);
        create_exportable_resource(&mut virtio_gpu, cursor_resource_id);

        virtio_gpu
            .set_scanout(scanout_rect(800, 600), 0, scanout_resource_id, None)
            .unwrap();
        virtio_gpu
            .set_scanout(scanout_rect(800, 600), 1, scanout_resource_id, None)
            .unwrap();

        // The guest moves the cursor from display 0 to display 1, then disables the cursor plane
        // of display 0.
        virtio_gpu
            .update_cursor(cursor_resource_id, 0, 10, 20)
            .unwrap();
        let cursor_surface_0 = virtio_gpu.cursor_scanout.surface_id.unwrap();
        assert_eq!(virtio_gpu.cursor_scanout.parent_scanout_id, Some(0));
        assert_eq!(
            virtio_gpu.cursor_scanout.parent_surface_id,
            virtio_gpu.scanouts[&0].surface_id
        );
        assert!(virtio_gpu.display.borrow().has_surface(cursor_surface_0));
        assert_eq!(
            virtio_gpu
                .display
                .borrow()
                .surface_position(cursor_surface_0),
            Some((10, 20))
        );

        virtio_gpu
            .update_cursor(cursor_resource_id, 1, 30, 40)
            .unwrap();
        let cursor_surface_1 = virtio_gpu.cursor_scanout.surface_id.unwrap();
        assert_ne!(cursor_surface_0, cursor_surface_1);
        assert!(!virtio_gpu.display.borrow().has_surface(cursor_surface_0));
        assert_eq!(virtio_gpu.cursor_scanout.parent_scanout_id, Some(1));
        assert_eq!(
            virtio_gpu.cursor_scanout.parent_surface_id,
            virtio_gpu.scanouts[&1].surface_id
        );
        assert_eq!(
            virtio_gpu
                .display
                .borrow()
                .surface_position(cursor_surface_1),
            Some((30, 40))
        );

        virtio_gpu.update_cursor(0, 0, 0, 0).unwrap();

        // The cursor stays on display 1.
        assert_eq!(virtio_gpu.cursor_scanout.parent_scanout_id, Some(1));
        assert_eq!(virtio_gpu.cursor_scanout.surface_id, Some(cursor_surface_1));
        assert!(virtio_gpu.display.borrow().has_surface(cursor_surface_1));
        assert!(virtio_gpu.cursor_scanout.resource_id.is_some());

        // Disabling it from display 1 works.
        virtio_gpu.update_cursor(0, 1, 0, 0).unwrap();
        assert_eq!(virtio_gpu.cursor_scanout.parent_scanout_id, None);
        assert_eq!(virtio_gpu.cursor_scanout.surface_id, None);
        assert_eq!(virtio_gpu.cursor_scanout.parent_surface_id, None);
        assert!(!virtio_gpu.display.borrow().has_surface(cursor_surface_1));
        assert!(virtio_gpu.cursor_scanout.resource_id.is_none());
    }

    #[test]
    fn remove_display_releases_its_cursor() {
        let mut virtio_gpu = new_test_virtio_gpu();
        let scanout_resource_id = 1;
        let cursor_resource_id = 2;
        create_exportable_resource(&mut virtio_gpu, scanout_resource_id);
        create_exportable_resource(&mut virtio_gpu, cursor_resource_id);

        virtio_gpu
            .set_scanout(scanout_rect(800, 600), 0, scanout_resource_id, None)
            .unwrap();
        virtio_gpu
            .set_scanout(scanout_rect(800, 600), 1, scanout_resource_id, None)
            .unwrap();

        // Removing a display the cursor is not on keeps the cursor.
        virtio_gpu
            .update_cursor(cursor_resource_id, 1, 10, 20)
            .unwrap();
        let cursor_surface = virtio_gpu.cursor_scanout.surface_id.unwrap();
        assert!(virtio_gpu.display.borrow().has_surface(cursor_surface));
        assert!(matches!(
            virtio_gpu.process_gpu_control_command(GpuControlCommand::RemoveDisplays {
                display_ids: vec![0],
            }),
            GpuControlResult::DisplaysUpdated
        ));
        assert_eq!(virtio_gpu.cursor_scanout.parent_scanout_id, Some(1));
        assert_eq!(virtio_gpu.cursor_scanout.surface_id, Some(cursor_surface));
        assert!(virtio_gpu.display.borrow().has_surface(cursor_surface));
        assert!(virtio_gpu.cursor_scanout.resource_id.is_some());

        // Removing the display the cursor is on releases the cursor before the parent surface.
        assert!(matches!(
            virtio_gpu.process_gpu_control_command(GpuControlCommand::RemoveDisplays {
                display_ids: vec![1],
            }),
            GpuControlResult::DisplaysUpdated
        ));
        assert_eq!(virtio_gpu.cursor_scanout.parent_scanout_id, None);
        assert_eq!(virtio_gpu.cursor_scanout.surface_id, None);
        assert!(!virtio_gpu.display.borrow().has_surface(cursor_surface));
        assert!(virtio_gpu.cursor_scanout.resource_id.is_none());

        // The guest then disables the cursor plane of the removed display.
        virtio_gpu.update_cursor(0, 1, 0, 0).unwrap();
    }

    #[test]
    fn update_cursor_before_set_scanout_releases_stale_surface_and_attaches_on_scanout() {
        let mut virtio_gpu = new_test_virtio_gpu();
        let scanout_resource_id = 1;
        let cursor_resource_id = 2;
        create_exportable_resource(&mut virtio_gpu, scanout_resource_id);
        create_exportable_resource(&mut virtio_gpu, cursor_resource_id);

        virtio_gpu
            .set_scanout(scanout_rect(800, 600), 0, scanout_resource_id, None)
            .unwrap();
        virtio_gpu
            .update_cursor(cursor_resource_id, 0, 10, 20)
            .unwrap();
        let cursor_surface_0 = virtio_gpu.cursor_scanout.surface_id.unwrap();

        // CursorQueue runs before CtrlQueue, so `update_cursor` and `move_cursor` on display 1 can
        // arrive before `set_scanout` allocates display 1's surface. The stale cursor surface on
        // display 0 must be released immediately so removing display 0 does not release a parent
        // surface while its child cursor surface is still attached.
        virtio_gpu
            .update_cursor(cursor_resource_id, 1, 30, 40)
            .unwrap();
        virtio_gpu.move_cursor(1, 50, 60).unwrap();
        assert_eq!(virtio_gpu.cursor_scanout.parent_scanout_id, Some(1));
        assert_eq!(virtio_gpu.cursor_scanout.surface_id, None);
        assert_eq!(virtio_gpu.cursor_scanout.parent_surface_id, None);
        assert!(!virtio_gpu.display.borrow().has_surface(cursor_surface_0));

        assert!(matches!(
            virtio_gpu.process_gpu_control_command(GpuControlCommand::RemoveDisplays {
                display_ids: vec![0],
            }),
            GpuControlResult::DisplaysUpdated
        ));

        // Once `set_scanout` creates display 1's surface, the pending cursor attaches to it with
        // the latest position and imports `cursor_resource_id` onto the new cursor surface.
        virtio_gpu
            .set_scanout(scanout_rect(1024, 768), 1, scanout_resource_id, None)
            .unwrap();
        let cursor_surface_1 = virtio_gpu.cursor_scanout.surface_id.unwrap();
        assert_eq!(
            virtio_gpu.cursor_scanout.parent_surface_id,
            virtio_gpu.scanouts[&1].surface_id
        );
        assert!(virtio_gpu.display.borrow().has_surface(cursor_surface_1));
        assert_eq!(
            virtio_gpu
                .display
                .borrow()
                .surface_position(cursor_surface_1),
            Some((50, 60))
        );
        assert!(!virtio_gpu.resources[&scanout_resource_id]
            .display_import
            .contains_key(&cursor_surface_1));
        let cursor_import_1 =
            virtio_gpu.resources[&cursor_resource_id].display_import[&cursor_surface_1];
        assert!(virtio_gpu
            .display
            .borrow_mut()
            .flip_to(cursor_surface_1, cursor_import_1, None, None, None)
            .is_ok());

        // Changing display 1's resolution releases the child cursor surface before recreating the
        // parent surface, then re-parents the cursor with its position and resource import.
        virtio_gpu
            .set_scanout(scanout_rect(1280, 720), 1, scanout_resource_id, None)
            .unwrap();
        let cursor_surface_2 = virtio_gpu.cursor_scanout.surface_id.unwrap();
        assert_ne!(cursor_surface_1, cursor_surface_2);
        assert!(!virtio_gpu.display.borrow().has_surface(cursor_surface_1));
        assert_eq!(
            virtio_gpu.cursor_scanout.parent_surface_id,
            virtio_gpu.scanouts[&1].surface_id
        );
        assert_eq!(
            virtio_gpu
                .display
                .borrow()
                .surface_position(cursor_surface_2),
            Some((50, 60))
        );
        let cursor_import_2 =
            virtio_gpu.resources[&cursor_resource_id].display_import[&cursor_surface_2];
        assert!(virtio_gpu
            .display
            .borrow_mut()
            .flip_to(cursor_surface_2, cursor_import_2, None, None, None)
            .is_ok());

        // Disabling display 1 releases its cursor surface before the parent surface, and
        // re-enabling re-attaches the cursor with its position and resource import.
        virtio_gpu
            .set_scanout(scanout_rect(1280, 720), 1, 0, None)
            .unwrap();
        assert_eq!(virtio_gpu.cursor_scanout.surface_id, None);
        assert_eq!(virtio_gpu.cursor_scanout.parent_surface_id, None);
        assert!(!virtio_gpu.display.borrow().has_surface(cursor_surface_2));

        virtio_gpu
            .set_scanout(scanout_rect(1280, 720), 1, scanout_resource_id, None)
            .unwrap();
        let cursor_surface_3 = virtio_gpu.cursor_scanout.surface_id.unwrap();
        assert_eq!(
            virtio_gpu.cursor_scanout.parent_surface_id,
            virtio_gpu.scanouts[&1].surface_id
        );
        assert!(virtio_gpu.display.borrow().has_surface(cursor_surface_3));
        assert_eq!(
            virtio_gpu
                .display
                .borrow()
                .surface_position(cursor_surface_3),
            Some((50, 60))
        );
        let cursor_import_3 =
            virtio_gpu.resources[&cursor_resource_id].display_import[&cursor_surface_3];
        assert!(virtio_gpu
            .display
            .borrow_mut()
            .flip_to(cursor_surface_3, cursor_import_3, None, None, None)
            .is_ok());
    }

    fn new_test_virtio_gpu_2d() -> VirtioGpu {
        let display = GpuDisplay::open_stub().unwrap();
        let display_params = vec![GpuDisplayParameters::default_with_mode(
            DisplayMode::Windowed(800, 600),
        )];
        let rutabaga = RutabagaBuilder::new(0, RutabagaFenceHandler::new(|_| {}))
            .set_default_component(RutabagaComponentType::Rutabaga2D)
            .build()
            .unwrap();
        VirtioGpu::new(
            display,
            display_params,
            Arc::new(DisplayEvent::default()),
            rutabaga,
            Arc::new(Mutex::new(None)),
            /* external_blob= */ false,
            /* fixed_blob_mapping= */ false,
            /* udmabuf= */ false,
            /* snapshot_scratch_directory= */ None,
        )
        .unwrap()
    }

    #[test]
    fn resource_create_blob_preserves_backing_iovecs_across_snapshot_restore() {
        let mem = GuestMemory::new(&[(GuestAddress(0), 0x10000)]).unwrap();
        let resource_id = 7;
        let vecs = vec![(GuestAddress(0x1000), 4096)];

        let mut gpu1 = new_test_virtio_gpu_2d();
        gpu1.resource_create_blob(
            0,
            resource_id,
            ResourceCreateBlob {
                blob_mem: VIRTIO_GPU_BLOB_MEM_GUEST,
                blob_flags: 0,
                blob_id: 0,
                size: 4096,
            },
            vecs.clone(),
            &mem,
        )
        .unwrap();
        assert_eq!(
            gpu1.resources[&resource_id].backing_iovecs,
            Some(vecs.clone())
        );

        let snapshot = gpu1.snapshot().unwrap();

        let mut gpu2 = new_test_virtio_gpu_2d();
        gpu2.restore(snapshot).unwrap();
        gpu2.resume(&mem).unwrap();
        assert_eq!(gpu2.resources[&resource_id].backing_iovecs, Some(vecs));

        gpu2.detach_backing(resource_id).unwrap();
        assert_eq!(gpu2.resources[&resource_id].backing_iovecs, None);

        let snapshot2 = gpu2.snapshot().unwrap();
        let mut gpu3 = new_test_virtio_gpu_2d();
        gpu3.restore(snapshot2).unwrap();
        gpu3.resume(&mem).unwrap();
        assert_eq!(gpu3.resources[&resource_id].backing_iovecs, None);
    }

    #[test]
    fn reset_clears_resources_scanouts_and_display_event() {
        let mem = GuestMemory::new(&[(GuestAddress(0), 0x10000)]).unwrap();
        let mut virtio_gpu = new_test_virtio_gpu_2d();

        let res_2d = ResourceCreate3D {
            target: RUTABAGA_PIPE_TEXTURE_2D,
            format: 1,
            bind: RUTABAGA_PIPE_BIND_RENDER_TARGET,
            width: 640,
            height: 480,
            depth: 1,
            array_size: 1,
            last_level: 0,
            nr_samples: 0,
            flags: 0,
        };
        let cursor_2d = ResourceCreate3D {
            width: 64,
            height: 64,
            ..res_2d
        };
        virtio_gpu.resource_create_3d(1, res_2d).unwrap();
        virtio_gpu.resource_create_3d(2, cursor_2d).unwrap();
        assert!(matches!(
            virtio_gpu.resource_create_3d(1, res_2d),
            Err(ErrRutabaga(RutabagaError::InvalidResourceId))
        ));
        virtio_gpu
            .set_scanout(scanout_rect(640, 480), 0, 1, None)
            .unwrap();
        virtio_gpu.update_cursor(2, 0, 10, 20).unwrap();
        assert!(virtio_gpu.scanouts[&0].surface_id.is_some());
        assert_eq!(virtio_gpu.scanouts[&0].width, 640);
        assert_eq!(virtio_gpu.scanouts[&0].height, 480);
        assert!(virtio_gpu.cursor_scanout.surface_id.is_some());
        assert_eq!(virtio_gpu.cursor_scanout.parent_scanout_id, Some(0));
        virtio_gpu.scanouts_updated.signal();
        let snapshot = virtio_gpu.snapshot().unwrap();
        virtio_gpu.restore(snapshot).unwrap();
        assert!(virtio_gpu.deferred_snapshot_load.is_some());

        virtio_gpu.reset();

        assert!(virtio_gpu.resources.is_empty());
        assert!(virtio_gpu.scanouts[&0].surface_id.is_none());
        assert!(virtio_gpu.scanouts[&0].resource_id.is_none());
        assert_eq!(virtio_gpu.scanouts[&0].width, 800);
        assert_eq!(virtio_gpu.scanouts[&0].height, 600);
        assert!(virtio_gpu.cursor_scanout.surface_id.is_none());
        assert!(virtio_gpu.cursor_scanout.parent_surface_id.is_none());
        assert!(virtio_gpu.cursor_scanout.parent_scanout_id.is_none());
        assert!(virtio_gpu.cursor_scanout.resource_id.is_none());
        assert!(virtio_gpu.cursor_scanout.position.is_none());
        assert!(!virtio_gpu.scanouts_updated.is_pending());
        assert!(virtio_gpu.deferred_snapshot_load.is_none());
        virtio_gpu.resume(&mem).unwrap();
        assert!(virtio_gpu.resources.is_empty());

        // Reusing resource ID 1 after reset must succeed (Linux DRM allocates starting from 1).
        virtio_gpu.resource_create_3d(1, res_2d).unwrap();
        virtio_gpu
            .set_scanout(scanout_rect(800, 600), 0, 1, None)
            .unwrap();
    }

    #[test]
    fn reset_destroys_tracked_contexts_for_reuse() {
        let mut virtio_gpu = new_test_virtio_gpu();

        virtio_gpu
            .create_context(1, RUTABAGA_CAPSET_CROSS_DOMAIN, Some("ctx1"))
            .unwrap();
        assert!(matches!(
            virtio_gpu.create_context(1, RUTABAGA_CAPSET_CROSS_DOMAIN, Some("ctx1")),
            Err(ErrRutabaga(RutabagaError::InvalidContextId))
        ));
        assert!(virtio_gpu.context_ids.contains(&1));

        virtio_gpu.reset();
        assert!(virtio_gpu.context_ids.is_empty());

        // Reusing context ID 1 after reset must succeed (new driver allocates ctx IDs from 1).
        virtio_gpu
            .create_context(1, RUTABAGA_CAPSET_CROSS_DOMAIN, Some("ctx1_reused"))
            .unwrap();
        virtio_gpu.destroy_context(1).unwrap();
        assert!(virtio_gpu.context_ids.is_empty());
    }

    #[test]
    fn context_ids_survive_snapshot_restore_and_default_when_absent() {
        let mem = GuestMemory::new(&[(GuestAddress(0), 0x10000)]).unwrap();
        let mut gpu1 = new_test_virtio_gpu_2d();
        // Seed `context_ids` directly because `Rutabaga2D` implements snapshot/restore without
        // `create_context()`, while `CrossDomain` does not implement snapshot/restore.
        gpu1.context_ids = Set::from([1, 3]);
        let snapshot = gpu1.snapshot().unwrap();
        let mut snapshot_json = serde_json::to_value(&snapshot).unwrap();

        let roundtripped: VirtioGpuSnapshot =
            serde_json::from_value(snapshot_json.clone()).unwrap();
        let mut gpu2 = new_test_virtio_gpu_2d();
        gpu2.restore(roundtripped).unwrap();
        gpu2.resume(&mem).unwrap();
        assert_eq!(gpu2.context_ids, Set::from([1, 3]));

        // Older snapshots without `context_ids` must deserialize via `#[serde(default)]` and clear
        // any prior tracked IDs on resume.
        assert!(snapshot_json
            .as_object_mut()
            .unwrap()
            .remove("context_ids")
            .is_some());
        let legacy_snapshot: VirtioGpuSnapshot = serde_json::from_value(snapshot_json).unwrap();
        assert!(legacy_snapshot.context_ids.is_empty());
        let mut gpu3 = new_test_virtio_gpu_2d();
        gpu3.context_ids.insert(9);
        gpu3.restore(legacy_snapshot).unwrap();
        gpu3.resume(&mem).unwrap();
        assert!(gpu3.context_ids.is_empty());
    }

    #[test]
    fn unref_resource_still_unrefs_rutabaga_when_unmap_fails() {
        let mut virtio_gpu = new_test_virtio_gpu_2d();
        let info = ResourceCreate3D {
            target: RUTABAGA_PIPE_TEXTURE_2D,
            format: VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM,
            bind: RUTABAGA_PIPE_BIND_RENDER_TARGET,
            width: 64,
            height: 64,
            depth: 1,
            array_size: 1,
            last_level: 0,
            nr_samples: 0,
            flags: 0,
        };
        virtio_gpu.resource_create_3d(1, info).unwrap();
        // Force the external-mapping unmap path; Rutabaga2D::unmap returns Unsupported.
        virtio_gpu
            .resources
            .get_mut(&1)
            .unwrap()
            .rutabaga_external_mapping = true;

        virtio_gpu.reset();
        assert!(virtio_gpu.resources.is_empty());

        // If `rutabaga.unref_resource(1)` was skipped after `unmap` failed, recreating ID 1 would
        // fail with `ErrRutabaga(InvalidResourceId)`.
        virtio_gpu.resource_create_3d(1, info).unwrap();
    }
}
