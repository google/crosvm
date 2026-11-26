// Copyright 2020 The ChromiumOS Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use std::collections::HashMap;
use std::collections::HashSet;
use std::sync::Arc;

use base::AsRawDescriptor;
use base::Event;
use base::RawDescriptor;
use base::VolatileSlice;
use sync::Mutex;
use sync::Waitable;
use vm_control::gpu::DisplayParameters;

use crate::DisplayExternalResourceImport;
use crate::DisplayT;
use crate::FlipToExtraInfo;
use crate::GpuDisplayError;
use crate::GpuDisplayFramebuffer;
use crate::GpuDisplayResult;
use crate::GpuDisplaySurface;
use crate::SemaphoreTimepoint;
use crate::SurfaceType;
use crate::SysDisplayT;

type StubImportSet = HashSet<u32>;

#[allow(dead_code)]
struct Buffer {
    width: u32,
    _height: u32,
    bytes_per_pixel: u32,
    bytes: Vec<u8>,
}

impl Drop for Buffer {
    fn drop(&mut self) {}
}

impl Buffer {
    fn as_volatile_slice(&mut self) -> VolatileSlice {
        VolatileSlice::new(self.bytes.as_mut_slice())
    }

    fn stride(&self) -> usize {
        (self.bytes_per_pixel as usize) * (self.width as usize)
    }

    fn bytes_per_pixel(&self) -> usize {
        self.bytes_per_pixel as usize
    }
}

struct StubSurface {
    width: u32,
    height: u32,
    buffer: Option<Buffer>,
    imports: Arc<Mutex<StubImportSet>>,
    position: Option<(u32, u32)>,
}

impl StubSurface {
    /// Gets the buffer at buffer_index, allocating it if necessary.
    fn lazily_allocate_buffer(&mut self) -> Option<&mut Buffer> {
        if self.buffer.is_none() {
            // XRGB8888
            let bytes_per_pixel = 4;
            let bytes_total = (self.width as u64) * (self.height as u64) * (bytes_per_pixel as u64);

            self.buffer = Some(Buffer {
                width: self.width,
                _height: self.height,
                bytes_per_pixel,
                bytes: vec![0; bytes_total as usize],
            });
        }

        self.buffer.as_mut()
    }
}

impl GpuDisplaySurface for StubSurface {
    fn framebuffer(&mut self) -> Option<GpuDisplayFramebuffer> {
        let framebuffer = self.lazily_allocate_buffer()?;
        let framebuffer_stride = framebuffer.stride() as u32;
        let framebuffer_bytes_per_pixel = framebuffer.bytes_per_pixel() as u32;
        Some(GpuDisplayFramebuffer::new(
            framebuffer.as_volatile_slice(),
            framebuffer_stride,
            framebuffer_bytes_per_pixel,
        ))
    }

    fn flip_to(
        &mut self,
        import_id: u32,
        _acquire_timepoint: Option<SemaphoreTimepoint>,
        _release_timepoint: Option<SemaphoreTimepoint>,
        _extra_info: Option<FlipToExtraInfo>,
    ) -> anyhow::Result<Waitable> {
        if !self.imports.lock().contains(&import_id) {
            return Err(GpuDisplayError::InvalidImportId.into());
        }
        Ok(Waitable::signaled())
    }

    fn set_position(&mut self, x: u32, y: u32) {
        self.position = Some((x, y));
    }

    fn position(&self) -> Option<(u32, u32)> {
        self.position
    }
}

impl Drop for StubSurface {
    fn drop(&mut self) {}
}

pub struct DisplayStub {
    /// This event is never triggered and is used solely to fulfill AsRawDescriptor.
    event: Event,
    surface_imports: HashMap<u32, Arc<Mutex<StubImportSet>>>,
    surface_parents: HashMap<u32, Option<u32>>,
}

impl DisplayStub {
    pub fn new() -> GpuDisplayResult<DisplayStub> {
        let event = Event::new().map_err(|_| GpuDisplayError::CreateEvent)?;

        Ok(DisplayStub {
            event,
            surface_imports: HashMap::new(),
            surface_parents: HashMap::new(),
        })
    }
}

impl DisplayT for DisplayStub {
    fn create_surface(
        &mut self,
        parent_surface_id: Option<u32>,
        surface_id: u32,
        _scanout_id: Option<u32>,
        display_params: &DisplayParameters,
        _surf_type: SurfaceType,
    ) -> GpuDisplayResult<Box<dyn GpuDisplaySurface>> {
        let (width, height) = display_params.get_virtual_display_size();
        self.surface_parents.insert(surface_id, parent_surface_id);
        let imports = Arc::clone(self.surface_imports.entry(surface_id).or_default());
        Ok(Box::new(StubSurface {
            width,
            height,
            buffer: None,
            imports,
            position: None,
        }))
    }

    fn release_surface(&mut self, surface_id: u32) {
        assert!(
            !self
                .surface_parents
                .values()
                .any(|&parent_id| parent_id == Some(surface_id)),
            "released parent surface {surface_id} while a child surface is still attached"
        );
        self.surface_parents.remove(&surface_id);
        self.surface_imports.remove(&surface_id);
    }

    fn import_resource(
        &mut self,
        import_id: u32,
        surface_id: u32,
        _external_display_resource: DisplayExternalResourceImport,
    ) -> anyhow::Result<()> {
        self.surface_imports
            .entry(surface_id)
            .or_default()
            .lock()
            .insert(import_id);
        Ok(())
    }

    fn release_import(&mut self, surface_id: u32, import_id: u32) {
        if let Some(imports) = self.surface_imports.get(&surface_id) {
            imports.lock().remove(&import_id);
        }
    }
}

impl SysDisplayT for DisplayStub {}

impl AsRawDescriptor for DisplayStub {
    fn as_raw_descriptor(&self) -> RawDescriptor {
        self.event.as_raw_descriptor()
    }
}

#[cfg(test)]
mod tests {
    use vm_control::gpu::DisplayMode;

    use super::*;
    use crate::GpuDisplay;

    #[test]
    #[should_panic(expected = "released parent surface")]
    fn release_parent_before_child_panics() {
        let mut display = GpuDisplay::open_stub().unwrap();
        let params = DisplayParameters::default_with_mode(DisplayMode::Windowed(800, 600));
        let parent_id = display
            .create_surface(None, Some(0), &params, SurfaceType::Scanout)
            .unwrap();
        let _child_id = display
            .create_surface(Some(parent_id), None, &params, SurfaceType::Cursor)
            .unwrap();

        display.release_surface(parent_id);
    }

    #[test]
    fn release_child_before_parent_and_track_position() {
        let mut display = GpuDisplay::open_stub().unwrap();
        let params = DisplayParameters::default_with_mode(DisplayMode::Windowed(800, 600));
        let parent_id = display
            .create_surface(None, Some(0), &params, SurfaceType::Scanout)
            .unwrap();
        let child_id = display
            .create_surface(Some(parent_id), None, &params, SurfaceType::Cursor)
            .unwrap();

        assert!(display.has_surface(parent_id));
        assert!(display.has_surface(child_id));
        assert_eq!(display.surface_position(child_id), None);

        display.set_position(child_id, 12, 34).unwrap();
        assert_eq!(display.surface_position(child_id), Some((12, 34)));

        display.release_surface(child_id);
        assert!(!display.has_surface(child_id));
        display.release_surface(parent_id);
        assert!(!display.has_surface(parent_id));
    }
}
