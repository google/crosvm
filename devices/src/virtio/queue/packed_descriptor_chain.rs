// Copyright 2023 The ChromiumOS Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Packed virtqueue descriptor chain iterator

#![deny(missing_docs)]
#![deny(unsafe_code)]

use std::mem::offset_of;
use std::sync::atomic::fence;
use std::sync::atomic::Ordering;

use anyhow::bail;
use anyhow::Context;
use anyhow::Result;
use base::error;
use base::trace;
use base::VolatileMemoryResult;
use base::VolatileSlice;
use data_model::Le16;
use data_model::Le32;
use data_model::Le64;
use vm_memory::GuestAddress;
use vm_memory::GuestMemory;
use vm_memory::GuestMemoryError;
use zerocopy::FromBytes;
use zerocopy::Immutable;
use zerocopy::IntoBytes;
use zerocopy::KnownLayout;

use crate::virtio::descriptor_chain::Descriptor;
use crate::virtio::descriptor_chain::DescriptorAccess;
use crate::virtio::descriptor_chain::DescriptorChainIter;
use crate::virtio::descriptor_chain::VIRTQ_DESC_F_AVAIL;
use crate::virtio::descriptor_chain::VIRTQ_DESC_F_NEXT;
use crate::virtio::descriptor_chain::VIRTQ_DESC_F_USED;
use crate::virtio::descriptor_chain::VIRTQ_DESC_F_WRITE;

/// Enable events
pub const RING_EVENT_FLAGS_ENABLE: u16 = 0x0;
/// Disable events
pub const RING_EVENT_FLAGS_DISABLE: u16 = 0x1;

/// Enable events for a specific descriptor.
/// Only valid if VIRTIO_F_RING_EVENT_IDX has been negotiated.
pub const RING_EVENT_FLAGS_DESC: u16 = 0x2;

/// A packed virtio packed queue descriptor (`struct pvirtq_desc` in the spec).
#[derive(Copy, Clone, Debug, FromBytes, Immutable, IntoBytes, KnownLayout)]
#[repr(C)]
pub struct PackedDesc {
    /// Guest address of memory buffer address
    pub addr: Le64,

    /// Memory buffer length in bytes
    pub len: Le32,

    /// Buffer ID
    pub id: Le16,

    /// The flags depending on descriptor type
    pub flags: Le16,
}

impl PackedDesc {
    pub fn addr(&self) -> u64 {
        self.addr.into()
    }

    pub fn len(&self) -> u32 {
        self.len.into()
    }

    pub fn flags(&self) -> u16 {
        self.flags.into()
    }

    pub fn id(&self) -> u16 {
        self.id.into()
    }

    pub fn has_next(&self) -> bool {
        self.flags() & VIRTQ_DESC_F_NEXT != 0
    }

    fn read_flags_from_slice(slice: &VolatileSlice) -> VolatileMemoryResult<u16> {
        slice
            .load_atomic_u16(offset_of!(Self, flags), Ordering::Relaxed)
            .map(u16::from_le)
    }

    /// Atomically loads the `flags` field of the descriptor at `addr`.
    ///
    /// Matches the driver's 16-bit atomic store without touching `addr`, `len`, or `id`.
    pub fn read_flags(mem: &GuestMemory, addr: GuestAddress) -> vm_memory::Result<u16> {
        let slice = mem.get_slice_at_addr(addr, size_of::<Self>())?;
        Self::read_flags_from_slice(&slice).map_err(GuestMemoryError::VolatileMemoryAccess)
    }

    fn read_from_slice(slice: &VolatileSlice) -> VolatileMemoryResult<Self> {
        let flags = Self::read_flags_from_slice(slice)?;
        Ok(Self {
            addr: slice.read_obj(offset_of!(Self, addr))?,
            len: slice.read_obj(offset_of!(Self, len))?,
            id: slice.read_obj(offset_of!(Self, id))?,
            flags: flags.into(),
        })
    }

    /// Reads the descriptor at `addr` from `mem`.
    ///
    /// `flags` is loaded atomically, matching the driver's 16-bit store. The caller must issue an
    /// acquire fence after seeing the chain head available, as `PackedQueue::peek()` does. The
    /// other fields use `read_obj`, which does not require host alignment, so this also works when
    /// the guest memory region is only 4-byte aligned.
    pub fn read_from(mem: &GuestMemory, addr: GuestAddress) -> vm_memory::Result<Self> {
        let slice = mem.get_slice_at_addr(addr, size_of::<Self>())?;
        Self::read_from_slice(&slice).map_err(GuestMemoryError::VolatileMemoryAccess)
    }

    /// Returns whether raw descriptor `flags` indicate availability for `wrap_value`.
    pub fn flags_is_available(flags: u16, wrap_value: u16) -> bool {
        let avail = (flags & VIRTQ_DESC_F_AVAIL) != 0;
        let used = (flags & VIRTQ_DESC_F_USED) != 0;
        let wrap = wrap_value != 0;
        avail != used && avail == wrap
    }

    pub fn is_available(&self, wrap_value: u16) -> bool {
        Self::flags_is_available(self.flags(), wrap_value)
    }
}

#[derive(Copy, Clone, Debug, FromBytes, Immutable, IntoBytes, KnownLayout)]
#[repr(C)]
pub struct PackedDescEvent {
    pub desc: Le16,
    pub flag: Le16,
}

impl PackedDescEvent {
    /// Constructs a packed event suppression structure from separate 16-bit halves.
    pub fn new(desc: u16, flag: u16) -> Self {
        Self {
            desc: Le16::from(desc),
            flag: Le16::from(flag),
        }
    }

    fn read_from_slice(slice: &VolatileSlice) -> VolatileMemoryResult<Self> {
        let flag = slice
            .load_atomic_u16(offset_of!(Self, flag), Ordering::Relaxed)
            .map(u16::from_le)?;
        fence(Ordering::Acquire);
        let desc = slice
            .load_atomic_u16(offset_of!(Self, desc), Ordering::Relaxed)
            .map(u16::from_le)?;
        Ok(Self::new(desc, flag))
    }

    /// Reads the event suppression structure at `addr` from `mem`.
    ///
    /// Loads `flag` (+2) before `desc` (`off_wrap` +0) with 16-bit atomic loads separated by an
    /// `Acquire` fence, pairing with the driver's write barrier between writing `off_wrap` and
    /// `flag` without a mixed-size 32-bit load.
    pub fn read_from(mem: &GuestMemory, addr: GuestAddress) -> vm_memory::Result<Self> {
        let slice = mem.get_slice_at_addr(addr, size_of::<Self>())?;
        Self::read_from_slice(&slice).map_err(GuestMemoryError::VolatileMemoryAccess)
    }

    pub fn notification_type(&self) -> PackedNotificationType {
        let flag: u16 = self.flag.into();

        if flag == RING_EVENT_FLAGS_DISABLE {
            PackedNotificationType::Disable
        } else if flag == RING_EVENT_FLAGS_DESC {
            PackedNotificationType::Desc(self.desc.into())
        } else if flag == RING_EVENT_FLAGS_ENABLE {
            PackedNotificationType::Enable
        } else {
            let desc: u16 = self.desc.into();
            error!("Unknown packed desc event flag:{:x}, desc:{:x}", flag, desc);
            PackedNotificationType::Enable
        }
    }
}

pub enum PackedNotificationType {
    Enable,
    Disable,
    Desc(u16),
}

pub struct PackedDescriptorChain {
    avail_wrap_counter: bool,

    /// Current descriptor index within `desc_table`, or `None` if the iterator is exhausted.
    index: Option<u16>,

    /// Number of descriptors returned by the iterator already.
    /// If `count` reaches `queue_size`, the chain has a loop and is therefore invalid.
    count: u16,

    /// Buffer Id, which locates at the last descriptor in the chain
    id: Option<u16>,

    queue_size: u16,

    desc_table: GuestAddress,
}

impl PackedDescriptorChain {
    /// Construct a new iterator over a packed virtqueue descriptor chain.
    ///
    /// # Arguments
    /// * `desc_table` - Guest physical address of the descriptor table.
    /// * `queue_size` - Total number of entries in the descriptor table.
    /// * `avail_wrap_counter` - Current device wrap counter polarity.
    /// * `index` - The index of the first descriptor in the chain.
    pub fn new(
        desc_table: GuestAddress,
        queue_size: u16,
        avail_wrap_counter: bool,
        index: u16,
    ) -> PackedDescriptorChain {
        trace!("starting packed descriptor chain head={index}");
        PackedDescriptorChain {
            index: Some(index),
            count: 0,
            id: None,
            queue_size,
            desc_table,
            avail_wrap_counter,
        }
    }
}

impl DescriptorChainIter for PackedDescriptorChain {
    fn next(&mut self, mem: &GuestMemory) -> Result<Option<Descriptor>> {
        let index = match self.index {
            Some(index) => index,
            None => {
                return Ok(None);
            }
        };

        if index >= self.queue_size {
            bail!(
                "out of bounds descriptor index {} for queue size {}",
                index,
                self.queue_size
            );
        }

        if self.count >= self.queue_size {
            bail!("descriptor chain loop detected");
        }

        let desc_addr = self
            .desc_table
            .checked_add((index as u64) * 16)
            .context("integer overflow")?;
        let desc = PackedDesc::read_from(mem, desc_addr)
            .with_context(|| format!("failed to read desc {:#x}", desc_addr.offset()))?;

        let address: u64 = desc.addr();
        let len: u32 = desc.len();
        let flags: u16 = desc.flags();

        trace!("{index:5}: addr={address:#016x} len={len:#08x} flags={flags:#x}");

        if !desc.is_available(self.avail_wrap_counter as u16) {
            // Missing a descriptor mid-chain means it is malformed.
            bail!("descriptor {index} in the chain is not available");
        }

        if len == 0 {
            bail!("invalid zero-length descriptor");
        }

        let unexpected_flags = flags
            & !(VIRTQ_DESC_F_WRITE | VIRTQ_DESC_F_NEXT | VIRTQ_DESC_F_AVAIL | VIRTQ_DESC_F_USED);
        if unexpected_flags != 0 {
            bail!("unexpected flags in descriptor {index}: {unexpected_flags:#x}")
        }

        let access = if flags & VIRTQ_DESC_F_WRITE != 0 {
            DescriptorAccess::DeviceWrite
        } else {
            DescriptorAccess::DeviceRead
        };

        // If VIRTQ_DESC_F_NEXT exists, the next descriptor in descriptor chain
        // is the next element in descriptor table. When index reaches the end of
        // descriptor table, we need to flip avail_wrap_counter.
        if desc.has_next() {
            if index + 1 < self.queue_size {
                self.index = Some(index + 1);
            } else {
                self.index = Some(0);
                self.avail_wrap_counter = !self.avail_wrap_counter;
            }
        } else {
            self.id = Some(desc.id());
            self.index = None;
        }

        self.count += 1;

        Ok(Some(Descriptor {
            address,
            len,
            access,
        }))
    }

    fn count(&self) -> u16 {
        self.count
    }

    fn id(&self) -> Option<u16> {
        self.id
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packed_desc_event_new() {
        let event = PackedDescEvent::new(0x1234, 0x8001);
        assert_eq!(u16::from(event.desc), 0x1234);
        assert_eq!(u16::from(event.flag), 0x8001);
    }

    #[test]
    fn packed_desc_flags_is_available_matches_is_available() {
        for wrap in [0u16, 1u16] {
            for flags in [
                0u16,
                VIRTQ_DESC_F_AVAIL,
                VIRTQ_DESC_F_USED,
                VIRTQ_DESC_F_AVAIL | VIRTQ_DESC_F_USED,
            ] {
                let desc = PackedDesc {
                    addr: 0.into(),
                    len: 0.into(),
                    id: 0.into(),
                    flags: flags.into(),
                };
                let expected = (wrap == 0 && flags == VIRTQ_DESC_F_USED)
                    || (wrap == 1 && flags == VIRTQ_DESC_F_AVAIL);
                assert_eq!(PackedDesc::flags_is_available(flags, wrap), expected);
                assert_eq!(desc.is_available(wrap), expected);
            }
        }
    }

    #[test]
    fn packed_descriptor_chain_next_succeeds_on_4_byte_aligned_guest_base() {
        assert_eq!(std::mem::offset_of!(PackedDesc, addr), 0);
        // `guest_base = 0x1004` (% 4 == 0, % 8 == 4) with `desc_table = 0x1010` (% 16 == 0)
        // places `PackedDesc.addr` at host offset 12 (4-byte aligned, not 8-byte aligned).
        let mem = GuestMemory::new(&[(GuestAddress(0x1004), 0x1000)]).unwrap();
        let desc_table = GuestAddress(0x1010);
        let raw_desc = PackedDesc {
            addr: 0x2000u64.into(),
            len: 64u32.into(),
            id: 7u16.into(),
            flags: VIRTQ_DESC_F_AVAIL.into(),
        };
        mem.write_obj_at_addr(raw_desc, desc_table).unwrap();

        let mut chain = PackedDescriptorChain::new(desc_table, 4, true, 0);
        let desc = chain
            .next(&mem)
            .unwrap()
            .expect("4-byte-aligned region should still read descriptor addr");
        assert_eq!(desc.address, 0x2000);
        assert_eq!(desc.len, 64);
        assert_eq!(chain.id(), Some(7));
    }
}
