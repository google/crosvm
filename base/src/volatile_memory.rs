// Copyright 2017 The ChromiumOS Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Types for volatile access to memory.
//!
//! Two of the core rules for safe rust is no data races and no aliased mutable references.
//! `VolatileSlice`, along with types that produce it which implement
//! `VolatileMemory`, allow us to sidestep that rule by wrapping pointers that absolutely have to be
//! accessed volatile. Some systems really do need to operate on shared memory and can't have the
//! compiler reordering or eliding access because it has no visibility into what other systems are
//! doing with that hunk of memory.
//!
//! For the purposes of maintaining safety, volatile memory has some rules of its own:
//! 1. No references or slices to volatile memory (`&` or `&mut`).
//! 2. Access should always been done with a volatile read or write.
//!
//! The first rule is because having references of any kind to memory considered volatile would
//! violate pointer aliasing. The second is because unvolatile accesses are inherently undefined if
//! done concurrently without synchronization. With volatile access we know that the compiler has
//! not reordered or elided the access.

use std::cmp::min;
use std::mem::size_of_val;
use std::mem::MaybeUninit;
use std::ptr::copy;
use std::ptr::read_unaligned;
use std::ptr::read_volatile;
use std::ptr::write_bytes;
use std::ptr::write_unaligned;
use std::ptr::write_volatile;
use std::result;
use std::slice;
use std::sync::atomic::AtomicU16;
use std::sync::atomic::Ordering;

use remain::sorted;
use thiserror::Error;
use zerocopy::FromBytes;
use zerocopy::Immutable;
use zerocopy::IntoBytes;

use crate::IoBufMut;

// Alignment-1 wrapper for unaligned volatile reads/writes (std has no *_volatile_unaligned).
#[repr(C, packed)]
struct Packed<T>(T);

/// Minimum byte count to dispatch to architecture-specific bulk inline assembly.
///
/// Smaller copies (including fixed-size `read_obj`/`write_obj` calls, where `count` is a
/// compile-time constant) stay on the portable `Packed<u64..u8>` loop so LLVM can fold the
/// threshold check away and apply scalar replacement on the private host buffer.
#[cfg(all(not(any(kani, miri)), target_arch = "x86_64"))]
const BULK_COPY_THRESHOLD: usize = 512;

#[cfg(all(not(any(kani, miri)), target_arch = "aarch64"))]
const BULK_COPY_THRESHOLD: usize = 64;

/// Copies `count` bytes from `src` to `dst` via `rep movsb` on x86_64.
///
/// Using inline assembly prevents the compiler from eliding, duplicating, or lowering the copy to
/// a non-volatile `memcpy` on shared Normal memory while letting modern ERMS/FSRM CPUs copy bulk
/// slices at near-`memcpy` throughput.
///
/// # Safety
///
/// * `src` must be valid for volatile reads of `count` bytes of Normal memory.
/// * `dst` must be valid for volatile writes of `count` bytes of Normal memory.
/// * `[src, src + count)` and `[dst, dst + count)` must not overlap.
#[cfg(all(not(any(kani, miri)), target_arch = "x86_64"))]
#[inline]
#[deny(unsafe_op_in_unsafe_fn)]
unsafe fn volatile_copy_bulk_x86_64(src: *const u8, dst: *mut u8, count: usize) {
    // SAFETY: Caller guarantees `src` and `dst` are valid, non-overlapping Normal memory for
    // `count` bytes. Rust's `asm!` ABI guarantees DF=0 (forward copy) on x86_64 SysV and Windows
    // x64, and `rep movsb` does not touch the stack or RFLAGS. Omitting `pure`, `readonly`, and
    // `nomem` ensures the compiler treats this as an opaque memory read/write.
    unsafe {
        std::arch::asm!(
            "rep movsb",
            inout("rsi") src => _,
            inout("rdi") dst => _,
            inout("rcx") count => _,
            options(nostack, preserves_flags),
        );
    }
}

/// Copies 32-byte chunks from `src` to `dst` via `ldp`/`stp` on aarch64 (using 128-bit NEON
/// registers when `neon` is enabled, or 64-bit GPRs otherwise). Advances `src` and `dst` by
/// `count - remaining_count` bytes and returns the remaining tail `(src, dst, remaining_count)`
/// where `remaining_count < 32`.
///
/// Using inline assembly prevents the compiler from eliding, duplicating, or lowering the copy to
/// a non-volatile `memcpy` on shared Normal memory.
///
/// # Safety
///
/// * `src` must be valid for volatile reads of `count` bytes of Normal memory.
/// * `dst` must be valid for volatile writes of `count` bytes of Normal memory.
/// * `[src, src + count)` and `[dst, dst + count)` must not overlap.
#[cfg(all(not(any(kani, miri)), target_arch = "aarch64"))]
#[inline]
#[deny(unsafe_op_in_unsafe_fn)]
unsafe fn volatile_copy_bulk_aarch64(
    mut src: *const u8,
    mut dst: *mut u8,
    count: usize,
) -> (*const u8, *mut u8, usize) {
    let chunks = count / 32;
    if chunks == 0 {
        return (src, dst, count);
    }
    // SAFETY: Caller guarantees `src` and `dst` are valid, non-overlapping Normal memory for
    // `count >= chunks * 32` bytes. `chunks >= 1`, so the loop terminates after `chunks`
    // iterations, advancing `src` and `dst` by `chunks * 32` bytes. On aarch64 Normal memory,
    // SIMD and GPR `ldp`/`stp` support arbitrary byte alignment. Omitting `pure`, `readonly`,
    // `nomem`, and `preserves_flags` reflects memory side effects and `subs` flag updates.
    unsafe {
        #[cfg(target_feature = "neon")]
        std::arch::asm!(
            "2:",
            "ldp {q0:q}, {q1:q}, [{src}], #32",
            "stp {q0:q}, {q1:q}, [{dst}], #32",
            "subs {n}, {n}, #1",
            "b.ne 2b",
            src = inout(reg) src,
            dst = inout(reg) dst,
            n = inout(reg) chunks => _,
            q0 = out(vreg) _,
            q1 = out(vreg) _,
            options(nostack),
        );
        #[cfg(not(target_feature = "neon"))]
        std::arch::asm!(
            "2:",
            "ldp {t0}, {t1}, [{src}], #16",
            "ldp {t2}, {t3}, [{src}], #16",
            "stp {t0}, {t1}, [{dst}], #16",
            "stp {t2}, {t3}, [{dst}], #16",
            "subs {n}, {n}, #1",
            "b.ne 2b",
            src = inout(reg) src,
            dst = inout(reg) dst,
            n = inout(reg) chunks => _,
            t0 = out(reg) _,
            t1 = out(reg) _,
            t2 = out(reg) _,
            t3 = out(reg) _,
            options(nostack),
        );
    }
    (src, dst, count % 32)
}

/// Copies `count` bytes from shared/volatile memory (`src`) into private host memory (`dst`).
///
/// Uses volatile reads on `src` (preventing compiler elision, duplication, or double-fetches when
/// shared memory is concurrently mutated) and unaligned non-volatile writes on `dst` (allowing
/// scalar replacement and register promotion on the host side). On x86_64 and aarch64, large
/// copies dispatch to an inline-assembly bulk fast path.
///
/// Intended for shared Normal memory (e.g., guest RAM or shared memory mappings), not Device MMIO
/// registers that require aligned single-instruction accesses.
///
/// # Safety
///
/// * `src` must be valid for volatile reads of `count` bytes of Normal memory.
/// * `dst` must be valid for writes of `count` bytes of Normal memory.
/// * The memory regions `[src, src + count)` and `[dst, dst + count)` must not overlap.
#[inline]
#[deny(unsafe_op_in_unsafe_fn)]
pub unsafe fn volatile_copy_from_raw(mut src: *const u8, mut dst: *mut u8, mut count: usize) {
    #[cfg(all(not(any(kani, miri)), target_arch = "x86_64"))]
    if count >= BULK_COPY_THRESHOLD {
        // SAFETY: Trivially matches preconditions.
        unsafe {
            volatile_copy_bulk_x86_64(src, dst, count);
        }
        return;
    }
    #[cfg(all(not(any(kani, miri)), target_arch = "aarch64"))]
    if count >= BULK_COPY_THRESHOLD {
        // SAFETY: Trivially matches preconditions.
        (src, dst, count) = unsafe { volatile_copy_bulk_aarch64(src, dst, count) };
    }
    // SAFETY: `(src, dst, count)` is either the caller's original range or the remaining uncopied
    // tail subrange returned by `volatile_copy_bulk_aarch64`, so `src` is valid for volatile reads
    // of `count` bytes of Normal memory, `dst` is valid for writes of `count` bytes of Normal
    // memory, and the regions do not overlap. `Packed<T>` has alignment 1, and `write_unaligned` /
    // `ptr::write` on `u8` require alignment 1 and allow uninitialized destination memory.
    unsafe {
        while count >= 8 {
            let v = read_volatile(src as *const Packed<u64>).0;
            write_unaligned(dst as *mut u64, v);
            src = src.add(8);
            dst = dst.add(8);
            count -= 8;
        }
        if count >= 4 {
            let v = read_volatile(src as *const Packed<u32>).0;
            write_unaligned(dst as *mut u32, v);
            src = src.add(4);
            dst = dst.add(4);
            count -= 4;
        }
        if count >= 2 {
            let v = read_volatile(src as *const Packed<u16>).0;
            write_unaligned(dst as *mut u16, v);
            src = src.add(2);
            dst = dst.add(2);
            count -= 2;
        }
        if count >= 1 {
            dst.write(read_volatile(src));
        }
    }
}

/// Copies `count` bytes from private host memory (`src`) into shared/volatile memory (`dst`).
///
/// Uses unaligned non-volatile reads on `src` and volatile writes on `dst` (preventing compiler
/// elision or duplicate stores to shared memory). On x86_64 and aarch64, large copies dispatch to
/// an inline-assembly bulk fast path.
///
/// Intended for shared Normal memory (e.g., guest RAM or shared memory mappings), not Device MMIO
/// registers that require aligned single-instruction accesses.
///
/// # Safety
///
/// * `src` must be valid for reads of `count` initialized bytes of Normal memory.
/// * `dst` must be valid for volatile writes of `count` bytes of Normal memory.
/// * The memory regions `[src, src + count)` and `[dst, dst + count)` must not overlap.
#[inline]
#[deny(unsafe_op_in_unsafe_fn)]
pub(crate) unsafe fn volatile_copy_to_raw(mut src: *const u8, mut dst: *mut u8, mut count: usize) {
    #[cfg(all(not(any(kani, miri)), target_arch = "x86_64"))]
    if count >= BULK_COPY_THRESHOLD {
        // SAFETY: Trivially matches preconditions.
        unsafe {
            volatile_copy_bulk_x86_64(src, dst, count);
        }
        return;
    }
    #[cfg(all(not(any(kani, miri)), target_arch = "aarch64"))]
    if count >= BULK_COPY_THRESHOLD {
        // SAFETY: Trivially matches preconditions.
        (src, dst, count) = unsafe { volatile_copy_bulk_aarch64(src, dst, count) };
    }
    // SAFETY: `(src, dst, count)` is either the caller's original range or the remaining uncopied
    // tail subrange returned by `volatile_copy_bulk_aarch64`, so `src` is valid for reads of
    // `count` initialized bytes of Normal memory, `dst` is valid for volatile writes of `count`
    // bytes of Normal memory, and the regions do not overlap. `read_unaligned` / `ptr::read` on
    // `u8` and `Packed<T>` require alignment 1.
    unsafe {
        while count >= 8 {
            let v = read_unaligned(src as *const u64);
            write_volatile(dst as *mut Packed<u64>, Packed(v));
            src = src.add(8);
            dst = dst.add(8);
            count -= 8;
        }
        if count >= 4 {
            let v = read_unaligned(src as *const u32);
            write_volatile(dst as *mut Packed<u32>, Packed(v));
            src = src.add(4);
            dst = dst.add(4);
            count -= 4;
        }
        if count >= 2 {
            let v = read_unaligned(src as *const u16);
            write_volatile(dst as *mut Packed<u16>, Packed(v));
            src = src.add(2);
            dst = dst.add(2);
            count -= 2;
        }
        if count >= 1 {
            write_volatile(dst, src.read());
        }
    }
}

#[sorted]
#[derive(Error, Eq, PartialEq, Debug)]
pub enum VolatileMemoryError {
    /// Address `addr` is misaligned for the requested access.
    #[error("address 0x{addr:x} is misaligned")]
    Misaligned { addr: usize },
    /// `addr` is out of bounds of the volatile memory slice.
    #[error("address 0x{addr:x} is out of bounds")]
    OutOfBounds { addr: usize },
    /// Taking a slice at `base` with `offset` would overflow `usize`.
    #[error("address 0x{base:x} offset by 0x{offset:x} would overflow")]
    Overflow { base: usize, offset: usize },
}

pub type VolatileMemoryResult<T> = result::Result<T, VolatileMemoryError>;

use crate::VolatileMemoryError as Error;
type Result<T> = VolatileMemoryResult<T>;

/// Trait for types that support raw volatile access to their data.
pub trait VolatileMemory {
    /// Gets a slice of memory at `offset` that is `count` bytes in length and supports volatile
    /// access.
    fn get_slice(&self, offset: usize, count: usize) -> Result<VolatileSlice>;
}

/// A slice of raw memory that supports volatile access. Like `std::io::IoSliceMut`, this type is
/// guaranteed to be ABI-compatible with `libc::iovec` but unlike `IoSliceMut`, it doesn't
/// automatically deref to `&mut [u8]`.
#[derive(Copy, Clone, Debug)]
#[repr(transparent)]
pub struct VolatileSlice<'a>(IoBufMut<'a>);

impl<'a> VolatileSlice<'a> {
    /// Creates a slice of raw memory that must support volatile access.
    pub fn new(buf: &mut [u8]) -> VolatileSlice {
        VolatileSlice(IoBufMut::new(buf))
    }

    /// Creates a `VolatileSlice` from a pointer and a length.
    ///
    /// # Safety
    ///
    /// In order to use this method safely, `addr` must be valid for reads and writes of `len` bytes
    /// and should live for the entire duration of lifetime `'a`.
    pub unsafe fn from_raw_parts(addr: *mut u8, len: usize) -> VolatileSlice<'a> {
        VolatileSlice(IoBufMut::from_raw_parts(addr, len))
    }

    /// Gets a const pointer to this slice's memory.
    pub fn as_ptr(&self) -> *const u8 {
        self.0.as_ptr()
    }

    /// Gets a mutable pointer to this slice's memory.
    pub fn as_mut_ptr(&self) -> *mut u8 {
        self.0.as_mut_ptr()
    }

    /// Gets the size of this slice.
    pub fn size(&self) -> usize {
        self.0.len()
    }

    /// Advance the starting position of this slice.
    ///
    /// Panics if `count > self.size()`.
    pub fn advance(&mut self, count: usize) {
        self.0.advance(count)
    }

    /// Shorten the length of the slice.
    ///
    /// Has no effect if `len > self.size()`.
    pub fn truncate(&mut self, len: usize) {
        self.0.truncate(len)
    }

    /// Returns this `VolatileSlice` as an `IoBufMut`.
    pub fn as_iobuf(&self) -> &IoBufMut {
        &self.0
    }

    /// Converts a slice of `VolatileSlice`s into a slice of `IoBufMut`s
    #[allow(clippy::wrong_self_convention)]
    pub fn as_iobufs<'mem, 'slice>(
        iovs: &'slice [VolatileSlice<'mem>],
    ) -> &'slice [IoBufMut<'mem>] {
        // SAFETY:
        // Safe because `VolatileSlice` is ABI-compatible with `IoBufMut`.
        unsafe { slice::from_raw_parts(iovs.as_ptr() as *const IoBufMut, iovs.len()) }
    }

    /// Converts a mutable slice of `VolatileSlice`s into a mutable slice of `IoBufMut`s
    #[inline]
    pub fn as_iobufs_mut<'mem, 'slice>(
        iovs: &'slice mut [VolatileSlice<'mem>],
    ) -> &'slice mut [IoBufMut<'mem>] {
        // SAFETY:
        // Safe because `VolatileSlice` is ABI-compatible with `IoBufMut`.
        unsafe { slice::from_raw_parts_mut(iovs.as_mut_ptr() as *mut IoBufMut, iovs.len()) }
    }

    /// Creates a copy of this slice with the address increased by `count` bytes, and the size
    /// reduced by `count` bytes.
    pub fn offset(self, count: usize) -> Result<VolatileSlice<'a>> {
        let new_addr = (self.as_mut_ptr() as usize).checked_add(count).ok_or(
            VolatileMemoryError::Overflow {
                base: self.as_mut_ptr() as usize,
                offset: count,
            },
        )?;
        let new_size = self
            .size()
            .checked_sub(count)
            .ok_or(VolatileMemoryError::OutOfBounds { addr: new_addr })?;

        // SAFETY:
        // Safe because the memory has the same lifetime and points to a subset of the memory of the
        // original slice.
        unsafe { Ok(VolatileSlice::from_raw_parts(new_addr as *mut u8, new_size)) }
    }

    /// Similar to `get_slice` but the returned slice outlives this slice.
    ///
    /// The returned slice's lifetime is still limited by the underlying data's lifetime.
    pub fn sub_slice(self, offset: usize, count: usize) -> Result<VolatileSlice<'a>> {
        let mem_end = offset
            .checked_add(count)
            .ok_or(VolatileMemoryError::Overflow {
                base: offset,
                offset: count,
            })?;
        if mem_end > self.size() {
            return Err(Error::OutOfBounds { addr: mem_end });
        }
        let new_addr = (self.as_mut_ptr() as usize).checked_add(offset).ok_or(
            VolatileMemoryError::Overflow {
                base: self.as_mut_ptr() as usize,
                offset,
            },
        )?;

        // SAFETY:
        // Safe because we have verified that the new memory is a subset of the original slice.
        Ok(unsafe { VolatileSlice::from_raw_parts(new_addr as *mut u8, count) })
    }

    /// Sets each byte of this slice with the given byte, similar to `memset`.
    ///
    /// The bytes of this slice are accessed in an arbitray order.
    ///
    /// # Examples
    ///
    /// ```
    /// # use base::VolatileSlice;
    /// # fn test_write_45() -> Result<(), ()> {
    /// let mut mem = [0u8; 32];
    /// let vslice = VolatileSlice::new(&mut mem[..]);
    /// vslice.write_bytes(45);
    /// for &v in &mem[..] {
    ///     assert_eq!(v, 45);
    /// }
    /// # Ok(())
    /// # }
    pub fn write_bytes(&self, value: u8) {
        // SAFETY:
        // Safe because the memory is valid and needs only byte alignment.
        unsafe {
            write_bytes(self.as_mut_ptr(), value, self.size());
        }
    }

    /// Copies `self.size()` or `buf.len()` times the size of `T` bytes, whichever is smaller, to
    /// `buf`.
    ///
    /// The copy happens from smallest to largest address using volatile reads. Intended for shared
    /// Normal memory (e.g., guest RAM), not Device MMIO registers.
    ///
    /// # Examples
    ///
    /// ```
    /// # use std::fs::File;
    /// # use std::path::Path;
    /// # use base::VolatileSlice;
    /// # fn test_write_null() -> Result<(), ()> {
    /// let mut mem = [0u8; 32];
    /// let vslice = VolatileSlice::new(&mut mem[..]);
    /// let mut buf = [5u8; 16];
    /// vslice.copy_to(&mut buf[..]);
    /// for v in &buf[..] {
    ///     assert_eq!(buf[0], 0);
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn copy_to<T>(&self, buf: &mut [T])
    where
        T: FromBytes + IntoBytes + Copy,
    {
        let n = min(size_of_val(buf), self.size());
        // SAFETY: `self.as_ptr()` is valid for volatile reads of at least `n` bytes, `buf` is
        // valid for writes of `n` bytes and does not overlap `self`, and `T: FromBytes` allows any
        // initialized bit pattern.
        unsafe {
            volatile_copy_from_raw(self.as_ptr(), buf.as_mut_ptr() as *mut u8, n);
        }
    }

    /// Copies `self.size()` or `slice.size()` bytes, whichever is smaller, to `slice`.
    ///
    /// The copies happen in an undefined order.
    /// # Examples
    ///
    /// ```
    /// # use base::VolatileMemory;
    /// # use base::VolatileSlice;
    /// # fn test_write_null() -> Result<(), ()> {
    /// let mut mem = [0u8; 32];
    /// let vslice = VolatileSlice::new(&mut mem[..]);
    /// vslice.copy_to_volatile_slice(vslice.get_slice(16, 16).map_err(|_| ())?);
    /// # Ok(())
    /// # }
    /// ```
    pub fn copy_to_volatile_slice(&self, slice: VolatileSlice) {
        // SAFETY: Safe because slice is valid and is byte aligned.
        unsafe {
            copy(
                self.as_mut_ptr() as *const u8,
                slice.as_mut_ptr(),
                min(self.size(), slice.size()),
            );
        }
    }

    /// Copies `self.size()` or `buf.len()` times the size of `T` bytes, whichever is smaller, to
    /// this slice's memory.
    ///
    /// The copy happens from smallest to largest address using volatile writes. Intended for
    /// shared Normal memory (e.g., guest RAM), not Device MMIO registers.
    ///
    /// # Examples
    ///
    /// ```
    /// # use std::fs::File;
    /// # use std::path::Path;
    /// # use base::VolatileMemory;
    /// # use base::VolatileSlice;
    /// # fn test_write_null() -> Result<(), ()> {
    /// let mut mem = [0u8; 32];
    /// let vslice = VolatileSlice::new(&mut mem[..]);
    /// let buf = [5u8; 64];
    /// vslice.copy_from(&buf[..]);
    /// let mut copy_buf = [0u32; 4];
    /// vslice.copy_to(&mut copy_buf);
    /// for i in 0..4 {
    ///     assert_eq!(copy_buf[i], 0x05050505);
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn copy_from<T>(&self, buf: &[T])
    where
        T: IntoBytes + Copy,
    {
        let n = min(size_of_val(buf), self.size());
        // SAFETY: `buf` is valid for reads of `n` initialized bytes (`T: IntoBytes + Copy`
        // guarantees all bytes are initialized with no interior mutability) and does not overlap
        // `self`, and `self.as_mut_ptr()` is valid for volatile writes of at least `n` bytes.
        unsafe {
            volatile_copy_to_raw(buf.as_ptr() as *const u8, self.as_mut_ptr(), n);
        }
    }

    /// Returns a pointer to `[offset, offset + count)` within `self`, or an error if that range
    /// exceeds `self`.
    #[inline]
    fn checked_ptr(&self, offset: usize, count: usize) -> Result<*const u8> {
        let mem_end = offset
            .checked_add(count)
            .ok_or(VolatileMemoryError::Overflow {
                base: offset,
                offset: count,
            })?;
        if mem_end > self.size() {
            return Err(Error::OutOfBounds { addr: mem_end });
        }
        // SAFETY: `offset <= mem_end <= self.size()`, so `offset` stays within (or, for empty
        // ranges, at the end of) the memory region covered by `self`.
        Ok(unsafe { self.as_ptr().add(offset) })
    }

    /// Validates that `[offset, offset + size_of::<T>())` lies within `self` and that the
    /// resulting host pointer is naturally aligned for `T`.
    #[inline]
    fn checked_aligned_ptr<T>(&self, offset: usize) -> Result<*const T> {
        let ptr = self.checked_ptr(offset, size_of::<T>())?.cast::<T>();
        if !ptr.is_aligned() {
            return Err(Error::Misaligned { addr: ptr as usize });
        }
        Ok(ptr)
    }

    /// Atomically loads a `u16` at `offset` with the given memory `order`.
    ///
    /// Returns [`VolatileMemoryError::Overflow`] or [`VolatileMemoryError::OutOfBounds`] if
    /// `[offset, offset + 2)` exceeds `self`, or [`VolatileMemoryError::Misaligned`] if the
    /// resulting host pointer is not aligned for `AtomicU16`.
    ///
    /// # Panics
    ///
    /// Panics if `order` is [`Ordering::Release`] or [`Ordering::AcqRel`], like
    /// [`AtomicU16::load`].
    #[inline]
    pub fn load_atomic_u16(&self, offset: usize, order: Ordering) -> Result<u16> {
        let ptr = self.checked_aligned_ptr::<AtomicU16>(offset)?;
        // SAFETY: `checked_aligned_ptr` verified that `ptr` is within `self` and aligned for
        // `AtomicU16`. `VolatileSlice` permits no `&mut`, and `AtomicU16` allows mutation through
        // `&`, so the reference does not alias a `&mut`. Other threads, other processes, or the
        // guest may access the same bytes concurrently with non-atomic or differently sized
        // accesses. That would be a data race, which we accept as for the other accessors on this
        // type: the access is still a single aligned hardware load, so a race can only affect the
        // value read.
        let atomic = unsafe { &*ptr };
        Ok(atomic.load(order))
    }

    /// Atomically stores `val` as a `u16` at `offset` with the given memory `order`.
    ///
    /// Returns [`VolatileMemoryError::Overflow`] or [`VolatileMemoryError::OutOfBounds`] if
    /// `[offset, offset + 2)` exceeds `self`, or [`VolatileMemoryError::Misaligned`] if the
    /// resulting host pointer is not aligned for `AtomicU16`.
    ///
    /// # Panics
    ///
    /// Panics if `order` is [`Ordering::Acquire`] or [`Ordering::AcqRel`], like
    /// [`AtomicU16::store`].
    #[inline]
    pub fn store_atomic_u16(&self, val: u16, offset: usize, order: Ordering) -> Result<()> {
        let ptr = self.checked_aligned_ptr::<AtomicU16>(offset)?;
        // SAFETY: `checked_aligned_ptr` verified that `ptr` is within `self` and aligned for
        // `AtomicU16`. `VolatileSlice` permits no `&mut`, and `AtomicU16` allows mutation through
        // `&`, so the reference does not alias a `&mut`. Other threads, other processes, or the
        // guest may access the same bytes concurrently with non-atomic or differently sized
        // accesses. That would be a data race, which we accept as for the other accessors on this
        // type: the access is still a single aligned hardware store, so a race can only affect the
        // values others read.
        let atomic = unsafe { &*ptr };
        atomic.store(val, order);
        Ok(())
    }

    /// Atomically stores `val` as a `u32` at `offset` with the given memory `order`.
    ///
    /// Returns [`VolatileMemoryError::Overflow`] or [`VolatileMemoryError::OutOfBounds`] if
    /// `[offset, offset + 4)` exceeds `self`, or [`VolatileMemoryError::Misaligned`] if the
    /// resulting host pointer is not aligned for `AtomicU32`.
    ///
    /// # Panics
    ///
    /// Panics if `order` is [`Ordering::Acquire`] or [`Ordering::AcqRel`], like
    /// [`AtomicU32::store`](std::sync::atomic::AtomicU32::store).
    #[inline]
    pub fn store_atomic_u32(&self, val: u32, offset: usize, order: Ordering) -> Result<()> {
        let ptr = self.checked_aligned_ptr::<std::sync::atomic::AtomicU32>(offset)?;
        // SAFETY: `checked_aligned_ptr` verified that `ptr` is within `self` and aligned for
        // `AtomicU32`. `VolatileSlice` permits no `&mut`, and `AtomicU32` allows mutation through
        // `&`, so the reference does not alias a `&mut`. Other threads, other processes, or the
        // guest may access the same bytes concurrently with non-atomic or differently sized
        // accesses. That would be a data race, which we accept as for the other accessors on this
        // type: the access is still a single aligned hardware store, so a race can only affect the
        // values others read.
        let atomic = unsafe { &*ptr };
        atomic.store(val, order);
        Ok(())
    }

    /// Writes an object at the specified offset using volatile writes.
    /// Returns Ok(()) if the object fits, or Err if it extends past the end.
    ///
    /// This method supports unaligned offsets and is for writing to shared Normal memory (e.g.
    /// guest RAM or shared memory), not Device MMIO.
    ///
    /// # Examples
    /// * Write a u64 at offset 16.
    ///
    /// ```
    /// #   use base::VolatileSlice;
    /// #   let mut mem = [0u8; 32];
    /// #   let vslice = VolatileSlice::new(&mut mem[..]);
    ///     let res = vslice.write_obj(55u64, 16);
    ///     assert!(res.is_ok());
    /// ```
    #[inline]
    pub fn write_obj<T: IntoBytes + Immutable>(&self, val: T, offset: usize) -> Result<()> {
        let ptr = self.checked_ptr(offset, size_of::<T>())?;
        // SAFETY:
        // `checked_ptr` checked the bounds above, `T: IntoBytes + Immutable` guarantees all bytes
        // of `val` are initialized with no interior mutability, and `val` is a local stack value
        // that does not overlap `self`.
        unsafe {
            volatile_copy_to_raw(val.as_bytes().as_ptr(), ptr.cast_mut(), size_of::<T>());
        }
        Ok(())
    }

    /// Reads an object at the given offset using volatile reads.
    /// Reading from a volatile area isn't strictly atomic as it could change mid-read; however,
    /// `T: FromBytes` accepts any initialized bit pattern, and volatile reads prevent
    /// compiler-introduced double fetches after the copy.
    ///
    /// This method supports unaligned offsets and is for reading from shared Normal memory (e.g.
    /// guest RAM or shared memory), not Device MMIO.
    ///
    /// # Examples
    /// * Read a u64 written to offset 16.
    ///
    /// ```
    /// #   use base::VolatileSlice;
    /// #   let mut mem = [0u8; 32];
    /// #   let vslice = VolatileSlice::new(&mut mem[..]);
    ///     let res = vslice.write_obj(55u64, 16);
    ///     assert!(res.is_ok());
    ///     let num: u64 = vslice.read_obj(16).unwrap();
    ///     assert_eq!(55, num);
    /// ```
    #[inline]
    pub fn read_obj<T: FromBytes>(&self, offset: usize) -> Result<T> {
        let ptr = self.checked_ptr(offset, size_of::<T>())?;
        let mut val = MaybeUninit::<T>::uninit();
        // SAFETY:
        // `checked_ptr` checked the bounds above, `val` is a local stack buffer valid for writes of
        // `size_of::<T>()` bytes that does not overlap `self`, and `T: FromBytes` guarantees any
        // initialized bit pattern is a valid `T`.
        unsafe {
            volatile_copy_from_raw(ptr, val.as_mut_ptr().cast::<u8>(), size_of::<T>());
            Ok(val.assume_init())
        }
    }

    /// Returns whether all bytes in this slice are zero or not.
    ///
    /// This is optimized for [VolatileSlice] aligned with 16 bytes.
    ///
    /// TODO(b/274840085): Use SIMD for better performance.
    pub fn is_all_zero(&self) -> bool {
        const MASK_4BIT: usize = 0x0f;
        let head_addr = self.as_ptr() as usize;
        // Round up by 16
        let aligned_head_addr = (head_addr + MASK_4BIT) & !MASK_4BIT;
        let tail_addr = head_addr + self.size();
        // Round down by 16
        let aligned_tail_addr = tail_addr & !MASK_4BIT;

        if aligned_head_addr > aligned_tail_addr {
            // The slice does not cross a 16-byte aligned boundary; check only [head_addr,
            // tail_addr).
            // SAFETY: The range [head_addr, tail_addr) is within VolatileSlice.
            return unsafe { is_all_zero_naive(head_addr, tail_addr) };
        }

        // Check 16 bytes at once. The addresses should be 16 bytes aligned for better performance.
        if (aligned_head_addr..aligned_tail_addr).step_by(16).any(
            |aligned_addr|
                // SAFETY: Each aligned_addr is within VolatileSlice
                unsafe { *(aligned_addr as *const u128) } != 0,
        ) {
            return false;
        }

        if head_addr == aligned_head_addr && tail_addr == aligned_tail_addr {
            // If head_addr and tail_addr are aligned, we can skip the unaligned part which contains
            // at least 2 conditional branches.
            true
        } else {
            // Check unaligned part.
            // SAFETY: The range [head_addr, aligned_head_addr) and [aligned_tail_addr, tail_addr)
            // are within VolatileSlice.
            unsafe {
                is_all_zero_naive(head_addr, aligned_head_addr)
                    && is_all_zero_naive(aligned_tail_addr, tail_addr)
            }
        }
    }
}

/// Check whether every byte is zero.
///
/// This checks byte by byte.
///
/// # Safety
///
/// * `head_addr` <= `tail_addr`
/// * Bytes between `head_addr` and `tail_addr` is valid to access.
unsafe fn is_all_zero_naive(head_addr: usize, tail_addr: usize) -> bool {
    (head_addr..tail_addr).all(|addr| *(addr as *const u8) == 0)
}

impl VolatileMemory for VolatileSlice<'_> {
    fn get_slice(&self, offset: usize, count: usize) -> Result<VolatileSlice> {
        self.sub_slice(offset, count)
    }
}

impl PartialEq<VolatileSlice<'_>> for VolatileSlice<'_> {
    fn eq(&self, other: &VolatileSlice) -> bool {
        let size = self.size();
        if size != other.size() {
            return false;
        }

        // SAFETY: We pass pointers into valid VolatileSlice regions, and size is checked above.
        let cmp = unsafe { libc::memcmp(self.as_ptr() as _, other.as_ptr() as _, size) };

        cmp == 0
    }
}

/// The `PartialEq` implementation for `VolatileSlice` is reflexive, symmetric, and transitive.
impl Eq for VolatileSlice<'_> {}

impl std::io::Write for VolatileSlice<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let len = buf.len().min(self.size());
        self.copy_from(&buf[..len]);
        self.advance(len);
        Ok(len)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::sync::Arc;
    use std::sync::Barrier;
    use std::thread::spawn;

    use super::*;

    #[derive(Clone)]
    struct VecMem {
        mem: Arc<Vec<u8>>,
    }

    impl VecMem {
        fn new(size: usize) -> VecMem {
            VecMem {
                mem: Arc::new(vec![0u8; size]),
            }
        }
    }

    impl VolatileMemory for VecMem {
        fn get_slice(&self, offset: usize, count: usize) -> Result<VolatileSlice> {
            let mem_end = offset
                .checked_add(count)
                .ok_or(VolatileMemoryError::Overflow {
                    base: offset,
                    offset: count,
                })?;
            if mem_end > self.mem.len() {
                return Err(Error::OutOfBounds { addr: mem_end });
            }

            let new_addr = (self.mem.as_ptr() as usize).checked_add(offset).ok_or(
                VolatileMemoryError::Overflow {
                    base: self.mem.as_ptr() as usize,
                    offset,
                },
            )?;

            Ok(
                // SAFETY: trivially safe
                unsafe { VolatileSlice::from_raw_parts(new_addr as *mut u8, count) },
            )
        }
    }

    #[test]
    fn observe_mutate() {
        let a = VecMem::new(1);
        let a_clone = a.clone();
        a.get_slice(0, 1).unwrap().write_bytes(99);

        let start_barrier = Arc::new(Barrier::new(2));
        let thread_start_barrier = start_barrier.clone();
        let end_barrier = Arc::new(Barrier::new(2));
        let thread_end_barrier = end_barrier.clone();
        spawn(move || {
            thread_start_barrier.wait();
            a_clone.get_slice(0, 1).unwrap().write_bytes(0);
            thread_end_barrier.wait();
        });

        let mut byte = [0u8; 1];
        a.get_slice(0, 1).unwrap().copy_to(&mut byte);
        assert_eq!(byte[0], 99);

        start_barrier.wait();
        end_barrier.wait();

        a.get_slice(0, 1).unwrap().copy_to(&mut byte);
        assert_eq!(byte[0], 0);
    }

    #[test]
    fn slice_size() {
        let a = VecMem::new(100);
        let s = a.get_slice(0, 27).unwrap();
        assert_eq!(s.size(), 27);

        let s = a.get_slice(34, 27).unwrap();
        assert_eq!(s.size(), 27);

        let s = s.get_slice(20, 5).unwrap();
        assert_eq!(s.size(), 5);
    }

    #[test]
    fn slice_overflow_error() {
        let a = VecMem::new(1);
        let res = a.get_slice(usize::MAX, 1).unwrap_err();
        assert_eq!(
            res,
            Error::Overflow {
                base: usize::MAX,
                offset: 1,
            }
        );
    }

    #[test]
    fn slice_oob_error() {
        let a = VecMem::new(100);
        a.get_slice(50, 50).unwrap();
        let res = a.get_slice(55, 50).unwrap_err();
        assert_eq!(res, Error::OutOfBounds { addr: 105 });
    }

    #[test]
    fn is_all_zero_16bytes_aligned() {
        let a = VecMem::new(1024);
        let slice = a.get_slice(0, 1024).unwrap();

        assert!(slice.is_all_zero());
        a.get_slice(129, 1).unwrap().write_bytes(1);
        assert!(!slice.is_all_zero());
    }

    #[test]
    fn is_all_zero_head_not_aligned() {
        let a = VecMem::new(1024);
        let slice = a.get_slice(1, 1023).unwrap();

        assert!(slice.is_all_zero());
        a.get_slice(0, 1).unwrap().write_bytes(1);
        assert!(slice.is_all_zero());
        a.get_slice(1, 1).unwrap().write_bytes(1);
        assert!(!slice.is_all_zero());
        a.get_slice(1, 1).unwrap().write_bytes(0);
        a.get_slice(129, 1).unwrap().write_bytes(1);
        assert!(!slice.is_all_zero());
    }

    #[test]
    fn is_all_zero_tail_not_aligned() {
        let a = VecMem::new(1024);
        let slice = a.get_slice(0, 1023).unwrap();

        assert!(slice.is_all_zero());
        a.get_slice(1023, 1).unwrap().write_bytes(1);
        assert!(slice.is_all_zero());
        a.get_slice(1022, 1).unwrap().write_bytes(1);
        assert!(!slice.is_all_zero());
        a.get_slice(1022, 1).unwrap().write_bytes(0);
        a.get_slice(0, 1).unwrap().write_bytes(1);
        assert!(!slice.is_all_zero());
    }

    #[test]
    fn is_all_zero_no_aligned_16bytes() {
        let a = VecMem::new(1024);
        let slice = a.get_slice(1, 16).unwrap();

        assert!(slice.is_all_zero());
        a.get_slice(0, 1).unwrap().write_bytes(1);
        assert!(slice.is_all_zero());
        for i in 1..17 {
            a.get_slice(i, 1).unwrap().write_bytes(1);
            assert!(!slice.is_all_zero());
            a.get_slice(i, 1).unwrap().write_bytes(0);
        }
        a.get_slice(17, 1).unwrap().write_bytes(1);
        assert!(slice.is_all_zero());
    }

    #[test]
    fn write_partial() {
        let mem = VecMem::new(1024);
        let mut slice = mem.get_slice(1, 16).unwrap();
        slice.write_bytes(0xCC);

        // Writing 4 bytes should succeed and advance the slice by 4 bytes.
        let write_len = slice.write(&[1, 2, 3, 4]).unwrap();
        assert_eq!(write_len, 4);
        assert_eq!(slice.size(), 16 - 4);

        // The written data should appear in the memory at offset 1.
        assert_eq!(mem.mem[1..=4], [1, 2, 3, 4]);

        // The next byte of the slice should be unmodified.
        assert_eq!(mem.mem[5], 0xCC);
    }

    #[test]
    fn write_multiple() {
        let mem = VecMem::new(1024);
        let mut slice = mem.get_slice(1, 16).unwrap();
        slice.write_bytes(0xCC);

        // Writing 4 bytes should succeed and advance the slice by 4 bytes.
        let write_len = slice.write(&[1, 2, 3, 4]).unwrap();
        assert_eq!(write_len, 4);
        assert_eq!(slice.size(), 16 - 4);

        // The next byte of the slice should be unmodified.
        assert_eq!(mem.mem[5], 0xCC);

        // Writing another 4 bytes should succeed and advance the slice again.
        let write2_len = slice.write(&[5, 6, 7, 8]).unwrap();
        assert_eq!(write2_len, 4);
        assert_eq!(slice.size(), 16 - 4 - 4);

        // The written data should appear in the memory at offset 1.
        assert_eq!(mem.mem[1..=8], [1, 2, 3, 4, 5, 6, 7, 8]);

        // The next byte of the slice should be unmodified.
        assert_eq!(mem.mem[9], 0xCC);
    }

    #[test]
    fn write_exact_slice_size() {
        let mem = VecMem::new(1024);
        let mut slice = mem.get_slice(1, 4).unwrap();
        slice.write_bytes(0xCC);

        // Writing 4 bytes should succeed and consume the entire slice.
        let write_len = slice.write(&[1, 2, 3, 4]).unwrap();
        assert_eq!(write_len, 4);
        assert_eq!(slice.size(), 0);

        // The written data should appear in the memory at offset 1.
        assert_eq!(mem.mem[1..=4], [1, 2, 3, 4]);

        // The byte after the slice should be unmodified.
        assert_eq!(mem.mem[5], 0);
    }

    #[test]
    fn write_more_than_slice_size() {
        let mem = VecMem::new(1024);
        let mut slice = mem.get_slice(1, 4).unwrap();
        slice.write_bytes(0xCC);

        // Attempting to write 5 bytes should succeed but only write 4 bytes.
        let write_len = slice.write(&[1, 2, 3, 4, 5]).unwrap();
        assert_eq!(write_len, 4);
        assert_eq!(slice.size(), 0);

        // The written data should appear in the memory at offset 1.
        assert_eq!(mem.mem[1..=4], [1, 2, 3, 4]);

        // The byte after the slice should be unmodified.
        assert_eq!(mem.mem[5], 0);
    }

    #[test]
    fn write_empty_slice() {
        let mem = VecMem::new(1024);
        let mut slice = mem.get_slice(1, 0).unwrap();

        // Writing to an empty slice should always return 0.
        assert_eq!(slice.write(&[1, 2, 3, 4]).unwrap(), 0);
        assert_eq!(slice.write(&[5, 6, 7, 8]).unwrap(), 0);
        assert_eq!(slice.write(&[]).unwrap(), 0);
    }

    #[test]
    fn is_all_zero_sub_16bytes_unaligned() {
        let a = VecMem::new(64);
        // Set all bytes to non-zero, then zero only a 4-byte unaligned subslice [3..7].
        a.get_slice(0, 64).unwrap().write_bytes(0xFF);
        let slice = a.get_slice(3, 4).unwrap();
        slice.write_bytes(0);
        assert!(slice.is_all_zero());

        // An empty unaligned slice inside non-zero memory must also be all-zero.
        let empty_slice = a.get_slice(3, 0).unwrap();
        assert!(empty_slice.is_all_zero());
    }

    #[test]
    fn volatile_copy_raw_sizes_and_alignments() {
        use std::mem::MaybeUninit;

        let pattern: Vec<u8> = (0..128).map(|i| (i * 37 + 13) as u8).collect();

        for count in 0..=73 {
            for src_off in 0..8 {
                for dst_off in 0..8 {
                    // Test volatile_copy_from_raw into uninitialized memory with canary guards.
                    let mut src_buf = [0xEEu8; 96];
                    src_buf[src_off..src_off + count].copy_from_slice(&pattern[..count]);

                    let mut dst_buf = [MaybeUninit::new(0xA5u8); 96];
                    // Also exercise genuinely uninitialized target bytes inside [dst_off..dst_off +
                    // count].
                    for slot in &mut dst_buf[dst_off..dst_off + count] {
                        *slot = MaybeUninit::uninit();
                    }

                    // SAFETY: `src_buf` has `count` initialized bytes at `src_off`, `dst_buf` has
                    // space for `count` bytes at `dst_off`, and the two stack arrays do not
                    // overlap.
                    unsafe {
                        volatile_copy_from_raw(
                            src_buf.as_ptr().add(src_off),
                            dst_buf.as_mut_ptr().add(dst_off) as *mut u8,
                            count,
                        );
                    }

                    // SAFETY: Canaries were initialized to 0xA5 and `[dst_off..dst_off + count]`
                    // was initialized by `volatile_copy_from_raw`.
                    let dst_init: [u8; 96] = unsafe { std::mem::transmute(dst_buf) };
                    assert!(dst_init[..dst_off].iter().all(|&b| b == 0xA5));
                    assert_eq!(&dst_init[dst_off..dst_off + count], &pattern[..count]);
                    assert!(dst_init[dst_off + count..].iter().all(|&b| b == 0xA5));

                    // Test volatile_copy_to_raw with canary guards.
                    let mut out_buf = [0x5Au8; 96];
                    // SAFETY: `src_buf` has `count` initialized bytes at `src_off`, `out_buf` is
                    // valid for `count` writes at `dst_off`, and the two stack arrays do not
                    // overlap.
                    unsafe {
                        volatile_copy_to_raw(
                            src_buf.as_ptr().add(src_off),
                            out_buf.as_mut_ptr().add(dst_off),
                            count,
                        );
                    }
                    assert!(out_buf[..dst_off].iter().all(|&b| b == 0x5A));
                    assert_eq!(&out_buf[dst_off..dst_off + count], &pattern[..count]);
                    assert!(out_buf[dst_off + count..].iter().all(|&b| b == 0x5A));
                }
            }
        }
    }

    #[test]
    fn volatile_copy_raw_bulk_sizes_and_alignments() {
        use std::mem::MaybeUninit;

        const MAX_COUNT: usize = 4097;
        const BUF_LEN: usize = MAX_COUNT + 16;
        let pattern: Vec<u8> = (0..MAX_COUNT)
            .map(|i| {
                (i.wrapping_mul(37)
                    .wrapping_add((i >> 8).wrapping_mul(13))
                    .wrapping_add(7)) as u8
            })
            .collect();
        let sizes = [
            63, 64, 65, 95, 96, 97, 127, 128, 129, 255, 256, 257, 511, 512, 513, 543, 544, 545,
            1023, 1024, 1025, 4095, 4096, 4097,
        ];

        let mut src_buf = vec![0xEEu8; BUF_LEN];
        let mut dst_buf = vec![MaybeUninit::new(0xA5u8); BUF_LEN];
        let mut out_buf = vec![0x5Au8; BUF_LEN];

        for &count in &sizes {
            for src_off in 0..8 {
                for dst_off in 0..8 {
                    src_buf.fill(0xEE);
                    src_buf[src_off..src_off + count].copy_from_slice(&pattern[..count]);

                    dst_buf.fill(MaybeUninit::new(0xA5));
                    for slot in &mut dst_buf[dst_off..dst_off + count] {
                        *slot = MaybeUninit::uninit();
                    }

                    // SAFETY: `src_buf` has `count` initialized bytes at `src_off`, `dst_buf` has
                    // space for `count` bytes at `dst_off`, and the two heap buffers do not
                    // overlap.
                    unsafe {
                        volatile_copy_from_raw(
                            src_buf.as_ptr().add(src_off),
                            dst_buf.as_mut_ptr().add(dst_off) as *mut u8,
                            count,
                        );
                    }

                    // SAFETY: Canaries were initialized to 0xA5 and `[dst_off..dst_off + count]`
                    // was initialized by `volatile_copy_from_raw`.
                    let dst_init = unsafe {
                        std::slice::from_raw_parts(dst_buf.as_ptr() as *const u8, BUF_LEN)
                    };
                    assert!(dst_init[..dst_off].iter().all(|&b| b == 0xA5));
                    assert_eq!(&dst_init[dst_off..dst_off + count], &pattern[..count]);
                    assert!(dst_init[dst_off + count..].iter().all(|&b| b == 0xA5));

                    out_buf.fill(0x5A);
                    // SAFETY: `src_buf` has `count` initialized bytes at `src_off`, `out_buf` is
                    // valid for `count` writes at `dst_off`, and the two heap buffers do not
                    // overlap.
                    unsafe {
                        volatile_copy_to_raw(
                            src_buf.as_ptr().add(src_off),
                            out_buf.as_mut_ptr().add(dst_off),
                            count,
                        );
                    }
                    assert!(out_buf[..dst_off].iter().all(|&b| b == 0x5A));
                    assert_eq!(&out_buf[dst_off..dst_off + count], &pattern[..count]);
                    assert!(out_buf[dst_off + count..].iter().all(|&b| b == 0x5A));
                }
            }
        }
    }

    #[derive(
        Copy,
        Clone,
        Debug,
        PartialEq,
        Eq,
        FromBytes,
        IntoBytes,
        zerocopy::Immutable,
        zerocopy::KnownLayout,
    )]
    #[repr(C)]
    struct ByteArrayDesc {
        addr: [u8; 8],
        len: [u8; 4],
        flags: [u8; 2],
        next: [u8; 2],
    }

    #[test]
    fn copy_to_from_unaligned_and_zst() {
        let mut mem = [0u8; 64];

        for offset in 0..8 {
            mem.fill(0xCC);
            let src = [0x11223344u32, 0x55667788u32, 0x99AABBCCu32, 0xDDEEFF00u32];
            let mut dst = [0u32; 4];
            {
                let slice = VolatileSlice::new(&mut mem[offset..offset + 16]);
                slice.copy_from(&src);
                slice.copy_to(&mut dst);
            }
            assert_eq!(dst, src);
            assert!(mem[..offset].iter().all(|&b| b == 0xCC));
            assert!(mem[offset + 16..].iter().all(|&b| b == 0xCC));

            // Struct with byte-array fields (like virtio descriptors using Le64/Le32/Le16).
            mem.fill(0xCC);
            let descs = [ByteArrayDesc {
                addr: [1, 2, 3, 4, 5, 6, 7, 8],
                len: [9, 10, 11, 12],
                flags: [13, 14],
                next: [15, 16],
            }];
            let mut out_descs = [ByteArrayDesc {
                addr: [0; 8],
                len: [0; 4],
                flags: [0; 2],
                next: [0; 2],
            }];
            {
                let slice = VolatileSlice::new(&mut mem[offset..offset + 16]);
                slice.copy_from(&descs);
                slice.copy_to(&mut out_descs);
            }
            assert_eq!(out_descs, descs);
            assert!(mem[..offset].iter().all(|&b| b == 0xCC));
            assert!(mem[offset + 16..].iter().all(|&b| b == 0xCC));
        }

        // Slice smaller than buffer: 7-byte slice with [u32; 2] (8 bytes) copies 7 bytes.
        mem.fill(0xAA);
        let src_u32 = [0x01020304u32, 0x05060708u32];
        let init_dst = [0xDEADBEEFu32; 2];
        let mut odd_dst = init_dst;
        {
            let odd_slice = VolatileSlice::new(&mut mem[1..8]);
            odd_slice.copy_from(&src_u32);
            odd_slice.copy_to(&mut odd_dst);
        }
        assert_eq!(mem[0], 0xAA);
        assert_eq!(&mem[1..8], &src_u32.as_bytes()[..7]);
        assert_eq!(&mem[8..12], &[0xAA; 4]);
        assert_eq!(&odd_dst.as_bytes()[..7], &src_u32.as_bytes()[..7]);
        assert_eq!(odd_dst.as_bytes()[7], init_dst.as_bytes()[7]);

        // Slice larger than buffer: 16-byte slice with [u32; 2] (8 bytes) leaves trailing bytes
        // untouched.
        mem.fill(0xBB);
        let mut small_dst = [0u32; 2];
        {
            let large_slice = VolatileSlice::new(&mut mem[3..19]);
            large_slice.copy_from(&[0x12345678u32, 0x9ABCDEF0u32]);
            large_slice.copy_to(&mut small_dst);
        }
        assert_eq!(small_dst, [0x12345678u32, 0x9ABCDEF0u32]);
        assert!(mem[..3].iter().all(|&b| b == 0xBB));
        assert!(mem[11..].iter().all(|&b| b == 0xBB));

        // Empty slices and zero-sized types must be no-ops without division by zero.
        let slice = VolatileSlice::new(&mut mem[3..8]);
        slice.copy_from::<u32>(&[]);
        slice.copy_to::<u32>(&mut []);
        slice.copy_from(&[(), (), ()]);
        let mut zst_dst = [(), ()];
        slice.copy_to(&mut zst_dst);
    }

    #[test]
    fn atomic_u16_round_trip_and_errors() {
        #[repr(align(8))]
        struct AlignedBuf([u8; 16]);

        let mut buf = AlignedBuf([0xA5; 16]);
        {
            let slice = VolatileSlice::new(&mut buf.0);
            let base_addr = slice.as_ptr() as usize;

            // Zero offset and exact end-of-slice round trips.
            slice
                .store_atomic_u16(0x1234, 0, Ordering::Relaxed)
                .unwrap();
            assert_eq!(slice.load_atomic_u16(0, Ordering::Relaxed).unwrap(), 0x1234);

            slice
                .store_atomic_u16(0xABCD, 14, Ordering::Release)
                .unwrap();
            assert_eq!(
                slice.load_atomic_u16(14, Ordering::Acquire).unwrap(),
                0xABCD
            );

            // Misaligned offset on an aligned slice.
            assert_eq!(
                slice.load_atomic_u16(1, Ordering::Relaxed),
                Err(Error::Misaligned {
                    addr: base_addr + 1
                })
            );
            assert_eq!(
                slice.store_atomic_u16(0x5555, 13, Ordering::Relaxed),
                Err(Error::Misaligned {
                    addr: base_addr + 13
                })
            );

            // Out-of-bounds: partial overlap and at/past end.
            assert_eq!(
                slice.load_atomic_u16(15, Ordering::Relaxed),
                Err(Error::OutOfBounds { addr: 17 })
            );
            assert_eq!(
                slice.store_atomic_u16(1, 15, Ordering::Relaxed),
                Err(Error::OutOfBounds { addr: 17 })
            );
            assert_eq!(
                slice.load_atomic_u16(16, Ordering::Relaxed),
                Err(Error::OutOfBounds { addr: 18 })
            );

            // Overflow.
            assert_eq!(
                slice.load_atomic_u16(usize::MAX, Ordering::Relaxed),
                Err(Error::Overflow {
                    base: usize::MAX,
                    offset: 2,
                })
            );
            assert_eq!(
                slice.store_atomic_u16(1, usize::MAX - 1, Ordering::Relaxed),
                Err(Error::Overflow {
                    base: usize::MAX - 1,
                    offset: 2,
                })
            );
        }

        // Verify middle canary bytes were not disturbed.
        assert_eq!(&buf.0[2..14], &[0xA5; 12]);

        // Zero offset on an unaligned slice must report Misaligned.
        let unaligned_slice = VolatileSlice::new(&mut buf.0[1..]);
        let unaligned_addr = unaligned_slice.as_ptr() as usize;
        assert_eq!(
            unaligned_slice.load_atomic_u16(0, Ordering::Relaxed),
            Err(Error::Misaligned {
                addr: unaligned_addr
            })
        );
        assert_eq!(
            unaligned_slice.store_atomic_u16(0x9999, 0, Ordering::Relaxed),
            Err(Error::Misaligned {
                addr: unaligned_addr
            })
        );
        // Offset 1 within an odd-aligned slice is 2-byte aligned.
        unaligned_slice
            .store_atomic_u16(0xBEEF, 1, Ordering::Relaxed)
            .unwrap();
        assert_eq!(
            unaligned_slice
                .load_atomic_u16(1, Ordering::Relaxed)
                .unwrap(),
            0xBEEF
        );
    }

    #[test]
    fn atomic_u32_store_and_errors() {
        #[repr(align(8))]
        struct AlignedBuf([u8; 16]);

        let mut buf = AlignedBuf([0xA5; 16]);
        {
            let slice = VolatileSlice::new(&mut buf.0);
            let base_addr = slice.as_ptr() as usize;

            // Zero offset and exact end-of-slice round trips.
            slice
                .store_atomic_u32(0x1234_5678, 0, Ordering::Relaxed)
                .unwrap();
            assert_eq!(slice.read_obj::<u32>(0).unwrap(), 0x1234_5678);

            slice
                .store_atomic_u32(0xAABB_CCDD, 12, Ordering::Relaxed)
                .unwrap();
            assert_eq!(slice.read_obj::<u32>(12).unwrap(), 0xAABB_CCDD);

            // Misaligned offset on an aligned slice.
            assert_eq!(
                slice.store_atomic_u32(0x5555_5555, 2, Ordering::Relaxed),
                Err(Error::Misaligned {
                    addr: base_addr + 2
                })
            );

            // Out-of-bounds: partial overlap.
            assert_eq!(
                slice.store_atomic_u32(1, 13, Ordering::Relaxed),
                Err(Error::OutOfBounds { addr: 17 })
            );

            // Overflow.
            assert_eq!(
                slice.store_atomic_u32(1, usize::MAX - 3, Ordering::Relaxed),
                Err(Error::Overflow {
                    base: usize::MAX - 3,
                    offset: 4,
                })
            );
        }

        // Verify middle canary bytes were not disturbed.
        assert_eq!(&buf.0[4..12], &[0xA5; 8]);

        // Alignment is checked on the host address, not the offset.
        let unaligned_slice = VolatileSlice::new(&mut buf.0[2..]);
        let unaligned_addr = unaligned_slice.as_ptr() as usize;
        assert_eq!(
            unaligned_slice.store_atomic_u32(0x9999_9999, 0, Ordering::Relaxed),
            Err(Error::Misaligned {
                addr: unaligned_addr
            })
        );
        unaligned_slice
            .store_atomic_u32(0xDEAD_BEEF, 2, Ordering::Relaxed)
            .unwrap();
        assert_eq!(unaligned_slice.read_obj::<u32>(2).unwrap(), 0xDEAD_BEEF);
    }

    #[test]
    fn obj_round_trip_and_errors() {
        #[repr(align(8))]
        struct AlignedBuf([u8; 17]);

        let mut buf = AlignedBuf([0x5A; 17]);
        {
            let slice = VolatileSlice::new(&mut buf.0[..16]);

            // Zero offset and exact end-of-slice round trips for u32 and u64.
            slice.write_obj(0x1122_3344u32, 0).unwrap();
            assert_eq!(slice.read_obj::<u32>(0).unwrap(), 0x1122_3344u32);

            slice.write_obj(0x0102_0304_0506_0708u64, 8).unwrap();
            assert_eq!(slice.read_obj::<u64>(8).unwrap(), 0x0102_0304_0506_0708u64);

            // Check exact end-of-slice for u32 as well (12 + 4 == 16).
            slice.write_obj(0xAABB_CCDDu32, 12).unwrap();
            assert_eq!(slice.read_obj::<u32>(12).unwrap(), 0xAABB_CCDDu32);

            // Unaligned offsets.
            for off in [1, 2, 3, 5] {
                slice.write_obj(0x5566_7788u32, off).unwrap();
                assert_eq!(slice.read_obj::<u32>(off).unwrap(), 0x5566_7788u32);
            }
            slice.write_obj(0x1112_1314_1516_1718u64, 7).unwrap();
            assert_eq!(slice.read_obj::<u64>(7).unwrap(), 0x1112_1314_1516_1718u64);

            // Struct round trip.
            let desc = ByteArrayDesc {
                addr: [1, 2, 3, 4, 5, 6, 7, 8],
                len: [9, 10, 11, 12],
                flags: [13, 14],
                next: [15, 16],
            };
            slice.write_obj(desc, 0).unwrap();
            assert_eq!(slice.read_obj::<ByteArrayDesc>(0).unwrap(), desc);

            // ZST at zero offset and exact end-of-slice (offset == size).
            slice.write_obj((), 0).unwrap();
            slice.read_obj::<()>(0).unwrap();
            slice.write_obj((), 16).unwrap();
            slice.read_obj::<()>(16).unwrap();
            assert_eq!(
                slice.read_obj::<()>(17),
                Err(Error::OutOfBounds { addr: 17 })
            );

            // Out-of-bounds: partial overlap and past end.
            assert_eq!(
                slice.read_obj::<u32>(13),
                Err(Error::OutOfBounds { addr: 17 })
            );
            assert_eq!(
                slice.write_obj(0u32, 16),
                Err(Error::OutOfBounds { addr: 20 })
            );

            // Overflow.
            assert_eq!(
                slice.read_obj::<u32>(usize::MAX),
                Err(Error::Overflow {
                    base: usize::MAX,
                    offset: 4,
                })
            );
            assert_eq!(
                slice.write_obj(0u32, usize::MAX - 3),
                Err(Error::Overflow {
                    base: usize::MAX - 3,
                    offset: 4,
                })
            );
        }

        // The byte past the slice was not disturbed.
        assert_eq!(buf.0[16], 0x5A);

        // Empty slice edge cases.
        let mut empty = [];
        let empty_slice = VolatileSlice::new(&mut empty);
        empty_slice.write_obj((), 0).unwrap();
        empty_slice.read_obj::<()>(0).unwrap();
        assert_eq!(
            empty_slice.read_obj::<u16>(0),
            Err(Error::OutOfBounds { addr: 2 })
        );
        assert_eq!(
            empty_slice.read_obj::<()>(1),
            Err(Error::OutOfBounds { addr: 1 })
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[repr(align(16))]
    struct AlignedBuf([u8; 36]);

    /// Proves that `volatile_copy_from_raw` and `volatile_copy_to_raw` never read or write out of
    /// bounds, never violate alignment, preserve surrounding bytes, and match byte-exact copies
    /// across all alignments (`0..8`) and sizes (`0..=23`, covering multi-u64 loops, every
    /// `4`/`2`/`1` tail combination, and exact end-of-allocation / one-past-the-end pointers).
    #[kani::proof]
    #[kani::unwind(34)]
    fn proof_volatile_copy_raw_bounds_and_equivalence() {
        let src_buf: [u8; 30] = kani::any();
        let init_dst: [u8; 30] = kani::any();
        let src_slack: usize = kani::any();
        let dst_slack: usize = kani::any();
        let count: usize = kani::any();
        kani::assume(src_slack < 8);
        kani::assume(dst_slack < 8);
        kani::assume(count <= 23);
        let src_off = src_buf.len() - count - src_slack;
        let dst_off = init_dst.len() - count - dst_slack;

        let mut dst_from = init_dst;
        // SAFETY: `count + src_slack <= 30` and `count + dst_slack <= 30`, so `src_off + count <=
        // 30` and `dst_off + count <= 30` (reaching the exact allocation end `30` when `slack ==
        // 0` for every `count`), and `src_buf` and `dst_from` are distinct stack allocations.
        unsafe {
            volatile_copy_from_raw(
                src_buf.as_ptr().add(src_off),
                dst_from.as_mut_ptr().add(dst_off),
                count,
            );
        }
        let mut expected = init_dst;
        expected[dst_off..dst_off + count].copy_from_slice(&src_buf[src_off..src_off + count]);
        assert_eq!(dst_from, expected);

        let mut dst_to = init_dst;
        // SAFETY: Same bounds and non-overlapping guarantees as above.
        unsafe {
            volatile_copy_to_raw(
                src_buf.as_ptr().add(src_off),
                dst_to.as_mut_ptr().add(dst_off),
                count,
            );
        }
        assert_eq!(dst_to, expected);
    }

    /// Proves memory safety and correctness of `VolatileSlice::copy_to` and `copy_from` on
    /// unaligned slices, exact allocation-end boundaries, and zero-sized types.
    #[kani::proof]
    #[kani::unwind(26)]
    fn proof_volatile_slice_copy_to_from_unaligned() {
        let mut mem: [u8; 23] = kani::any();
        let orig_mem = mem;
        let slack: usize = kani::any();
        let len: usize = kani::any();
        kani::assume(slack < 8);
        kani::assume(len <= 16);
        let offset = mem.len() - len - slack;

        let src: [u32; 3] = kani::any();
        let mut dst: [u32; 3] = kani::any();
        let orig_dst = dst;

        {
            let slice = VolatileSlice::new(&mut mem[offset..offset + len]);
            slice.copy_from(&src);
            slice.copy_to(&mut dst);

            slice.copy_from(&[(), ()]);
            let mut zst = [(), ()];
            slice.copy_to(&mut zst);
        }

        let copied_bytes = min(size_of_val(&src), len);
        assert_eq!(
            &dst.as_bytes()[..copied_bytes],
            &src.as_bytes()[..copied_bytes]
        );
        assert_eq!(
            &dst.as_bytes()[copied_bytes..],
            &orig_dst.as_bytes()[copied_bytes..]
        );
        assert_eq!(&mem[..offset], &orig_mem[..offset]);
        assert_eq!(
            &mem[offset + copied_bytes..],
            &orig_mem[offset + copied_bytes..]
        );
    }

    /// Proves that `VolatileSlice::is_all_zero` never accesses memory outside `[offset, offset +
    /// len)` and is functionally equivalent to checking whether every byte in the slice is
    /// zero, across all possible head/tail alignments and lengths (including < 16 bytes, 0
    /// bytes, unaligned, and multi-block).
    #[kani::proof]
    #[kani::unwind(38)]
    fn proof_volatile_slice_is_all_zero() {
        let mut aligned = AlignedBuf(kani::any());
        let offset: usize = kani::any();
        let len: usize = kani::any();
        kani::assume(offset <= 36);
        kani::assume(len <= 36 - offset);

        let expected = aligned.0[offset..offset + len].iter().all(|&b| b == 0);
        let slice = VolatileSlice::new(&mut aligned.0[offset..offset + len]);
        assert_eq!(slice.is_all_zero(), expected);
    }

    /// Also proves memory safety when `VolatileSlice` wraps a small stack buffer whose surrounding
    /// bytes outside the allocation are not valid to dereference.
    #[kani::proof]
    #[kani::unwind(16)]
    fn proof_volatile_slice_small_allocation_memory_safety() {
        let mut small_buf: [u8; 4] = kani::any();
        let expected = small_buf.iter().all(|&b| b == 0);
        let slice = VolatileSlice::new(&mut small_buf);
        assert_eq!(slice.is_all_zero(), expected);
    }

    /// Proves safety and algebraic properties of `VolatileSlice::sub_slice` and
    /// `VolatileSlice::offset`.
    #[kani::proof]
    fn proof_volatile_slice_sub_slice_and_offset() {
        let mut buf = [0u8; 64];
        let total_len: usize = kani::any();
        kani::assume(total_len <= 64);

        let base_slice = VolatileSlice::new(&mut buf[..total_len]);
        let offset: usize = kani::any();
        let count: usize = kani::any();

        match base_slice.sub_slice(offset, count) {
            Ok(sub) => {
                assert_eq!(sub.size(), count);
                assert!(offset
                    .checked_add(count)
                    .is_some_and(|end| end <= total_len));
                assert_eq!(
                    sub.as_ptr() as usize,
                    (base_slice.as_ptr() as usize) + offset
                );
            }
            Err(VolatileMemoryError::Overflow { .. }) => {
                assert!(offset.checked_add(count).is_none());
            }
            Err(VolatileMemoryError::OutOfBounds { .. }) => {
                assert!(offset.checked_add(count).is_some_and(|end| end > total_len));
            }
            Err(VolatileMemoryError::Misaligned { .. }) => {
                unreachable!("sub_slice does not enforce alignment");
            }
        }

        match base_slice.offset(offset) {
            Ok(off_slice) => {
                assert!(offset <= total_len);
                assert_eq!(off_slice.size(), total_len - offset);
                assert_eq!(
                    off_slice.as_ptr() as usize,
                    (base_slice.as_ptr() as usize) + offset
                );
            }
            Err(_) => {
                assert!(
                    offset > total_len
                        || (base_slice.as_ptr() as usize).checked_add(offset).is_none()
                );
            }
        }
    }

    /// Proves memory safety, bounds/alignment checking, and round-trip equivalence for
    /// `VolatileSlice::load_atomic_u16` and `store_atomic_u16`.
    #[kani::proof]
    #[kani::unwind(38)]
    fn proof_volatile_slice_atomic_u16() {
        let mut aligned = AlignedBuf(kani::any());
        let slice_off: usize = kani::any();
        let slice_len: usize = kani::any();
        kani::assume(slice_off <= 36);
        kani::assume(slice_len <= 36 - slice_off);

        let orig = aligned.0;
        let slice = VolatileSlice::new(&mut aligned.0[slice_off..slice_off + slice_len]);
        let base_addr = slice.as_ptr() as usize;
        let offset: usize = kani::any();
        let val: u16 = kani::any();

        match slice.store_atomic_u16(val, offset, Ordering::Relaxed) {
            Ok(()) => {
                assert!(offset.checked_add(2).is_some_and(|end| end <= slice_len));
                assert_eq!((base_addr + offset) % std::mem::align_of::<AtomicU16>(), 0);
                assert_eq!(slice.load_atomic_u16(offset, Ordering::Relaxed), Ok(val));
                assert_eq!(
                    &aligned.0[slice_off + offset..slice_off + offset + 2],
                    &val.to_ne_bytes()
                );
                assert_eq!(
                    &aligned.0[..slice_off + offset],
                    &orig[..slice_off + offset]
                );
                assert_eq!(
                    &aligned.0[slice_off + offset + 2..],
                    &orig[slice_off + offset + 2..]
                );
            }
            Err(VolatileMemoryError::Overflow { .. }) => {
                assert!(offset.checked_add(2).is_none());
                assert!(matches!(
                    slice.load_atomic_u16(offset, Ordering::Relaxed),
                    Err(VolatileMemoryError::Overflow { .. })
                ));
            }
            Err(VolatileMemoryError::OutOfBounds { .. }) => {
                assert!(offset.checked_add(2).is_some_and(|end| end > slice_len));
                assert!(matches!(
                    slice.load_atomic_u16(offset, Ordering::Relaxed),
                    Err(VolatileMemoryError::OutOfBounds { .. })
                ));
            }
            Err(VolatileMemoryError::Misaligned { addr }) => {
                assert!(offset.checked_add(2).is_some_and(|end| end <= slice_len));
                assert_eq!(addr, base_addr + offset);
                assert_ne!(addr % std::mem::align_of::<AtomicU16>(), 0);
                assert_eq!(
                    slice.load_atomic_u16(offset, Ordering::Relaxed),
                    Err(VolatileMemoryError::Misaligned { addr })
                );
            }
        }
    }

    /// Proves memory safety, bounds checking, and round-trip equivalence for
    /// `VolatileSlice::read_obj` and `write_obj` at any alignment.
    #[kani::proof]
    #[kani::unwind(38)]
    fn proof_volatile_slice_obj() {
        let mut aligned = AlignedBuf(kani::any());
        let slice_off: usize = kani::any();
        let slice_len: usize = kani::any();
        kani::assume(slice_off <= 36);
        kani::assume(slice_len <= 36 - slice_off);

        let orig = aligned.0;
        let slice = VolatileSlice::new(&mut aligned.0[slice_off..slice_off + slice_len]);
        let offset: usize = kani::any();
        let val: u32 = kani::any();

        match slice.write_obj(val, offset) {
            Ok(()) => {
                assert!(offset.checked_add(4).is_some_and(|end| end <= slice_len));
                assert_eq!(slice.read_obj::<u32>(offset), Ok(val));
                assert_eq!(
                    &aligned.0[slice_off + offset..slice_off + offset + 4],
                    &val.to_ne_bytes()
                );
                assert_eq!(
                    &aligned.0[..slice_off + offset],
                    &orig[..slice_off + offset]
                );
                assert_eq!(
                    &aligned.0[slice_off + offset + 4..],
                    &orig[slice_off + offset + 4..]
                );
            }
            Err(VolatileMemoryError::Overflow { .. }) => {
                assert!(offset.checked_add(4).is_none());
                assert!(matches!(
                    slice.read_obj::<u32>(offset),
                    Err(VolatileMemoryError::Overflow { .. })
                ));
            }
            Err(VolatileMemoryError::OutOfBounds { .. }) => {
                assert!(offset.checked_add(4).is_some_and(|end| end > slice_len));
                assert!(matches!(
                    slice.read_obj::<u32>(offset),
                    Err(VolatileMemoryError::OutOfBounds { .. })
                ));
            }
            Err(VolatileMemoryError::Misaligned { .. }) => {
                unreachable!("write_obj does not enforce alignment");
            }
        }
    }
}
