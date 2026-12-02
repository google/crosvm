---
name: crosvm-security/unsafe-soundness-and-alignment
description: Verify memory-safety preconditions on unsafe Rust code, including host pointer alignment, no Rust references into volatile/guest memory, slice bounds, and unsafe fn Safety docs.
rubric: safety
severity: blocking
---

**Rule.** Every `unsafe` block and `unsafe fn` must uphold its real preconditions in code, not just
in comments: never create `&`/`&mut`/`&[T]` into guest or shared/volatile memory (use
`VolatileSlice` or volatile/atomic accessors), and verify host pointer alignment
(`ptr.is_aligned()`—an aligned `GuestAddress` does not guarantee host pointer alignment),
non-nullness, initialization, and byte bounds (`len * size_of::<T>() <= isize::MAX`) before raw
derefs, `Atomic*::from_ptr`, `read_volatile`/`write_volatile`, or `slice::from_raw_parts`. When
alignment is not guaranteed, use `GuestMemory::read_obj_from_addr` / `write_obj_at_addr` or
`VolatileSlice::copy_to_volatile_slice` (`read_obj_from_addr_volatile` requires alignment and
returns `InvalidAlignment`). Keep `# Safety` docs on `unsafe fn` accurate and complete.

**Why.** Misaligned typed/atomic accesses, Rust references aliasing concurrently mutable guest
memory, or violated `from_raw_parts` preconditions are immediate undefined behavior even when bytes
are in bounds and the guest physical address appears aligned.

## Examples

Bad:

```rust
let slice: VolatileSlice = mem.get_slice_at_addr(addr, size_of::<u16>())?;
// SAFETY: `slice` covers 2 bytes of guest memory.
let val = unsafe { AtomicU16::from_ptr(slice.as_mut_ptr() as *mut u16) }.load(Ordering::Acquire);
```

Good:

```rust
let slice: VolatileSlice = mem.get_slice_at_addr(addr, size_of::<u16>())?;
let ptr = slice.as_mut_ptr() as *mut u16;
if !ptr.is_aligned() {
    anyhow::bail!("unaligned host pointer for atomic access");
}
// SAFETY: `slice` covers valid guest memory for `size_of::<u16>()` bytes and `ptr` is aligned.
let val = unsafe { AtomicU16::from_ptr(ptr) }.load(Ordering::Acquire);
```

- **Do not flag**: Missing or terse `// SAFETY:` comments alone (`.cargo/config.toml` enforces
  `-Dclippy::undocumented_unsafe_blocks`); alignment of `u8` pointers; pointers derived from a live
  host-owned Rust reference/slice; or `unsafe` whose preconditions are enforced immediately above or
  explicitly delegated in the enclosing `unsafe fn`'s `# Safety` doc.
