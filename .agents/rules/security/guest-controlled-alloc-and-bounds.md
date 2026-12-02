---
name: crosvm-security/guest-controlled-alloc-and-bounds
description: "Validate explicit upper bounds and use checked arithmetic before guest-controlled values feed host allocations or integer math (excluding #[cfg(test)] / tests)."
rubric: safety
severity: blocking
---

**Rule.** Treat lengths, counts, offsets, and addresses read from guest memory, virtqueue
descriptors, MMIO/PIO registers, or FUSE/vhost-user/protocol headers as attacker-controlled. Before
using them in `+`, `-`, `*`, `/`, `%`, `<<`, or host allocation sizing (`vec![_; n]`,
`::with_capacity(n)`, `resize(n, _)`), use checked arithmetic (`checked_add`, `checked_sub`,
`checked_mul`, `GuestMemory::checked_offset`), guard against zero divisors, and enforce an explicit
upper bound (protocol max or `Reader::available_bytes()`). Never use `saturating_*` output as an
allocation size, and never narrow guest lengths with `as u32`/`as u16`.

**Why.** `[profile.release]` sets `overflow-checks = true` and `panic = 'abort'`, so guest-chosen
overflow, underflow, divide-by-zero, or unbounded allocation sizes immediately abort the host device
or VMM process.

## Examples

Bad:

```rust
// Overflows if guest sets `sg.start` near `u64::MAX`; underflows if `sgs` is empty (`ab72ab93e`).
let end = sg.start + sg.len as u64;
let last = sgs.len() - 1;
// Unbounded guest `nr_entries` up to `u32::MAX` triggers host OOM (`a8e4c1db2`).
let mut vecs = Vec::with_capacity(info.nr_entries.to_native() as usize);
```

Good:

```rust
let end = sg.start.checked_add(u64::from(sg.len)).context("SG entry end overflow")?;
let last = sgs.len().checked_sub(1).context("SG list is empty")?;

let entry_count = info.nr_entries.to_native() as usize;
if entry_count > reader.available_bytes() / size_of::<virtio_gpu_mem_entry>() {
    return Err(GpuResponse::ErrInvalidParameter);
}
let mut vecs = Vec::with_capacity(entry_count);
```

- **Do not flag**: Compile-time constants or values already bounded by their type (e.g., `u16` queue
  size); values bounded earlier in the same function or by a documented caller invariant;
  intentional saturating/wrapping arithmetic that does not size an allocation; `#[cfg(test)]`/test,
  fuzz, bench, or Kani code; host-only CLI/startup setup.
