---
name: crosvm-security/no-guest-triggerable-panic
description: "Avoid guest-reachable unwrap, expect, panic macros, or unchecked indexing/slicing in device and VMM runtime paths (excluding #[cfg(test)] / tests)."
rubric: safety
severity: should_fix
---

**Rule.** On values derived from guest memory, `DescriptorChain`/`Reader` data, MMIO/PIO writes, or
FUSE/vhost-user/protocol headers, never use `unwrap()`, `expect()`, `panic!()`, `unreachable!()`,
`todo!()`, `assert!()`, `split_at()`, `copy_from_slice()`, or unchecked indexing/slicing
(`slice[idx]`, `slice[a..b]`). Propagate errors with `?`, `ok_or`, `anyhow::Context`, or
`slice.get(...)`/`get_mut(...)`, or log and reject the malformed guest request.

**Why.** `[profile.release]` in `Cargo.toml` sets `panic = 'abort'`, so any guest-reachable panic
immediately aborts the host device or VMM process, turning malformed guest input into a host DoS.

## Examples

Bad:

```rust
// Off-by-one guard (`>` instead of `>=`) lets guest-controlled `cpu_index` panic (`b71e76c7e`).
if cpu_index > wdts_locked.len() { return; }
let cpu_watchdog = &mut wdts_locked[cpu_index];
```

Good:

```rust
let Some(cpu_watchdog) = wdts_locked.get_mut(cpu_index) else {
    error!("invalid cpu_index {cpu_index}");
    return;
};
```

- **Do not flag**: Inline `#[cfg(test)]` modules, `#[test]` functions, `tests/`, `*_test.rs`,
  benches, Kani proofs, or fuzz harnesses; startup-only host CLI initialization; `unreachable!()` on
  exhaustive host-owned enum dispatch; or operations on values already bounds-checked immediately
  above.
