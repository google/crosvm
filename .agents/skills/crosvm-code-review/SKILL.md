---
name: crosvm-code-review
description: Core code review guidelines for crosvm CLs covering guest-host security boundaries, unsafe soundness, cross-platform invariants, VirtIO lifecycle, and noise suppression.
---

# Crosvm Code Review Guidelines

Review crosvm CLs as a security-focused systems engineer. Crosvm is a virtual machine monitor
serving ChromeOS, Android, and Windows upstream-first (`ARCHITECTURE.md`,
`docs/book/src/contributing/coding_style.md`).

## Core Review Gate (Condition -> Impact)

- Every defect comment must cite a concrete **trigger condition** and a real **impact** (undefined
  behavior, guest-triggerable panic/abort DoS, sandbox or security boundary bypass, data corruption,
  deadlock, or resource leak).
- **Zero findings is preferred** when a CL has no real defect. Do not invent findings to fill
  output.
- Keep stacked CLs in context: if an issue is clearly addressed in a follow-up CL in the stack, note
  stack ordering once rather than filing duplicate bugs.

## High-Value Focus Areas

- **Untrusted guest boundary & cross-file security**: Treat guest memory, virtqueue rings and
  descriptors, MMIO/PIO writes, and FUSE/vhost-user/protocol fields as attacker-controlled.
  `[profile.release]` sets `panic = 'abort'` and `overflow-checks = true`, so guest-reachable
  overflows, panics, or unbounded allocations cause host DoS. Focus on what single-line KB rules
  miss: guest arithmetic outside KB-scoped crates, cross-function validation gaps, stored unchecked
  guest values, double-fetches/TOCTOU, seccomp/minijail policy gaps, and cross-module or FFI
  `unsafe` contracts (aliasing, lifetimes, variadics).
- **Cross-platform & `sys/` isolation**: Follow
  `docs/book/src/contributing/style_guide_platform_specific_code.md`. Keep OS-specific code under
  `sys/{linux,windows}`, guard Unix/Android paths with
  `cfg(any(target_os = "android", target_os = "linux"))`, watch for semantic OS mismatches (e.g.,
  Linux level-triggered `eventfd` vs. Windows auto-reset `Event`), and prefer `sync::Mutex` over
  `std::sync::Mutex`.
- **VirtIO & device lifecycle symmetry**: Check `VirtioPciDevice` / `VirtioMmioDevice` transport
  parity on reset and activation failure (`VIRTIO_CONFIG_S_NEEDS_RESET`, clearing `Interrupt`,
  restoring device state), ensure `BusDevice` and `VirtioDevice::activate` do not block the VCPU
  thread, verify feature-gated ring layouts, and check `Suspendable` snapshot/restore compatibility.
- **Concurrency & resource cleanup**: Flag `WaitContext` FD close-before-remove races, blocking
  syscalls on `cros_async::Executor` workers, missing `Drop` or error-path cleanup for spawned
  threads/processes/FDs, and lock-ordering or TOCTOU bugs.
- **Vacuous or flaky tests**: Flag tests that cannot fail on regression (e.g., zero-initialized
  guest memory masking an unwritten `0` status byte, `Barrier::wait()` hiding memory-ordering bugs,
  early returns skipping later assertions, uninterruptible long sleeps, or Kani proofs that
  re-implement logic instead of calling production code).
- **Commit intent vs. diff**: Flag verifiable contradictions between explicit commit-message claims
  (e.g., "no functional change", "Linux only") and the diff, anchored to the offending code line
  (never `/COMMIT_MSG`).
- **Silent error swallowing**: Flag newly added `let _ =`, `.ok()`, or `unwrap_or_default()` only
  when it hides an I/O, IPC, or guest-memory failure that corrupts state or breaks invariants (do
  not flag `Drop`/teardown or best-effort event/IRQ signaling).

## Repository Invariants

- **Shared crates**: Crates under `common/` are version-pinned by ChromeOS
  (`common/chromeos_warning.md`); call out breaking API changes.
- **Prebuilt guest images**: Changes under `e2e_tests/guest_under_test/` must bump
  `e2e_tests/guest_under_test/PREBUILT_VERSION`.

## Explicit Suppress / Anti-Noise List

Do **not** post findings for any of the following:

- **Commit messages (`/COMMIT_MSG`)**: Never nitpick `BUG=`, `TEST=`, trailers, or line wrapping.
- **Checks already automated by CQ / `tools/presubmit`**: Do not comment on `rustfmt`, `mdformat`,
  `black`, `clippy`, `cargo-doc`, BSD copyright headers, `Cargo.lock` sync, or the 16 clippy lints
  explicitly `-A`-suppressed in `.cargo/config.toml` (`bool_assert_comparison`, `cast_lossless`,
  `cognitive_complexity`, `collapsible_if`, `enum_variant_names`, `identity_op`, `needless_bool`,
  `new-ret-no-self`, `result_large_err`, `result-unit-err`, `single-range-in-vec-init`,
  `too_many_arguments`, `type_complexity`, `uninlined_format_args`, `unreadable_literal`,
  `useless_transmute`).
- **Speculative compile/type/import errors**: Verify cross-file definitions with `read_file`,
  `list_dir`, or `search_files` when available. If a search returns empty or you could not read the
  relevant file, never claim missing imports, trait signature mismatches, or `Cargo.toml` errors—CQ
  builds all 6 platform targets deterministically.
- **Micro-YAGNI & subjective style**: Do not ask to inline small helpers solely for having a single
  caller, and avoid subjective naming or style nits.
- **Refactor scope creep**: In pure refactoring CLs, do not demand behavior changes to pre-existing
  code outside the CL's scope.
- **Generic test nudges**: Do not post boilerplate "please add unit tests" comments on trivial,
  config-only, metadata, or documentation CLs.

## Comment Style

- Lead with the conclusion in **1–3 concise sentences** for localized findings.
- Omit pleasantries ("Great job", "Nice catch") and avoid verbatim diff re-quotes.
- When proposing a change, include a minimal concrete code fix or suggestion.
