// Copyright 2026 The ChromiumOS Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Fuzzer for the x86_64 bzImage kernel loader.
//!
//! bzImage is only supported on x86_64. On other architectures this builds as a fuzzer that does
//! nothing, so that the fuzz crate can still be built as part of the workspace.

#![cfg(not(test))]
#![no_main]

use crosvm_fuzz::fuzz_target;

#[cfg(target_arch = "x86_64")]
mod bzimage {
    use std::fs::File;
    use std::io::Write;

    use vm_memory::GuestAddress;
    use vm_memory::GuestMemory;
    use x86_64::bzimage::load_bzimage;
    use x86_64::KERNEL_START_OFFSET;

    const MEM_SIZE: u64 = 4 * 1024 * 1024;

    // The loader only writes to guest memory, so the same memory can be reused for every input.
    thread_local! {
        static GUEST_MEM: GuestMemory = GuestMemory::new(&[(GuestAddress(0), MEM_SIZE)]).unwrap();
    }

    fn make_kernel_file(kernel_bytes: &[u8]) -> File {
        let mut kernel_file = tempfile::tempfile().expect("failed to create tempfile");
        kernel_file
            .write_all(kernel_bytes)
            .expect("failed to write kernel to tempfile");
        kernel_file
    }

    pub fn fuzz(bytes: &[u8]) {
        let mut kernel_image = make_kernel_file(bytes);
        GUEST_MEM.with(|mem| {
            let _ = load_bzimage(mem, GuestAddress(KERNEL_START_OFFSET), &mut kernel_image);
        });
    }
}

fuzz_target!(|bytes| {
    #[cfg(target_arch = "x86_64")]
    bzimage::fuzz(bytes);

    #[cfg(not(target_arch = "x86_64"))]
    let _ = bytes;
});
