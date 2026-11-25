// Copyright 2026 The ChromiumOS Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Fuzzer for the LZ4-compressed arm64 `Image` kernel loader.

#![cfg(not(test))]
#![no_main]

use std::fs::File;
use std::io::Write;

use crosvm_fuzz::fuzz_target;
use vm_memory::GuestAddress;
use vm_memory::GuestMemory;

// Guest RAM starts at this address on aarch64, and the kernel is loaded relative to it.
const MEM_START: u64 = 0x8000_0000;
const MEM_SIZE: u64 = 4 * 1024 * 1024;

// The loader only writes to guest memory, so the same memory can be reused for every input.
thread_local! {
    static GUEST_MEM: GuestMemory =
        GuestMemory::new(&[(GuestAddress(MEM_START), MEM_SIZE)]).unwrap();
}

fn make_kernel_file(kernel_bytes: &[u8]) -> File {
    let mut kernel_file = tempfile::tempfile().expect("failed to create tempfile");
    kernel_file
        .write_all(kernel_bytes)
        .expect("failed to write kernel to tempfile");
    kernel_file
}

fuzz_target!(|bytes| {
    let mut kernel_image = make_kernel_file(bytes);
    GUEST_MEM.with(|mem| {
        let _ =
            kernel_loader::load_arm64_kernel_lz4(mem, GuestAddress(MEM_START), &mut kernel_image);
    });
});
