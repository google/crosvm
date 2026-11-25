// Copyright 2026 The ChromiumOS Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Fuzzer for the Multiboot kernel header parser and loader.
//!
//! A Multiboot header is only recognized if its magic, flags and checksum fields add up to zero,
//! which a fuzzer is very unlikely to produce by mutating bytes. To get past that check, the first
//! three bytes of the input are not part of the kernel image. They say whether and where the
//! fuzzer writes a header with a valid checksum into the image:
//!
//! * Byte 0: bit 0 selects whether a header is written, and bits 1 to 5 select its flags.
//! * Bytes 1 and 2: file offset of the header, as a little-endian integer.
//!
//! When no header is written, the image is passed to the loader as it is, so that the search for a
//! header and the handling of headers with a bad checksum are still fuzzed.

#![cfg(not(test))]
#![no_main]

use std::fs::File;
use std::io::Write;

use crosvm_fuzz::fuzz_target;
use vm_memory::GuestAddress;
use vm_memory::GuestMemory;

const MEM_SIZE: u64 = 4 * 1024 * 1024;

// The loader only writes to guest memory, so the same memory can be reused for every input.
thread_local! {
    static GUEST_MEM: GuestMemory = GuestMemory::new(&[(GuestAddress(0), MEM_SIZE)]).unwrap();
}

const MULTIBOOT_MAGIC: u32 = 0x1BADB002;

/// Bit of the first input byte that selects whether a header is written.
const WRITE_HEADER: u8 = 1 << 0;

/// Bits of the first input byte, and the Multiboot header flag that each of them sets.
const HEADER_FLAGS: [(u8, u32); 5] = [
    // Align boot modules to page boundaries.
    (1 << 1, 1 << 0),
    // Provide memory information.
    (1 << 2, 1 << 1),
    // Provide video mode information.
    (1 << 3, 1 << 2),
    // Use the load address fields of the header.
    (1 << 4, 1 << 16),
    // Not a defined flag. The loader has to reject the header.
    (1 << 5, 1 << 3),
];

/// Writes the magic, flags and checksum fields of a Multiboot header into `image`.
///
/// `control` selects the flags. The rest of the header is whatever follows in `image`.
fn write_header(image: &mut [u8], control: u8, offset: u16) {
    // The loader only looks for a header at multiples of 4 bytes within the first 8192 bytes.
    let offset = usize::from(offset & 0x1ffc);
    let Some(header) = image.get_mut(offset..offset + 12) else {
        return;
    };

    let flags = HEADER_FLAGS
        .iter()
        .filter(|(control_bit, _)| control & control_bit != 0)
        .fold(0, |flags, (_, flag)| flags | flag);
    let checksum = 0u32.wrapping_sub(MULTIBOOT_MAGIC).wrapping_sub(flags);

    header[0..4].copy_from_slice(&MULTIBOOT_MAGIC.to_le_bytes());
    header[4..8].copy_from_slice(&flags.to_le_bytes());
    header[8..12].copy_from_slice(&checksum.to_le_bytes());
}

fn make_kernel_file(kernel_bytes: &[u8]) -> File {
    let mut kernel_file = tempfile::tempfile().expect("failed to create tempfile");
    kernel_file
        .write_all(kernel_bytes)
        .expect("failed to write kernel to tempfile");
    kernel_file
}

fuzz_target!(|bytes| {
    let [control, offset_low, offset_high, image @ ..] = bytes else {
        return;
    };

    let mut image = image.to_vec();
    if control & WRITE_HEADER != 0 {
        let offset = u16::from_le_bytes([*offset_low, *offset_high]);
        write_header(&mut image, *control, offset);
    }

    let mut kernel_image = make_kernel_file(&image);
    let Ok(Some(multiboot)) = kernel_loader::multiboot_header_from_file(&mut kernel_image) else {
        return;
    };

    // Kernels without load information in the Multiboot header are loaded as ELF instead, which is
    // covered by a separate fuzzer.
    let Some(multiboot_load) = multiboot.load.as_ref() else {
        return;
    };

    GUEST_MEM.with(|mem| {
        let _ = kernel_loader::load_multiboot(mem, &mut kernel_image, multiboot_load);
    });
});
