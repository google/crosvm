#!/usr/bin/env python3
# Copyright 2026 The ChromiumOS Authors
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Generates the seed inputs for the kernel loader fuzzers.

Each seed is the smallest input that its loader accepts. Starting from an accepted input lets the
fuzzer mutate its way through the loader instead of first having to discover the header layout.

The seeds of a fuzz target are in the directory named after it.

Run from this directory to regenerate the checked-in files:

    ./generate_seeds.py
"""

import os
import struct


def bzimage() -> bytes:
    """A bzImage with a boot sector, one setup sector and no protected-mode payload."""
    image = bytearray(1024)
    image[0x1F1] = 1  # setup_sects
    image[0x201] = 0x80  # The setup header ends at 0x202 + this value.
    image[0x202:0x206] = b"HdrS"  # Header signature.
    return bytes(image)


def arm64_image_header() -> bytes:
    """An arm64 Image header with only the magic set.

    An image_size of zero makes the loader use the default text_offset.
    """
    header = bytearray(64)
    header[56:60] = b"ARM\x64"
    return bytes(header)


def arm64_lz4_image() -> bytes:
    """An LZ4 frame holding the arm64 Image header as one uncompressed block."""
    payload = arm64_image_header()
    frame = struct.pack("<I", 0x184D2204)  # Frame magic.
    # FLG (version 1, independent blocks), BD (64 KiB blocks) and the header checksum for them.
    frame += bytes([0x60, 0x40, 0x82])
    # Block size. The high bit marks the block as uncompressed.
    frame += struct.pack("<I", len(payload) | 0x80000000)
    frame += payload
    frame += struct.pack("<I", 0)  # End mark.
    return frame


SEEDS = {
    "arm64_lz4_image_fuzzer/minimal.bin": arm64_lz4_image,
    "bzimage_fuzzer/minimal.bin": bzimage,
}


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    for name, generate in SEEDS.items():
        path = os.path.join(here, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(generate())


if __name__ == "__main__":
    main()
