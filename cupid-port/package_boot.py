#!/usr/bin/env python3
"""Package the experimental Cupid FD as an unsigned Android v4 boot image.

This builds files on the host only. It does not invoke ADB or fastboot.
SPDX-License-Identifier: BSD-2-Clause-Patent
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys

from verify_build import FirmwareInspector, require, require_diagnostics

ROOT = Path(__file__).resolve().parents[1]
PAGE = 4096
FD_BASE = 0xA7000000
FD_SIZE = 0x400000


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def resolve(value: str) -> Path:
    path = Path(value)
    return path.resolve() if path.is_absolute() else (ROOT / path).resolve()


def display(path: Path) -> str:
    try:
        return path.relative_to(ROOT).as_posix()
    except ValueError:
        return str(path)


def pad(data: bytes, alignment: int) -> bytes:
    return data + bytes((-len(data)) % alignment)


def empty_ramdisk() -> bytes:
    """A deterministic, valid empty newc archive, gzip-compressed."""
    name = b"TRAILER!!!\0"
    fields = (0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, len(name), 0)
    header = b"070701" + b"".join(f"{value:08x}".encode() for value in fields)
    archive = pad(pad(header + name, 4), 512)
    return gzip.compress(archive, compresslevel=9, mtime=0)


def run(arguments: list[str]) -> str:
    result = subprocess.run(arguments, cwd=ROOT, check=True, capture_output=True, text=True, timeout=60)
    return result.stdout.strip()


def package(fd_path: Path, output: Path, directory: Path) -> dict:
    fd = fd_path.read_bytes()
    require(output != fd_path, "output cannot replace the input FD")
    require(len(fd) == FD_SIZE, "expected a 4 MiB raw Cupid FD")
    inspector = FirmwareInspector()
    inspector.volume(fd, "input-fd")
    require(len(inspector.volumes) == 2, "expected two firmware volumes")
    require(len(inspector.images) == 28, "unexpected packaged AARCH64 image count")
    require_diagnostics(inspector.images)
    source = ROOT / "cupid-port/bootshim_cupid.S"
    for tool in ("clang", "llvm-objcopy", "llvm-nm", "llvm-readelf"):
        require(shutil.which(tool) is not None, f"required tool not found: {tool}")
    directory.mkdir(parents=True, exist_ok=True)
    obj = directory / "BootShim.o"
    binary = directory / "BootShim.bin"
    run(["clang", "--target=aarch64-none-elf", "-Wall", "-Werror", "-c", str(source), "-o", str(obj)])
    relocations = run(["llvm-readelf", "--relocations", str(obj)])
    require("There are no relocations" in relocations, "shim contains unresolved relocations")
    symbols = {}
    for line in run(["llvm-nm", "--defined-only", str(obj)]).splitlines():
        parts = line.split()
        if len(parts) == 3:
            symbols[parts[2]] = int(parts[0], 16)
    run(["llvm-objcopy", "--only-section=.text", "-O", "binary", str(obj), str(binary)])
    shim = binary.read_bytes()
    require(symbols.get("_shim_start") == 0, "shim does not start at offset zero")
    require(symbols.get("_payload") == len(shim), "payload symbol does not follow the shim")
    require(len(shim) >= 64 and len(shim) % 16 == 0, "invalid shim length/alignment")
    kernel = shim + fd
    require(shim[56:60] == b"ARM\x64", "missing ARM64 Image magic")
    text_offset, image_size, flags = struct.unpack_from("<3Q", shim, 8)
    require(text_offset == 0 and image_size == len(kernel) and flags == 0xA,
            "invalid ARM64 Image offset, total size or placement flags")
    ramdisk = empty_ramdisk()
    # Android boot v4: no DTB/load-address fields, no signature when unsigned.
    # OS-version metadata is zero because this payload is standalone UEFI.
    header = struct.pack("<8s9I1536sI", b"ANDROID!", len(kernel), len(ramdisk),
                         0, 1584, 0, 0, 0, 0, 4, bytes(1536), 0)
    image = pad(header, PAGE) + pad(kernel, PAGE) + pad(ramdisk, PAGE)
    output.parent.mkdir(parents=True, exist_ok=True)
    (directory / "Image").write_bytes(kernel)
    (directory / "ramdisk.cpio.gz").write_bytes(ramdisk)
    output.write_bytes(image)
    checksums = f"{digest(image)}  {output.name}\n"
    output.with_suffix(output.suffix + ".sha256").write_text(checksums, encoding="ascii")
    manifest = {
        "schema_version": 1,
        "device": "Xiaomi 12 (cupid), SM8450",
        "artifact": {"path": display(output), "size": len(image), "sha256": digest(image)},
        "input_fd": {"path": display(fd_path), "size": len(fd), "sha256": digest(fd)},
        "shim": {"source": display(source), "source_sha256": digest(source.read_bytes()),
                 "size": len(shim), "sha256": digest(shim), "relocations": 0},
        "android_boot": {"header_version": 4, "header_size": 1584, "page_size": PAGE,
                         "kernel_size": len(kernel), "kernel_compression": "none",
                         "ramdisk_size": len(ramdisk), "ramdisk": "empty gzip newc archive",
                         "signature_size": 0, "os_version_raw": 0, "cmdline": ""},
        "arm64_image": {"text_offset": text_offset, "image_size": image_size,
                        "flags": flags, "fd_destination": hex(FD_BASE)},
        "dtb": "not embedded; bootloader must supply the active vendor_boot/DTBO configuration",
        "tools": {"clang": run(["clang", "--version"]).splitlines()[0]},
        "runtime_validated": False,
        "limitations": [
            "This is an unsigned experimental RAM-boot candidate, not a flash package.",
            "Bootloader temporary-boot support and actual load placement have not been tested.",
            "Requires an unlocked bootloader and the matching active vendor_boot/DTBO.",
            "Entry requires AArch64 EL1/EL2 with MMU and D-cache disabled and clean source memory.",
            "The shim halts if its executing range overlaps the FD destination.",
            "FD destination overlaps Android ramoops RAM; a boot can replace previous RAM crash logs.",
            "Board handoff, framebuffer stride, input, UFS/USB and ACPI remain unvalidated.",
        ],
    }
    (directory / "packaging.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fd", default="Mu-cupid.bin")
    parser.add_argument("--output", default="Mu-cupid-boot.img")
    parser.add_argument("--output-dir", default="cupid-port/artifacts/boot-image")
    args = parser.parse_args()
    try:
        manifest = package(resolve(args.fd), resolve(args.output), resolve(args.output_dir))
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"Packaging failed: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(manifest["artifact"], indent=2))
    print("Android v4 boot image created; hardware boot has not been tested.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
