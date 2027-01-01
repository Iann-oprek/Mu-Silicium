#!/usr/bin/env python3
"""Validate the experimental cupid Android boot-v4 container and relocation shim.

Container checks and optional Unicorn execution do not establish a hardware boot.
No device access, signature alteration, or partition operation is performed.
SPDX-License-Identifier: BSD-2-Clause-Patent
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import lzma
from pathlib import Path
import struct
import sys
import zlib

sys.dont_write_bytecode = True
from verify_build import FirmwareInspector, VerificationError, require_diagnostics

ROOT = Path(__file__).resolve().parents[1]
PAGE = 4096
FD_SIZE = 0x400000
FD_BASE = 0xA7000000
BOOT_HEADER = struct.Struct("<8s9I1536sI")
ARM64_HEADER = struct.Struct("<II6QII")
MAX_RAMDISK_ARCHIVE = 65536


def require(condition: bool, message: str) -> None:
    if not condition:
        raise VerificationError(message)


def resolve(value: str) -> Path:
    path = Path(value)
    return path if path.is_absolute() else ROOT / path


def describe(path: Path, data: bytes) -> dict:
    try:
        label = path.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        label = str(path.resolve())
    return {"path": label, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def align(value: int, alignment: int = PAGE) -> int:
    return (value + alignment - 1) // alignment * alignment


def verify_ramdisk(data: bytes) -> dict:
    require(data[:3] == b"\x1f\x8b\x08", "ramdisk is not a gzip stream")
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    archive = decoder.decompress(data, MAX_RAMDISK_ARCHIVE + 1)
    require(len(archive) <= MAX_RAMDISK_ARCHIVE and decoder.eof,
            "ramdisk gzip is incomplete or its archive is oversized")
    require(not decoder.unused_data and not decoder.unconsumed_tail,
            "ramdisk gzip contains trailing data or multiple streams")
    require(len(archive) >= 110 and archive[:6] == b"070701",
            "ramdisk is not an uncompressed newc archive")
    try:
        fields = [int(archive[offset:offset + 8], 16) for offset in range(6, 110, 8)]
    except ValueError as error:
        raise VerificationError("ramdisk newc has malformed hexadecimal fields") from error
    require(all(byte in b"0123456789abcdefABCDEF" for byte in archive[6:110]),
            "ramdisk newc contains invalid header characters")
    ino, mode, uid, gid, nlink, mtime, size, major, minor, rmajor, rminor, namesize, checksum = fields
    require(namesize == 11 and size == 0 and checksum == 0,
            "ramdisk must contain only an empty newc trailer")
    require(mode == 0 and nlink in (0, 1), "ramdisk newc trailer has invalid mode/link count")
    require(archive[110:121] == b"TRAILER!!!\0",
            "ramdisk contains a file instead of the empty archive trailer")
    require(len(archive) >= 124 and len(archive) % 4 == 0 and not any(archive[121:]),
            "ramdisk newc trailer padding is malformed or contains another file")
    return {
        "format": "gzip containing an empty newc archive",
        "compressed_size": len(data),
        "archive_size": len(archive),
        "sha256": hashlib.sha256(data).hexdigest(),
        "entry_count": 0,
    }


def verify_container(image_path: Path, fd_path: Path, shim_path: Path) -> tuple[dict, bytes, bytes]:
    image = image_path.read_bytes()
    fd = fd_path.read_bytes()
    shim = shim_path.read_bytes()
    require(len(fd) == FD_SIZE, "the expected raw UEFI FD must be exactly 4 MiB")
    require(len(shim) >= 64 and len(shim) % 16 == 0, "shim length must include its 64-byte header and be 16-byte aligned")
    require(len(image) >= PAGE and BOOT_HEADER.size == 1584, "truncated Android boot-v4 header")
    header = BOOT_HEADER.unpack_from(image)
    magic, kernel_size, ramdisk_size, os_version, header_size, r0, r1, r2, r3, version, cmdline, signature_size = header
    require(magic == b"ANDROID!" and version == 4, "expected an Android boot image with header version 4")
    require(header_size == BOOT_HEADER.size, "Android boot-v4 header_size must be 1584")
    require(os_version == 0 and (r0, r1, r2, r3) == (0, 0, 0, 0),
            "standalone boot header OS version/reserved words must be zero")
    require(not any(cmdline) and signature_size == 0,
            "standalone boot image must have an empty cmdline and no boot signature section")
    require(kernel_size == len(shim) + len(fd), "kernel_size does not equal shim plus raw FD")
    require(0 < ramdisk_size <= MAX_RAMDISK_ARCHIVE, "empty compressed ramdisk size is out of bounds")
    kernel_offset = PAGE
    ramdisk_offset = PAGE + align(kernel_size)
    expected_size = ramdisk_offset + align(ramdisk_size)
    require(len(image) == expected_size, "Android image length differs from its exact page-aligned layout")
    require(not any(image[header_size:PAGE]), "Android header page padding is not zero")
    kernel = image[kernel_offset:kernel_offset + kernel_size]
    require(kernel[:len(shim)] == shim, "packaged shim differs from --shim binary")
    require(kernel[len(shim):] == fd, "packaged FD differs from --fd binary")
    require(not any(image[kernel_offset + kernel_size:ramdisk_offset]), "kernel page padding is not zero")
    ramdisk = image[ramdisk_offset:ramdisk_offset + ramdisk_size]
    require(not any(image[ramdisk_offset + ramdisk_size:]), "ramdisk page padding is not zero")

    code0, code1, text_offset, image_size, flags, ar0, ar1, ar2, arm_magic, ar3 = ARM64_HEADER.unpack_from(kernel)
    require(arm_magic == 0x644D5241, "kernel is missing the ARM64 Image magic")
    require(text_offset == 0 and image_size == kernel_size and flags == 0xA,
            "ARM64 Image offset, exact image_size, or LE/4-KiB/placement flags are incorrect")
    require((ar0, ar1, ar2, ar3) == (0, 0, 0, 0), "ARM64 Image reserved fields must be zero")
    require(code1 == 0xD503201F and code0 & 0xFC000000 == 0x14000000,
            "ARM64 Image must start with an unconditional entry branch and NOP")
    displacement = code0 & 0x03FFFFFF
    if displacement & 0x02000000:
        displacement -= 0x04000000
    entry_offset = displacement * 4
    require(64 <= entry_offset < len(shim) and entry_offset % 4 == 0,
            "ARM64 entry branch does not target code within the shim")

    inspector = FirmwareInspector()
    inspector.volume(fd, "packaged-raw-fd")
    require(len(inspector.volumes) == 2 and inspector.guided_sections == 0,
            "expected the outer firmware volume and one uncompressed inner volume")
    names = {entry["name"] for entry in inspector.images}
    expected_names = {"Sec", "DxeCore", "PcdDxe", "ArmCpuDxe", "ArmGicDxe", "ArmTimerDxe",
                      "VariableRuntimeDxe", "SimpleFbDxe", "GraphicsConsoleDxe", "BdsDxe", "BootManagerMenuApp"}
    require(expected_names <= names, f"required firmware images missing: {sorted(expected_names - names)}")
    require_diagnostics(inspector.images)
    report = {
        "schema_version": 1,
        "verified_at_utc": datetime.now(timezone.utc).isoformat(),
        "artifact": describe(image_path, image),
        "fd": describe(fd_path, fd),
        "shim": describe(shim_path, shim),
        "android_boot": {"header_version": version, "header_size": header_size, "page_size": PAGE,
                         "kernel_offset": kernel_offset, "kernel_size": kernel_size,
                         "ramdisk_offset": ramdisk_offset, "ramdisk_size": ramdisk_size,
                         "signature_size": signature_size, "zero_padding_valid": True,
                         "appended_dtb": False, "trailing_data": False},
        "arm64_image": {"entry_offset": entry_offset, "text_offset": text_offset,
                        "image_size": image_size, "flags": hex(flags)},
        "ramdisk": verify_ramdisk(ramdisk),
        "firmware_volumes": inspector.volumes,
        "packaged_images": inspector.images,
        "matches_expected_shim_and_fd": True,
        "emulation": {"performed": False},
        "runtime_validated": False,
        "limitations": [
            "Container validation and software emulation are not a hardware boot test.",
            "The bootloader's image placement and ARM64 handoff state remain unvalidated on the phone.",
            "Framebuffer scanout/stride, input, UFS and USB remain unvalidated.",
            "An absent boot signature section is a format property, not a statement about bootloader acceptance.",
        ],
    }
    return report, fd, shim


def emulate_shim(fd: bytes, shim: bytes) -> dict:
    try:
        import unicorn
        from unicorn import Uc, UcError, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
        from unicorn.arm64_const import UC_ARM64_REG_PC, UC_ARM64_REG_X0, UC_ARM64_REG_X12, UC_ARM64_REG_X13
    except ImportError as error:
        raise VerificationError("--emulate requires Unicorn 2.1.4; use cupid-port/.venv-build/bin/python") from error
    require(unicorn.__version__ == "2.1.4", f"expected Unicorn 2.1.4, found {unicorn.__version__}")

    def instruction_offset(opcode: int) -> int:
        offsets = [offset for offset in range(64, len(shim), 4)
                   if struct.unpack_from("<I", shim, offset)[0] == opcode]
        require(len(offsets) == 1, f"shim must have exactly one instruction 0x{opcode:08x}")
        return offsets[0]

    branch_offset = instruction_offset(0xD61F0000)  # br x0
    halt_offset = instruction_offset(0xD503207F)    # wfi
    el_offset = instruction_offset(0xD538424C)      # mrs x12, CurrentEL
    el1_offset = instruction_offset(0xD538100D)     # mrs x13, sctlr_el1
    el2_offset = instruction_offset(0xD53C100D)     # mrs x13, sctlr_el2
    cases = [
        ("normal-load-el1", 0x80000000, 4, 0, "copied", False),
        ("normal-load-el2", 0x80000000, 8, 0, "copied", True),
        ("payload-already-in-place", FD_BASE - len(shim), 4, 0, "copied", False),
        ("backward-overlap", FD_BASE - 0x100000, 4, 0, "copied", False),
        ("forward-disjoint-boundary", FD_BASE + FD_SIZE, 4, 0, "copied", False),
        ("forward-overlap-shim-guard", FD_BASE + 0x100000, 4, 0, "halted", False),
        ("executing-shim-at-destination-guard", FD_BASE, 4, 0, "halted", False),
        ("misaligned-payload-guard", 0x80000008, 4, 0, "halted", False),
        ("unexpected-el3-guard", 0x80000000, 12, 0, "halted", True),
        ("mmu-enabled-guard", 0x80000000, 4, 1, "halted", True),
        ("data-cache-enabled-guard", 0x80000000, 4, 4, "halted", True),
    ]
    results = []
    kernel = shim + fd
    for name, load_address, current_el, control, expected, injected in cases:
        engine = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        # Disable the emulated data cache/MMU. Guard cases inject the value read
        # by MRS instead of enabling a real translation regime without tables.
        engine.cpr_write(3, 0, 1, 0, 0, 0)
        engine.cpr_write(3, 4, 1, 0, 0, 0)
        intervals = sorted([(FD_BASE - PAGE, FD_BASE + FD_SIZE + PAGE),
                            ((load_address // PAGE) * PAGE - PAGE, align(load_address + len(kernel)) + PAGE)])
        merged = []
        for start, end in intervals:
            if merged and start <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
            else:
                merged.append((start, end))
        for start, end in merged:
            engine.mem_map(start, end - start)
            engine.mem_write(start, bytes([0xA5]) * (end - start))
        engine.mem_write(load_address, kernel)
        protected = []
        for start, end in merged:
            for left, right in ((start, min(end, FD_BASE)), (max(start, FD_BASE + FD_SIZE), end)):
                if left < right:
                    protected.append((left, bytes(engine.mem_read(left, right - left))))
        original_destination = bytes(engine.mem_read(FD_BASE, FD_SIZE))
        state = {"stop": None, "branch_seen": False, "write_bytes": 0, "write_events": 0, "error": None}

        def memory_write(uc, access, address, size, value, user_data):
            if not (FD_BASE <= address and address + size <= FD_BASE + FD_SIZE):
                state["error"] = f"write outside fixed FD range: 0x{address:x}+{size}"
                uc.emu_stop()
                return
            state["write_bytes"] += size
            state["write_events"] += 1

        def reached_branch(uc, address, size, user_data):
            state["branch_seen"] = True
            if uc.reg_read(UC_ARM64_REG_X0) != FD_BASE:
                state["error"] = "final branch register is not the fixed FD address"
                uc.emu_stop()

        def reached_destination(uc, address, size, user_data):
            if state["branch_seen"]:
                state["stop"] = "copied"
                uc.emu_stop()

        def reached_halt(uc, address, size, user_data):
            state["stop"] = "halted"
            uc.emu_stop()

        def read_system_register(uc, address, size, register_and_value):
            register, value = register_and_value
            uc.reg_write(register, value)
            uc.reg_write(UC_ARM64_REG_PC, address + size)

        engine.hook_add(UC_HOOK_MEM_WRITE, memory_write)
        engine.hook_add(UC_HOOK_CODE, reached_branch, begin=load_address + branch_offset, end=load_address + branch_offset)
        engine.hook_add(UC_HOOK_CODE, reached_destination, begin=FD_BASE, end=FD_BASE)
        engine.hook_add(UC_HOOK_CODE, reached_halt, begin=load_address + halt_offset, end=load_address + halt_offset)
        if injected:
            engine.hook_add(UC_HOOK_CODE, read_system_register, user_data=(UC_ARM64_REG_X12, current_el),
                            begin=load_address + el_offset, end=load_address + el_offset)
            for offset in (el1_offset, el2_offset):
                engine.hook_add(UC_HOOK_CODE, read_system_register, user_data=(UC_ARM64_REG_X13, control),
                                begin=load_address + offset, end=load_address + offset)
        try:
            # A copy takes approximately 4 instructions per 16-byte block.
            engine.emu_start(load_address, 0, timeout=20_000_000, count=2_000_000)
        except UcError as error:
            raise VerificationError(f"{name}: Unicorn execution failed: {error}") from error
        require(state["error"] is None, f"{name}: {state['error']}")
        require(state["stop"] == expected, f"{name}: expected {expected}, got {state['stop']}")
        require(all(bytes(engine.mem_read(address, len(before))) == before for address, before in protected),
                f"{name}: memory outside the FD destination changed")
        destination = bytes(engine.mem_read(FD_BASE, FD_SIZE))
        if expected == "copied":
            require(destination == fd, f"{name}: destination does not match the complete FD")
            expected_writes = 0 if load_address + len(shim) == FD_BASE else FD_SIZE
            require(state["write_bytes"] == expected_writes, f"{name}: unexpected number of bytes written")
            require(engine.reg_read(UC_ARM64_REG_PC) == FD_BASE, f"{name}: did not branch to the FD")
        else:
            require(state["write_events"] == 0 and destination == original_destination,
                    f"{name}: guard modified destination memory")
        results.append({"name": name, "load_address": hex(load_address),
                        "payload_address": hex(load_address + len(shim)), "result": expected,
                        "writes": state["write_events"], "bytes_written": state["write_bytes"],
                        "system_register_reads_injected": injected, "memory_bounds_valid": True})
    return {
        "performed": True, "engine": f"Unicorn {unicorn.__version__} AArch64",
        "fixed_fd_base": hex(FD_BASE), "fd_size": FD_SIZE, "cases": results,
        "notes": [
            "Execution stops before the relocated firmware instruction is executed.",
            "Unicorn 2.1.4 reports native CurrentEL=EL1 independently of PSTATE writes.",
            "EL2/EL3 and SCTLR guard cases supply only the MRS register-read result via instruction hooks; shim bytes remain unchanged.",
            "Forward overlap with the executing shim is expected to halt; the guard takes precedence over copying.",
            "Cache barriers execute in the emulator but physical cache coherency and bootloader behavior are not validated.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True, help="Android boot image, relative to repository root")
    parser.add_argument("--fd", required=True, help="expected raw 4-MiB FD, relative to repository root")
    parser.add_argument("--shim", required=True, help="expected shim binary, relative to repository root")
    parser.add_argument("--emulate", action="store_true", help="also execute the shim in Unicorn 2.1.4")
    parser.add_argument("--output", help="optional JSON report path, relative to repository root")
    args = parser.parse_args()
    try:
        report, fd, shim = verify_container(resolve(args.image), resolve(args.fd), resolve(args.shim))
        if args.emulate:
            report["emulation"] = emulate_shim(fd, shim)
        encoded = json.dumps(report, indent=2) + "\n"
        if args.output:
            output = resolve(args.output)
            require(output.resolve() not in {resolve(args.image).resolve(), resolve(args.fd).resolve(), resolve(args.shim).resolve()},
                    "report output must not overwrite any input artifact")
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(encoded, encoding="utf-8")
        print(encoded, end="")
    except (OSError, ValueError, struct.error, lzma.LZMAError, zlib.error) as error:
        print(f"Boot image verification failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
