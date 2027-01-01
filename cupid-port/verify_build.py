#!/usr/bin/env python3
"""Check the experimental Cupid raw FD without device or proprietary inputs.

This checks compilation artifacts and firmware container structure. It does not
establish that the firmware boots on a phone or that hardware maps are correct.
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
import subprocess
import sys
import uuid

ROOT = Path(__file__).resolve().parents[1]
FD_SIZE = 0x400000
AARCH64 = 0xAA64
LZMA_GUID = "ee4e5898-3914-4259-9d6e-dc7bd79403cf"
MAX_DECOMPRESSED = 32 * 1024 * 1024
DIAGNOSTICS_GUID = "8d7f4fb7-a3d6-48b8-8e96-28db39c60be3"


class VerificationError(ValueError):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise VerificationError(message)


def relative(path: Path) -> str:
    try:
        return path.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        return str(path.resolve())


def resolve(value: str) -> Path:
    path = Path(value)
    return path if path.is_absolute() else ROOT / path


def image_format(data: bytes, label: str) -> str:
    """Validate an AARCH64 PE32+ or TE image header."""
    if data[:2] == b"VZ":
        require(len(data) >= 40, f"{label}: truncated TE header")
        machine, sections = struct.unpack_from("<HB", data, 2)
        require(sections > 0, f"{label}: TE image has no sections")
        require(len(data) >= 40 + 40 * sections, f"{label}: truncated TE section table")
        kind = "TE"
    else:
        offset = 0
        if data[:2] == b"MZ":
            require(len(data) >= 64, f"{label}: truncated DOS header")
            offset = struct.unpack_from("<I", data, 60)[0]
        require(offset + 26 <= len(data), f"{label}: truncated PE header")
        require(data[offset:offset + 4] == b"PE\0\0", f"{label}: missing PE signature")
        machine, sections = struct.unpack_from("<HH", data, offset + 4)
        optional_size = struct.unpack_from("<H", data, offset + 20)[0]
        require(sections > 0, f"{label}: PE image has no sections")
        require(optional_size >= 112, f"{label}: truncated PE32+ optional header")
        require(offset + 24 + optional_size + 40 * sections <= len(data),
                f"{label}: truncated PE section table")
        require(struct.unpack_from("<H", data, offset + 24)[0] == 0x20B,
                f"{label}: image is not PE32+")
        kind = "PE32+"
    require(machine == AARCH64, f"{label}: machine 0x{machine:04x} is not AARCH64")
    return kind


class FirmwareInspector:
    def __init__(self) -> None:
        self.volumes: list[dict] = []
        self.images: list[dict] = []
        self.guided_sections = 0

    def sections(self, data: bytes, label: str, depth: int) -> tuple[list[dict], str | None]:
        require(depth <= 8, f"{label}: section nesting exceeds supported depth")
        images: list[dict] = []
        name = None
        offset = 0
        while offset < len(data):
            remainder = data[offset:]
            if len(remainder) < 4:
                require(all(byte in (0, 255) for byte in remainder), f"{label}: bad section padding")
                break
            size = int.from_bytes(data[offset:offset + 3], "little")
            section_type = data[offset + 3]
            header_size = 4
            if size == 0xFFFFFF:
                require(len(remainder) >= 8, f"{label}: truncated extended section")
                size = struct.unpack_from("<I", data, offset + 4)[0]
                header_size = 8
            require(size >= header_size and offset + size <= len(data),
                    f"{label}: invalid section length at 0x{offset:x}")
            section = data[offset:offset + size]
            body = section[header_size:]
            where = f"{label}/section-{section_type:02x}@{offset:x}"
            if section_type in (0x10, 0x12):
                kind = image_format(body, where)
                require((section_type == 0x12) == (kind == "TE"), f"{where}: image/section format mismatch")
                images.append({"format": kind, "machine": "AARCH64", "size": len(body)})
            elif section_type == 0x15:
                require(len(body) % 2 == 0, f"{where}: malformed UI section")
                name = body.decode("utf-16-le").rstrip("\0")
            elif section_type == 0x17:
                self.volume(body, where, depth + 1)
            elif section_type == 0x19:
                pass  # RAW data is not a nested section stream.
            elif section_type == 0x03:
                nested, nested_name = self.sections(body, where, depth + 1)
                images.extend(nested)
                name = name or nested_name
            elif section_type == 0x02:
                require(len(body) >= 20, f"{where}: truncated GUID-defined section")
                guid = str(uuid.UUID(bytes_le=body[:16]))
                data_offset, attributes = struct.unpack_from("<HH", body, 16)
                require(header_size + 20 <= data_offset <= size, f"{where}: invalid guided data offset")
                require(guid == LZMA_GUID and attributes == 1, f"{where}: unsupported GUID-defined section {guid}")
                decoder = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE, memlimit=128 * 1024 * 1024)
                uncompressed = decoder.decompress(section[data_offset:], max_length=MAX_DECOMPRESSED + 1)
                require(len(uncompressed) <= MAX_DECOMPRESSED and decoder.eof and not decoder.unused_data,
                        f"{where}: incomplete, trailing, or oversized LZMA data")
                self.guided_sections += 1
                nested, nested_name = self.sections(uncompressed, where, depth + 1)
                images.extend(nested)
                name = name or nested_name
            elif section_type == 0x01:
                raise VerificationError(f"{where}: unsupported compression section")
            offset = (offset + size + 3) & ~3
        return images, name

    def volume(self, data: bytes, label: str, depth: int = 0) -> None:
        require(depth <= 8 and len(data) >= 64, f"{label}: truncated/nested firmware volume")
        require(data[40:44] == b"_FVH", f"{label}: missing firmware-volume signature")
        length = struct.unpack_from("<Q", data, 32)[0]
        attributes = struct.unpack_from("<I", data, 44)[0]
        header_length = struct.unpack_from("<H", data, 48)[0]
        require(length == len(data), f"{label}: firmware-volume length mismatch")
        require(64 <= header_length <= length and header_length % 2 == 0, f"{label}: bad FV header length")
        checksum = sum(struct.unpack(f"<{header_length // 2}H", data[:header_length])) & 0xFFFF
        require(checksum == 0, f"{label}: invalid firmware-volume header checksum")
        require(data[55] == 2, f"{label}: unsupported FV revision")
        block_total = 0
        cursor = 56
        terminated = False
        while cursor + 8 <= header_length:
            count, block_size = struct.unpack_from("<II", data, cursor)
            if count == block_size == 0:
                terminated = True
                break
            require(count > 0 and block_size > 0, f"{label}: malformed block map")
            block_total += count * block_size
            cursor += 8
        require(terminated and block_total == length, f"{label}: invalid FV block map")
        volume = {"location": label, "size": length, "header_checksum_valid": True, "file_count": 0}
        self.volumes.append(volume)
        erased = 255 if attributes & 0x800 else 0
        offset = header_length
        while offset + 24 <= length:
            offset = (offset + 7) & ~7
            if data[offset:offset + 24] == bytes([erased]) * 24:
                require(all(byte == erased for byte in data[offset:]), f"{label}: non-erased data after free space")
                break
            header = data[offset:offset + 24]
            size = int.from_bytes(header[20:23], "little")
            file_type, file_attributes = header[18:20]
            header_size = 24
            if file_attributes & 1:
                require(offset + 32 <= length and size == 0xFFFFFF, f"{label}: malformed large FFS file")
                header_size = 32
                header = data[offset:offset + 32]
                size = struct.unpack_from("<Q", header, 24)[0]
            require(size >= header_size and offset + size <= length, f"{label}: invalid FFS file bounds")
            require((sum(header) - header[17] - header[23]) & 255 == 0, f"{label}: invalid FFS header checksum")
            body = data[offset + header_size:offset + size]
            if file_attributes & 0x40:
                require((sum(body) + header[17]) & 255 == 0, f"{label}: invalid FFS data checksum")
            else:
                require(header[17] == 0xAA, f"{label}: invalid FFS fixed data checksum")
            volume["file_count"] += 1
            guid = str(uuid.UUID(bytes_le=header[:16]))
            if file_type != 0xF0:
                images, name = self.sections(body, f"{label}/{guid}", depth + 1)
                for image in images:
                    image.update({"name": name or ("Sec" if file_type == 3 else guid),
                                  "file_guid": guid, "ffs_type": file_type})
                    self.images.append(image)
            offset += size


def require_diagnostics(images: list[dict]) -> None:
    matches = [image for image in images if image["file_guid"] == DIAGNOSTICS_GUID]
    require(len(matches) == 1, "expected exactly one Cupid diagnostics image at the launch GUID")
    require(matches[0]["name"] == "CupidDiagnostics" and matches[0]["ffs_type"] == 9,
            "Cupid diagnostics must be packaged as an EFI application")


def git_output(*args: str) -> str:
    result = subprocess.run(["git", *args], cwd=ROOT, text=True, capture_output=True, timeout=60)
    require(result.returncode == 0, f"git {' '.join(args)} failed: {result.stderr.strip()}")
    return result.stdout.rstrip("\n")


def verify(image_path: Path, fd_path: Path) -> dict:
    image = image_path.read_bytes()
    generated_fd = fd_path.read_bytes()
    require(len(image) == FD_SIZE, f"raw payload must be {FD_SIZE} bytes; got {len(image)}")
    require(image == generated_fd, "raw payload does not match the generated SILICIUM_UEFI.fd")
    inspector = FirmwareInspector()
    inspector.volume(image, "raw-fd")
    require(len(inspector.volumes) == 2 and inspector.guided_sections == 0,
            "expected outer FV and one directly embedded, uncompressed inner FV")
    names = {entry["name"] for entry in inspector.images}
    expected = {"Sec", "DxeCore", "PcdDxe", "ArmCpuDxe", "ArmGicDxe", "ArmTimerDxe",
                "VariableRuntimeDxe", "SimpleFbDxe", "GraphicsConsoleDxe", "BdsDxe", "BootManagerMenuApp"}
    require(expected <= names, f"missing required packaged images: {sorted(expected - names)}")
    require_diagnostics(inspector.images)
    built_paths = sorted((fd_path.parent.parent / "AARCH64").glob("*.efi"))
    require(bool(built_paths), "no generated AARCH64 .efi images found beside the FD")
    for path in built_paths:
        image_format(path.read_bytes(), relative(path))
    source_status = git_output("status", "--porcelain=v1", "--untracked-files=normal").splitlines()
    submodules = []
    for line in git_output("submodule", "status", "--recursive").splitlines():
        fields = line[1:].split()
        require(len(fields) >= 2, "malformed git submodule status")
        submodules.append({"path": fields[1], "revision": fields[0], "state": line[0]})
    return {
        "schema_version": 1,
        "verified_at_utc": datetime.now(timezone.utc).isoformat(),
        "device": "Xiaomi 12 (cupid)",
        "build_target": "DEBUG_CLANGPDB_AARCH64",
        "artifact": {"path": relative(image_path), "size": len(image),
                     "sha256": hashlib.sha256(image).hexdigest(),
                     "format": "raw UEFI FD", "matches_generated_fd": relative(fd_path)},
        "runtime_validated": False,
        "inner_fv_encoding": "uncompressed EFI_SECTION_FIRMWARE_VOLUME_IMAGE",
        "limitations": [
            "Compilation and container checks do not validate hardware boot.",
            "Raw FD is not an Android boot image or a flash-ready firmware package.",
            "Live memory map, framebuffer scanout/stride, input, UFS and USB remain unvalidated.",
            "No board ACPI tables, storage controllers or physical input drivers are packaged.",
        ],
        "firmware_volumes": inspector.volumes,
        "packaged_images": inspector.images,
        "built_aarch64_images_checked": len(built_paths),
        "source": {"revision": git_output("rev-parse", "HEAD"), "dirty": bool(source_status),
                   "status_porcelain": source_status, "submodules": submodules},
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", default="Mu-cupid.bin", help="raw payload path, relative to repository root")
    parser.add_argument("--fd", default="Build/cupidPkg/DEBUG_CLANGPDB/FV/SILICIUM_UEFI.fd",
                        help="generated FD path, relative to repository root")
    parser.add_argument("--output-dir", default="cupid-port/artifacts", help="directory for verification.json and SHA256SUMS")
    args = parser.parse_args()
    try:
        manifest = verify(resolve(args.image), resolve(args.fd))
        output_dir = resolve(args.output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)
        (output_dir / "verification.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        artifact = manifest["artifact"]
        (output_dir / "SHA256SUMS").write_text(f"{artifact['sha256']}  {artifact['path']}\n", encoding="utf-8")
    except (OSError, ValueError, lzma.LZMAError, subprocess.SubprocessError) as error:
        print(f"Verification failed: {error}", file=sys.stderr)
        return 1
    print(f"Verified: {artifact['path']} ({artifact['size']} bytes), {len(manifest['firmware_volumes'])} FVs, "
          f"{len(manifest['packaged_images'])} packaged AARCH64 images; hardware untested.")
    print(f"SHA256: {artifact['sha256']}")
    print(f"Manifest: {relative(output_dir / 'verification.json')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
