#!/usr/bin/env python3
"""Collect local, read-only diagnostics from an authorized Xiaomi 12 (cupid)."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys


PROPERTIES = (
    "ro.product.device",
    "ro.product.vendor.device",
    "ro.product.manufacturer",
    "ro.product.brand",
    "ro.product.model",
    "ro.product.name",
    "ro.product.board",
    "ro.board.platform",
    "ro.soc.manufacturer",
    "ro.soc.model",
    "ro.hardware",
    "ro.boot.hardware",
    "ro.build.id",
    "ro.build.display.id",
    "ro.build.version.incremental",
    "ro.build.version.release",
    "ro.build.version.sdk",
    "ro.build.version.security_patch",
    "ro.build.fingerprint",
    "ro.vendor.build.fingerprint",
)
IDENTITY_PROPERTIES = PROPERTIES[:2]
CAPTURE_FILES = (
    ("/proc/iomem", "iomem.txt"),
    ("/proc/meminfo", "meminfo.txt"),
    ("/sys/firmware/fdt", "fdt.dtb"),
)
OUTPUT_ROOT = Path(__file__).resolve().parent / "device-data"


class CaptureError(Exception):
    """An error whose message is safe to show without device identifiers."""


def run_adb(adb: str, arguments: list[str], timeout: int) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(
            [adb, *arguments],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise CaptureError("Perintah ADB melewati batas waktu.") from exc
    except OSError as exc:
        raise CaptureError("Tidak dapat menjalankan ADB.") from exc


def choose_device(adb: str, timeout: int) -> str:
    result = run_adb(adb, ["devices"], timeout)
    if result.returncode:
        raise CaptureError("Tidak dapat membaca daftar perangkat ADB.")
    devices = []
    unauthorized = False
    for line in result.stdout.decode("utf-8", errors="replace").splitlines():
        columns = line.split()
        if len(columns) < 2 or line.startswith("List of devices"):
            continue
        if columns[1] == "device":
            devices.append(columns[0])
        elif columns[1] == "unauthorized":
            unauthorized = True
    if not devices:
        if unauthorized:
            raise CaptureError(
                "Belum ada perangkat ADB yang diotorisasi. "
                "Setujui koneksi USB debugging di ponsel, lalu jalankan ulang."
            )
        raise CaptureError(
            "Tidak ada perangkat ADB yang diotorisasi dan tersambung. "
            "Hubungkan Xiaomi 12 dan setujui USB debugging, lalu jalankan ulang."
        )
    if len(devices) != 1:
        raise CaptureError(
            "Lebih dari satu perangkat ADB tersambung. "
            "Sisakan hanya Xiaomi 12 yang akan diperiksa."
        )
    return devices[0]


def get_property(adb: str, serial: str, name: str, timeout: int) -> str:
    result = run_adb(adb, ["-s", serial, "shell", "getprop", name], timeout)
    if result.returncode:
        raise CaptureError("Tidak dapat membaca properti perangkat yang diizinkan.")
    return result.stdout.decode("utf-8", errors="replace").strip()


def inspect_capture(source: str, data: bytes) -> tuple[str, str]:
    if not data or (source != "/sys/firmware/fdt" and not data.strip()):
        return "empty", "File kosong; belum memadai untuk pemeriksaan board."
    if source == "/proc/iomem":
        ranges = re.findall(
            rb"^\s*([0-9a-fA-F]+)-([0-9a-fA-F]+)\s*:", data, re.MULTILINE
        )
        if not ranges:
            return "unrecognized_map", "Rentang alamat map tidak dapat dikenali."
        if all(int(start, 16) == 0 and int(end, 16) == 0 for start, end in ranges):
            return "zero_addresses", "Seluruh alamat map bernilai nol; belum memadai."
    elif source == "/proc/meminfo":
        match = re.search(rb"^MemTotal:\s*(\d+)\s+kB", data, re.MULTILINE)
        if match is None or int(match.group(1)) == 0:
            return "unrecognized_memory", "MemTotal yang valid tidak ditemukan."
    elif source == "/sys/firmware/fdt":
        if len(data) < 40:
            return "invalid_fdt", "Header FDT tidak lengkap; belum memadai."
        magic, total_size = struct.unpack(">II", data[:8])
        if magic != 0xD00DFEED or not 40 <= total_size <= len(data):
            return "invalid_fdt", "Header atau ukuran FDT tidak valid; belum memadai."
    return "captured_unvalidated", "Tersalin; isi dan kecocokan board belum divalidasi."


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Kumpulkan diagnostik baca-saja dari Xiaomi 12 (cupid) melalui ADB "
            "yang sudah diotorisasi. Hasil lokal bukan validasi map atau izin build/boot."
        ),
        epilog=(
            "Tidak membaca serial ke laporan, tidak meminta root, dan tidak mengubah "
            "atau me-reboot ponsel. Exit 0: capture lengkap tetapi belum tervalidasi; "
            "1: gagal/tidak ada target; 2: capture tidak lengkap atau belum memadai."
        ),
    )
    parser.add_argument("--adb", default="adb", help="Executable ADB (default: adb dari PATH).")
    parser.add_argument(
        "--timeout", type=int, default=20, metavar="SECONDS",
        help="Batas waktu tiap perintah ADB (default: 20 detik).",
    )
    args = parser.parse_args()
    if args.timeout <= 0:
        parser.error("--timeout harus lebih besar dari nol")
    adb = shutil.which(args.adb)
    if adb is None:
        print("ADB tidak ditemukan. Pasang Android platform-tools terlebih dahulu.", file=sys.stderr)
        return 1

    try:
        serial = choose_device(adb, args.timeout)
        properties = {
            name: get_property(adb, serial, name, args.timeout)
            for name in IDENTITY_PROPERTIES
        }
        identities = [value.lower() for value in properties.values() if value]
        if not identities or any(value != "cupid" for value in identities):
            raise CaptureError(
                "Identitas perangkat tidak terkonfirmasi sebagai cupid "
                "atau properti identitas saling berbeda. Tidak ada data disimpan."
            )
        for name in PROPERTIES:
            if name not in properties:
                properties[name] = get_property(adb, serial, name, args.timeout)

        now = datetime.now(timezone.utc)
        destination = OUTPUT_ROOT / now.strftime("%Y%m%dT%H%M%S.%fZ")
        destination.mkdir(parents=True, exist_ok=False)
        (destination / "properties.json").write_text(
            json.dumps(properties, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        report = {
            "target": "cupid",
            "captured_at_utc": now.isoformat(),
            "capture_method": "authorized_adb_read_only",
            "serial_recorded": False,
            "board_memory_map_validated": False,
            "sufficient_to_approve_firmware_build_or_boot": False,
            "limitations": [
                "Capture ini tidak otomatis membuktikan map board benar.",
                "Perlu firmware stock cupid dan uefiplat.cfg yang cocok untuk verifikasi.",
                "Keterbacaan file tidak membuktikan reserved memory dan FD aman.",
                "Header FDT hanya diperiksa secara dasar, bukan isi atau asal board.",
            ],
            "files": [],
        }
        incomplete = False
        for source, filename in CAPTURE_FILES:
            entry = {"source": source, "file": None, "bytes": 0}
            try:
                result = run_adb(adb, ["-s", serial, "exec-out", "cat", source], args.timeout)
                if result.returncode:
                    status, message = (
                        "unavailable", "Tidak terbaca atau tidak tersedia; belum memadai."
                    )
                else:
                    data = result.stdout
                    status, message = inspect_capture(source, data)
                    if data:
                        (destination / filename).write_bytes(data)
                        entry.update(file=filename, bytes=len(data))
            except CaptureError as exc:
                status, message = "unavailable", str(exc)
            entry.update(status=status, message=message)
            report["files"].append(entry)
            incomplete |= status != "captured_unvalidated"
            print(f"{source}: {message}")
        report["capture_complete"] = not incomplete
        (destination / "report.json").write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        print(f"Hasil lokal: {destination}")
        print(
            "Map memori belum tervalidasi. Hasil capture ini tidak cukup "
            "untuk menyatakan firmware siap dibangun atau di-boot."
        )
        return 2 if incomplete else 0
    except CaptureError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    except OSError:
        print("Gagal menyimpan hasil capture lokal.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
