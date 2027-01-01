# Xiaomi 12 (`cupid`) experimental UEFI

Standalone Project Silicium UEFI bring-up for the standard Xiaomi 12 / SM8450.
This target produces a **4 MiB raw FD payload**, `Mu-cupid.bin`. It is not an
Android boot image or a complete operating-system port. An optional host-only
packaging step produces an experimental Android boot image as described below.
A RAM boot of the earlier compressed candidate reached SEC on January 1, 2027
but stopped at first-FV decompression. Version 0.2 embeds the inner firmware
volume without compression. Its RAM boot reached driver loading and the BDS
platform status message on the phone; menu interaction and OS boot remain
unverified. The original compressed candidate's runtime failure is unresolved.
These outputs are not flash packages.

Version 0.3 adds `CupidDiagnostics`, an independent ARM64 EFI application
embedded in the same uncompressed FV. BDS loads it automatically through its
FV device path before the no-input wait. This candidate still needs a separate
hardware test; the successful v0.2 observation does not validate v0.3.

## EFI application and Windows preparation

The new application needs neither buttons nor external media. On a successful
launch it prints `PASS: independent EFI application entered`, followed by GOP
mode, a memory-map snapshot, and input, Block I/O, filesystem, USB, ACPI and
SMBIOS presence. BDS prints `Cupid diagnostics returned: Success` when it
returns. `LoadImage: Success` alone does not establish application execution.
These checks do not access storage contents, change variables or initialize
new hardware. A present protocol does not establish functional hardware, and
retrieving the memory map does not validate the board's memory reservations.

The Windows preparation milestones are:

| Milestone | Current evidence |
| --- | --- |
| SEC, DXE and BDS | v0.2 reached the platform status screen in a RAM boot |
| Independent ARM64 EFI application | v0.3 adds automatic diagnostics; hardware result pending |
| Input and boot media | No validated physical input, UFS or USB support in this image |
| Windows platform description | No Cupid ACPI tables are installed |
| Windows device support | No Cupid Windows driver package is included |
| Windows/WinPE | Not tested; downloading an ISO does not satisfy the missing platform support |

The official ISO source is Microsoft's
[Windows 11 ARM64 download page](https://www.microsoft.com/en-us/software-download/windows11arm64).
Keep downloaded installation media under ignored `cupid-port/inputs/windows/`.
It is not embedded in this firmware or uploaded by the Actions workflow.

The next media experiment should use a documented RAM-backed Block I/O device
and the filesystem stack, then load a test EFI application from that media.
WinPE remains a later hardware milestone. Existing Waipio ACPI is a reference,
not a Cupid table set: its updater needs vendor ChipInfo, PlatformInfo and
SMEM protocols, and its DSDT contains addresses that the updater must patch.

Host diagnostics tests run with `python3 cupid-port/tests/run_host_tests.py`.
They cover malformed/growing memory maps and physical-input filtering; they
do not emulate a phone or establish that Windows can boot.

## Local build

Upstream source: `Project-Silicium/Mu-Silicium`, commit
`e99f03740f58966308a7d83839a86602acc31e59`. Keep its pinned submodules.

```sh
git submodule update --init --recursive --depth 1 --jobs 2
python3 -m venv cupid-port/.venv-build
cupid-port/.venv-build/bin/python -m pip install -r pip-requirements.txt
cupid-port/.venv-build/bin/python build_uefi.py -d cupid -r DEBUG
cupid-port/.venv-build/bin/python cupid-port/verify_build.py --output-dir cupid-port/artifacts
```

The local DEBUG build succeeded on January 1, 2027 with Python 3.14.10 and
Clang/LLVM/LLD 23.1.7. The build's PE image validator passed 50 compiled
images; some compiled common components are intentionally absent from the
firmware volume. Binary structure checks do not establish hardware support.

Required host tools are a C/C++ host build environment, Make, UUID development
headers, Python >= 3.11, and LLVM with `clang`, `lld-link`, `llvm-lib`, and
`llvm-rc`. NASM/Mono and an AArch64 GCC cross compiler are unnecessary for
this target. The build fetches versioned BaseTools and other declared
dependencies. Do not pre-create `Build/` before the first invocation: the
upstream entry point uses its existence to decide whether setup is needed.

## GitHub Actions

`.github/workflows/build-cupid.yml` builds only Cupid DEBUG on Ubuntu 24.04
with LLVM 18. It can run manually, or on relevant pushes to the
`cupid-bringup` branch. It uploads the raw firmware, checksums and verification
manifest on success, and diagnostic logs even when the build fails. The
workflow has read-only repository permissions and does not create releases
or interact with a phone. Runner execution must be checked separately from
the successful local build; the host LLVM versions differ.

The Actions build uses the generated board-map C sources already in the
repository. It does not download stock phone firmware.
It also packages and verifies the boot image, including emulated shim tests,
and uploads a separate `cupid-uefi-DEBUG-boot-*` artifact.

## Experimental Android boot image

After a raw build, package its FD without rebuilding UEFI:

```sh
cupid-port/.venv-build/bin/python cupid-port/package_boot.py
cupid-port/.venv-build/bin/python -m pip install unicorn==2.1.4
cupid-port/.venv-build/bin/python cupid-port/verify_boot_image.py \
  --image Mu-cupid-boot.img --fd Mu-cupid.bin \
  --shim cupid-port/artifacts/boot-image/BootShim.bin --emulate \
  --output cupid-port/artifacts/boot-image/verification.json
```

Use `--fd PATH` to package a previously downloaded Actions raw FD. Output is
`Mu-cupid-boot.img`, its `.sha256` file, and a packaging manifest under
`cupid-port/artifacts/boot-image/`. Packaging needs Clang and LLVM objcopy, nm
and readelf. It does not invoke ADB, fastboot, or any phone command.

The image uses Android header v4 with 4096-byte pages, an uncompressed ARM64
Image containing the Cupid shim and unchanged FD, and a valid empty gzip/newc
ramdisk. It is unsigned, with no signature placeholder, and has zero Android
OS-version metadata because the payload is standalone UEFI. These format and
ARM64 placement choices match headers read from the connected Cupid; they do
not prove that its bootloader accepts temporary boot.

There is no appended DTB. The bootloader must provide its matching active
`vendor_boot`/DTBO configuration. No local ROM DTB is selected arbitrarily or
included in the package. The image is therefore not self-contained firmware.

`bootshim_cupid.S` describes the complete shim plus FD in the ARM64 Image
header. It relocates the FD to `0xA7000000`, handles overlapping payload ranges,
and stops if the destination overlaps its executing code. It requires EL1 or
EL2, MMU and D-cache disabled, and source data already clean to coherency.
Emulation exercises the shim only; it does not emulate the board or UEFI.

An unlocked bootloader is required for a custom temporary boot. No boot,
flash, unlock or wipe operation is part of packaging or verification. The FD
destination is used by Android as ramoops RAM, so running the payload can
replace previous RAM crash logs. Bootloader handoff and actual image load
placement still need hardware validation.

## Board data and limitations

`map-provenance.json` records the stock configuration hashes, transformations,
and unvalidated assumptions. The FD address and length are `0xA7000000` and
`0x00400000`. Memory/configuration tables came from Cupid
`V14.0.11.0.TLCCNXM`, not another phone's table. Regeneration requires the
separately supplied, ignored stock configuration:

```sh
python3 cupid-port/generate_maps.py --conservative-static-reservations --check
```

Three dynamic reserved regions remain statically reserved in this first
bring-up. A read-only live FDT capture confirms the Cupid identity and the
display reservation; it does not validate all firmware allocations. The display assumes
an already initialized 1080 x 2400, 32-bit framebuffer; scanout address, stride
and panel behavior need hardware validation. The inherited Waipio SEC code
still changes GIC/SMMU state. The compressed hardware attempt did not reach
DXE; the uncompressed version 0.2 reached the BDS platform status message.

The packaged image has core UEFI services, a framebuffer console, setup and
boot menus. It has no validated board storage, USB or physical-input driver,
and no board ACPI tables. Without input it waits after displaying status.
There is no automatic power-off or device flashing.

`collect_device.py` can collect read-only device facts over authorized ADB.
Private input images, device dumps, local environments, build logs and output
artifacts stay ignored by Git.
