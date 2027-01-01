# Xiaomi 12 (`cupid`) experimental UEFI

Standalone Project Silicium UEFI bring-up for the standard Xiaomi 12 / SM8450.
This target produces a **4 MiB raw FD payload**, `Mu-cupid.bin`. It is not an
Android boot image or a complete operating-system port. No phone boot has
been tested. Do not treat this file as a flash-ready image.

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
bring-up. No live device memory map has confirmed them. The display assumes
an already initialized 1080 x 2400, 32-bit framebuffer; scanout address, stride
and panel behavior need hardware validation. The inherited Waipio SEC code
still changes GIC/SMMU state and has not been exercised on this phone.

The packaged image has core UEFI services, a framebuffer console, setup and
boot menus. It has no validated board storage, USB or physical-input driver,
and no board ACPI tables. Without input it waits after displaying status.
There is no automatic power-off or device flashing.

`collect_device.py` can collect read-only device facts over authorized ADB.
Private input images, device dumps, local environments, build logs and output
artifacts stay ignored by Git.
