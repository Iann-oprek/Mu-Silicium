#!/usr/bin/env python3
"""Generate audited Mu board maps from the pinned stock Cupid configuration.

The default rejects Qualcomm's AddDynamicMem because Mu has no equivalent.
The explicit conservative policy reserves its exact source ranges statically.
This tool does not validate runtime hardware or change a firmware image.
"""

from __future__ import annotations

import argparse
import csv
from dataclasses import asdict, dataclass, replace
import hashlib
import json
from pathlib import Path
import re
import sys
import uuid


ROOT = Path(__file__).resolve().parents[1]
SOURCE_REL = "cupid-port/inputs/stock/extracted/uefiplat.cfg"
SOURCE_SHA256 = "b18fd0f18e0b64d44c00ba9d906752e5ad18c0f807700d54869549a2995d8471"
MEMORY_HEADER = "Silicon/Silicium/SiliciumPkg/Include/Library/MemoryMapLib.h"
CONFIG_HEADER = "Silicon/Qualcomm/QcomPkg/Include/Library/ConfigurationMapLib.h"
PLATFORM = "Platforms/Xiaomi/cupidPkg/Library"
UINT64_LIMIT = 1 << 64
PAGE_SIZE = 0x1000

ENUMS = {
    "hob_option": {"NoHob", "AddMem", "AddDev", "HobOnlyNoCacheSetting", "AllocOnly"},
    "resource_type": {"FIRMWARE_DEV", "IO", "IO_RES", "MEM_RES", "MMAP_IO", "MMAP_IO_PORT", "SYS_MEM"},
    "resource_attribute": {
        "EXECUTION_PROTECTED", "INITIALIZED", "PRESENT", "PROTECTED", "SYS_MEM_CAP",
        "SYS_MEM_CAP_XN", "TESTED", "UNCACHEABLE", "WRITE_COMBINEABLE", "WRITE_PROTECTED",
    },
    "memory_type": {
        "ACPI_NVS", "ACPIReclaim", "BsCode", "BsData", "Conv", "LdCode", "LdData",
        "MmIO", "MmIOPort", "PalCode", "Reserv", "RtCode", "RtData", "Unusable",
    },
    "arm_attribute": {
        "DEVICE", "NS_DEVICE", "NS_UNCACHED_UNBUFFERED", "NS_WRITE_BACK", "NS_WRITE_THROUGH",
        "UNCACHED_UNBUFFERED", "UNCACHED_UNBUFFERED_XN", "WRITE_BACK", "WRITE_BACK_XN",
        "WRITE_THROUGH", "WRITE_THROUGH_XN",
    },
}
BENCHMARKS = {
    "UEFI FD": (0xA7000000, 0x00400000),
    "UEFI FD Reserved": (0xA7400000, 0x00200000),
    "CPU Vectors": (0xA7600000, 0x00001000),
    "UEFI Stack": (0xA760D000, 0x00040000),
    "Display Reserved": (0xB8000000, 0x02B00000),
}


class InvalidConfig(ValueError):
    pass


@dataclass(frozen=True)
class Region:
    name: str
    address: int
    length: int
    hob_option: str
    resource_type: str
    resource_attribute: str
    memory_type: str
    arm_attribute: str
    source_section: str
    source_line: int


@dataclass(frozen=True)
class Parameter:
    name: str
    value: int
    source_line: int


def number(value: str, context: str) -> int:
    if not re.fullmatch(r"(?:0[xX][0-9a-fA-F]+|[0-9]+)", value):
        raise InvalidConfig(f"{context}: invalid unsigned integer {value!r}")
    result = int(value, 16 if value.lower().startswith("0x") else 10)
    if not 0 <= result < UINT64_LIMIT:
        raise InvalidConfig(f"{context}: value exceeds UINT64")
    return result


def without_comment(line: str, line_number: int) -> str:
    in_string = False
    for index, char in enumerate(line):
        if char == '"':
            in_string = not in_string
        elif char == "#" and not in_string:
            return line[:index].strip()
    if in_string:
        raise InvalidConfig(f"line {line_number}: unterminated quoted value")
    return line.strip()


def validate_region(region: Region, allow_vendor_dynamic: bool = False) -> None:
    context = f"line {region.source_line}, region {region.name!r}"
    if not region.name or not region.name.isascii() or len(region.name) >= 32:
        raise InvalidConfig(f"{context}: name must fit CHAR8[32] with a terminator")
    if any(char in region.name for char in ('\\', '"')) or any(ord(char) < 32 for char in region.name):
        raise InvalidConfig(f"{context}: unsupported character in region name")
    if (
        not 0 <= region.address < UINT64_LIMIT
        or not 0 < region.length < UINT64_LIMIT
        or region.address + region.length > UINT64_LIMIT
    ):
        raise InvalidConfig(f"{context}: empty or overflowing physical address range")
    if region.address % PAGE_SIZE or region.length % PAGE_SIZE:
        raise InvalidConfig(f"{context}: range is not aligned to 4 KiB pages")
    for field, allowed in ENUMS.items():
        token = getattr(region, field)
        if field == "hob_option" and token == "AddDynamicMem" and allow_vendor_dynamic:
            continue
        if token not in allowed:
            raise InvalidConfig(f"{context}: unknown/unsupported {field} {token!r}")


def parse_config(text: str) -> tuple[dict, list[Region], list[Parameter], list[dict]]:
    sections = {"Config", "MemoryMap", "RegisterMap", "ConfigParameters"}
    seen_sections: set[str] = set()
    config: dict[str, dict] = {}
    regions: list[Region] = []
    parameters: list[Parameter] = []
    excluded: list[dict] = []
    parameter_names: set[str] = set()
    section = None
    for line_number, raw in enumerate(text.splitlines(), 1):
        line = without_comment(raw, line_number)
        if not line:
            continue
        if line.startswith("["):
            if not line.endswith("]") or line[1:-1] not in sections:
                raise InvalidConfig(f"line {line_number}: unknown or malformed section")
            section = line[1:-1]
            if section in seen_sections:
                raise InvalidConfig(f"line {line_number}: duplicate section {section}")
            seen_sections.add(section)
            continue
        if section in ("MemoryMap", "RegisterMap"):
            try:
                parts = [part.strip() for part in next(csv.reader([line], skipinitialspace=True, strict=True))]
            except csv.Error as exc:
                raise InvalidConfig(f"line {line_number}: invalid region CSV") from exc
            if len(parts) != 8:
                raise InvalidConfig(f"line {line_number}: region must contain exactly eight fields")
            # Require a quoted source label; csv.reader has already removed its quotes.
            if re.match(r'^\s*[^,]+,\s*[^,]+,\s*"[^"]+"\s*,', line) is None:
                raise InvalidConfig(f"line {line_number}: region label must be quoted")
            region = Region(
                parts[2], number(parts[0], f"line {line_number}"),
                number(parts[1], f"line {line_number}"),
                *parts[3:], section, line_number,
            )
            validate_region(region, allow_vendor_dynamic=True)
            regions.append(region)
        elif section in ("Config", "ConfigParameters"):
            if "=" not in line:
                raise InvalidConfig(f"line {line_number}: expected key = value")
            name, value = (part.strip() for part in line.split("=", 1))
            if not re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*", name) or len(name) >= 64:
                raise InvalidConfig(f"line {line_number}: invalid configuration name")
            if section == "Config":
                if name in config:
                    raise InvalidConfig(f"line {line_number}: duplicate Config key {name}")
                config[name] = {"value": number(value, f"line {line_number}"), "source_line": line_number}
                continue
            if name in parameter_names:
                raise InvalidConfig(f"line {line_number}: duplicate parameter {name}")
            parameter_names.add(name)
            if name == "ConfigParameterCount":
                number(value, f"line {line_number}")
                excluded.append({"name": name, "source_line": line_number, "source_value": value, "reason": "metadata count; Mu uses ARRAY_SIZE"})
            elif re.fullmatch(r'"[^"]*"', value):
                excluded.append({"name": name, "source_line": line_number, "source_value": value, "reason": "string value is not representable by the numeric configuration interface"})
            else:
                parameters.append(Parameter(name, number(value, f"line {line_number}"), line_number))
        else:
            raise InvalidConfig(f"line {line_number}: data outside a recognized section")
    if seen_sections != sections:
        raise InvalidConfig(f"missing sections: {sorted(sections - seen_sections)}")
    required_config = {
        "Version", "MaxMemoryRegions", "UnusableDDRMemoryAtBeginning",
        "UnusableDDRMemoryStartAddr", "UnusableDDRMemorySizeAtBeginning",
    }
    if set(config) != required_config:
        raise InvalidConfig("unexpected or missing [Config] control keys")
    if config["Version"]["value"] != 3:
        raise InvalidConfig("only stock configuration format version 3 is supported")
    if config["UnusableDDRMemoryAtBeginning"]["value"] not in (0, 1):
        raise InvalidConfig("UnusableDDRMemoryAtBeginning must be zero or one")
    if not regions or not parameters:
        raise InvalidConfig("empty memory map or numeric configuration map")
    if len(regions) > config["MaxMemoryRegions"]["value"]:
        raise InvalidConfig("source map exceeds its declared MaxMemoryRegions capacity")
    return config, regions, parameters, excluded


def validate_ranges(regions: list[Region]) -> None:
    names = [region.name for region in regions]
    if len(set(names)) != len(names):
        raise InvalidConfig("duplicate region names")
    ordered = sorted(regions, key=lambda item: item.address)
    for previous, current in zip(ordered, ordered[1:]):
        if previous.address + previous.length > current.address:
            raise InvalidConfig(
                f"overlapping stock/policy ranges: {previous.name!r} and {current.name!r}; "
                "neither range was silently removed"
            )


def adapt_regions(config: dict, regions: list[Region], conservative: bool) -> tuple[list[Region], list[dict]]:
    result: list[Region] = []
    transformations: list[dict] = []
    if config["UnusableDDRMemoryAtBeginning"]["value"]:
        address = config["UnusableDDRMemoryStartAddr"]["value"]
        length = config["UnusableDDRMemorySizeAtBeginning"]["value"]
        prefix = Region(
            "Unusable DDR prefix", address, length, "HobOnlyNoCacheSetting",
            "MEM_RES", "SYS_MEM_CAP", "Reserv", "NS_DEVICE",
            "Config", config["UnusableDDRMemoryStartAddr"]["source_line"],
        )
        validate_region(prefix)
        result.append(prefix)
        transformations.append({
            "kind": "reserve_unusable_ddr_prefix",
            "source_keys": ["UnusableDDRMemoryAtBeginning", "UnusableDDRMemoryStartAddr", "UnusableDDRMemorySizeAtBeginning"],
            "address": address, "length": length,
            "policy": "HobOnlyNoCacheSetting/MEM_RES/Reserv creates a reserved resource HOB and skips a new MMU mapping",
            "new_region": asdict(prefix),
        })
    for region in regions:
        adapted = region
        if region.hob_option == "AddDynamicMem":
            if not conservative:
                raise InvalidConfig(
                    f"line {region.source_line}, {region.name}: AddDynamicMem has no Mu equivalent; "
                    "use --conservative-static-reservations only after reviewing the static reservation policy"
                )
            if region.memory_type != "Reserv" or region.resource_type not in ("SYS_MEM", "MEM_RES"):
                raise InvalidConfig(f"line {region.source_line}: dynamic region is not already reserved memory")
            adapted = replace(region, hob_option="AddMem")
            transformations.append({
                "kind": "conservative_static_reservation",
                "name": region.name, "source_line": region.source_line,
                "from_hob_option": "AddDynamicMem", "to_hob_option": "AddMem",
                "address": region.address, "length": region.length,
                "resource_type_unchanged": region.resource_type,
                "memory_type_unchanged": region.memory_type,
                "conditional_dynamic_behavior_implemented": False,
            })
        validate_region(adapted)
        result.append(adapted)
    validate_ranges(result)
    by_name = {region.name: region for region in result}
    for name, expected in BENCHMARKS.items():
        region = by_name.get(name)
        if region is None or (region.address, region.length) != expected:
            raise InvalidConfig(f"stock benchmark mismatch for {name}")
    return result, transformations


def validate_interface(regions: list[Region], parameters: list[Parameter]) -> dict:
    memory = (ROOT / MEMORY_HEADER).read_text(encoding="utf-8")
    configuration = (ROOT / CONFIG_HEADER).read_text(encoding="utf-8")
    max_regions = re.search(r"#define\s+MAX_ARM_MEMORY_REGION_DESCRIPTOR_COUNT\s+(\d+)", memory)
    if max_regions is None or len(regions) > min(int(max_regions.group(1)), 255):
        raise InvalidConfig("generated region count exceeds the current Mu interface")
    if len(parameters) > 255:
        raise InvalidConfig("configuration count does not fit Mu UINT8")
    for region in regions:
        for field in ENUMS:
            token = getattr(region, field)
            if not re.search(r"\b" + re.escape(token) + r"\b", memory):
                raise InvalidConfig(f"current Mu MemoryMapLib.h does not declare {token}")
    if "EFI_MEMORY_REGION_DESCRIPTOR" not in memory or "GetMemoryMap" not in memory:
        raise InvalidConfig("unsupported Mu memory map interface")
    if "EFI_CONFIGURATION_ENTRY_DESCRIPTOR" not in configuration or "GetConfigurationMap" not in configuration:
        raise InvalidConfig("unsupported Mu configuration map interface")
    return {
        path: hashlib.sha256((ROOT / path).read_bytes()).hexdigest()
        for path in (MEMORY_HEADER, CONFIG_HEADER)
    }


def generated_comment() -> str:
    return (
        "// SPDX-License-Identifier: BSD-2-Clause\n"
        "// Generated by cupid-port/generate_maps.py; do not edit by hand.\n"
        f"// Stock cupid uefiplat.cfg SHA256: {SOURCE_SHA256}\n"
        "// Runtime map is unvalidated. See cupid-port/map-provenance.json.\n\n"
    )


def render_memory(regions: list[Region]) -> str:
    lines = [generated_comment(), "#include <Library/MemoryMapLib.h>\n\n",
             "STATIC\nEFI_MEMORY_REGION_DESCRIPTOR\ngMemoryDescriptor[] = {\n",
             "  // Name, Address, Length, HobOption, ResourceType, ResourceAttribute, MemoryType, ArmAttribute\n"]
    for region in regions:
        lines.append(f"  // Stock [{region.source_section}], line {region.source_line}.\n")
        if region.hob_option == "AddMem" and region.name in {"MTE Reserved", "TZApps Reserved", "HYP Reserved"}:
            lines.append("  // Explicit conservative policy: source AddDynamicMem becomes a static reservation.\n")
        lines.append(
            f'  {{"{region.name}", 0x{region.address:08X}ULL, 0x{region.length:08X}ULL, '
            f"{region.hob_option}, {region.resource_type}, {region.resource_attribute}, "
            f"{region.memory_type}, {region.arm_attribute}}},\n"
        )
    lines.append(
        "};\n\nVOID\nGetMemoryMap (\n"
        "  OUT EFI_MEMORY_REGION_DESCRIPTOR **MemoryDescriptor,\n"
        "  OUT UINT8                         *MemoryDescriptorCount)\n{\n"
        "  *MemoryDescriptor      = gMemoryDescriptor;\n"
        "  *MemoryDescriptorCount = ARRAY_SIZE (gMemoryDescriptor);\n}\n"
    )
    return "".join(lines)


def render_configuration(parameters: list[Parameter]) -> str:
    lines = [generated_comment(), "#include <Library/ConfigurationMapLib.h>\n\n",
             "STATIC\nEFI_CONFIGURATION_ENTRY_DESCRIPTOR\ngConfigurationDescriptor[] = {\n"]
    for parameter in parameters:
        lines.append(f'  {{"{parameter.name}", 0x{parameter.value:X}ULL}}, // Stock line {parameter.source_line}.\n')
    lines.append(
        "};\n\nVOID\nGetConfigurationMap (\n"
        "  OUT EFI_CONFIGURATION_ENTRY_DESCRIPTOR **ConfigurationDescriptor,\n"
        "  OUT UINT8                               *ConfigurationDescriptorCount)\n{\n"
        "  *ConfigurationDescriptor      = gConfigurationDescriptor;\n"
        "  *ConfigurationDescriptorCount = ARRAY_SIZE (gConfigurationDescriptor);\n}\n"
    )
    return "".join(lines)


def render_inf(library: str, packages: list[str]) -> str:
    guid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"Mu-Silicium/cupid/{library}")).upper()
    return (
        "# SPDX-License-Identifier: BSD-2-Clause\n"
        "# Generated by cupid-port/generate_maps.py; do not edit by hand.\n\n"
        "[Defines]\n"
        "  INF_VERSION                    = 0x00010005\n"
        f"  BASE_NAME                      = {library}\n"
        f"  FILE_GUID                      = {guid}\n"
        "  MODULE_TYPE                    = BASE\n"
        "  VERSION_STRING                 = 1.0\n"
        f"  LIBRARY_CLASS                  = {library}\n\n"
        f"[Sources]\n  {library}.c\n\n"
        "[Packages]\n" + "".join(f"  {package}\n" for package in packages)
    )


def produce(source: bytes, conservative: bool) -> tuple[dict[str, str], dict]:
    digest = hashlib.sha256(source).hexdigest()
    if digest != SOURCE_SHA256:
        raise InvalidConfig("source SHA256 differs from the audited stock V14.0.11.0.TLCCNXM configuration")
    try:
        text = source.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InvalidConfig("stock configuration must be UTF-8") from exc
    config, original, parameters, excluded = parse_config(text)
    validate_ranges(original)
    regions, transformations = adapt_regions(config, original, conservative)
    interfaces = validate_interface(regions, parameters)
    outputs = {
        f"{PLATFORM}/MemoryMapLib/MemoryMapLib.c": render_memory(regions),
        f"{PLATFORM}/MemoryMapLib/MemoryMapLib.inf": render_inf("MemoryMapLib", ["ArmPkg/ArmPkg.dec", "MdePkg/MdePkg.dec", "SiliciumPkg/SiliciumPkg.dec"]),
        f"{PLATFORM}/ConfigurationMapLib/ConfigurationMapLib.c": render_configuration(parameters),
        f"{PLATFORM}/ConfigurationMapLib/ConfigurationMapLib.inf": render_inf("ConfigurationMapLib", ["MdePkg/MdePkg.dec", "QcomPkg/QcomPkg.dec"]),
    }
    static_bytes = sum(
        item["length"] for item in transformations
        if item["kind"] == "conservative_static_reservation"
    )
    report = {
        "schema_version": 1,
        "device": "Xiaomi 12 (cupid), SM8450",
        "source": {
            "configuration": SOURCE_REL, "configuration_sha256": digest,
            "firmware_version": "V14.0.11.0.TLCCNXM",
            "package": "fw_cupid_V14.0.11.0.TLCCNXM.zip",
            "package_sha256": "7e2cd5546afbc680a479d2fdb394a71af1210f32e5c9cfc5b71cd6b2073d0eb2",
            "image": "firmware-update/uefi.img",
            "image_sha256": "3760368e2201a8ae123772dfd8dffbfc284912507e734b24bd7ba3a9d155e845",
            "extraction_tool": "LongSoft/UEFITool UEFIExtract 0.42.0",
            "extraction_tool_archive_sha256": "b27f026854decfa1de02d633a6f13191a6c5d86ce2b5a4c8c57830dff38a534c",
            "extraction_tool_binary_sha256": "29de4a29de18e78cac94d99707ef77cb40c3de43e3b633edb9b498ef5f46538d",
        },
        "mu_interface_header_sha256": interfaces,
        "generator_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "source_region_count": len(original),
        "generated_region_count": len(regions),
        "numeric_configuration_count": len(parameters),
        "source_config_controls": config,
        "excluded_configuration_entries": excluded,
        "transformations": transformations,
        "conservative_static_reservations_enabled": conservative,
        "conditional_dynamic_memory_implemented": False,
        "maximum_extent_of_dynamic_ranges_reserved_statically_bytes": static_bytes,
        "additional_unusable_prefix_reserved_bytes": sum(
            item["length"] for item in transformations if item["kind"] == "reserve_unusable_ddr_prefix"
        ),
        "reserved_extent_explanation": "The dynamic ranges remain reserved at their exact stock addresses. Their total is a maximum physical extent, not a measured loss of installed RAM. This may intentionally leave usable RAM unavailable.",
        "range_validation": {
            "unknown_tokens": [], "overlaps": [], "uint64_ranges_valid": True,
            "page_alignment_bytes": PAGE_SIZE,
            "stock_benchmarks": {name: {"address": address, "length": length} for name, (address, length) in BENCHMARKS.items()},
        },
        "runtime_validated": False,
        "safe_to_boot_claimed": False,
        "limitations": [
            "No live-device RAM, reserved-memory, DTB or firmware-version cross-check has been performed.",
            "This is a static reservation policy, not Qualcomm conditional dynamic-memory behavior.",
            "Stock enum spellings are preserved except for the explicitly recorded AddDynamicMem adaptation.",
            "Cache attribute macro definitions and security-related numeric configuration values are not changed.",
            "The initial unusable DDR prefix gets a reserved resource HOB without an additional MMU mapping.",
            "The stock UEFI FD memory region size is not the firmware partition or image-file size.",
        ],
        "source_regions": [asdict(region) for region in original],
        "generated_regions": [asdict(region) for region in regions],
        "generated_files": {path: hashlib.sha256(data.encode("utf-8")).hexdigest() for path, data in outputs.items()},
    }
    outputs["cupid-port/map-provenance.json"] = json.dumps(report, indent=2, ensure_ascii=True) + "\n"
    return outputs, report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=ROOT / SOURCE_REL, help="Pinned stock uefiplat.cfg input.")
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--write", action="store_true", help="Write the four board library files and provenance report.")
    action.add_argument("--check", action="store_true", help="Check that committed outputs match reproducible generation.")
    parser.add_argument(
        "--conservative-static-reservations", action="store_true",
        help="Explicitly adapt AddDynamicMem to AddMem only for already-reserved memory; does not implement conditional behavior.",
    )
    args = parser.parse_args()
    try:
        outputs, report = produce(args.source.read_bytes(), args.conservative_static_reservations)
        if args.check:
            mismatches = [
                path for path, expected in outputs.items()
                if not (ROOT / path).is_file() or (ROOT / path).read_bytes() != expected.encode("utf-8")
            ]
            if mismatches:
                raise InvalidConfig("generated outputs differ: " + ", ".join(mismatches))
        elif args.write:
            for path, data in outputs.items():
                destination = ROOT / path
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_text(data, encoding="utf-8", newline="\n")
        action_name = "checked" if args.check else "wrote" if args.write else "validated"
        print(
            f"{action_name}: {report['generated_region_count']} memory regions, "
            f"{report['numeric_configuration_count']} numeric configuration entries; "
            "runtime map remains unvalidated"
        )
        return 0
    except (InvalidConfig, OSError) as exc:
        print(f"Map generation refused: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
