/** @file
  Read-only checks after launching an independent Cupid EFI application.

  Protocol and configuration-table presence do not prove that hardware works
  or that Windows can boot. This application never reads or writes a disk.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>

#include <Guid/Acpi.h>
#include <Guid/SmBios.h>

#include <Library/MemoryAllocationLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiLib.h>

#include <Protocol/BlockIo.h>
#include <Protocol/DevicePath.h>
#include <Protocol/GraphicsOutput.h>
#include <Protocol/SimpleFileSystem.h>
#include <Protocol/SimpleTextIn.h>
#include <Protocol/SimpleTextInEx.h>
#include <Protocol/UsbIo.h>

STATIC
VOID
PrintHandleCount (
  IN CONST CHAR16  *Name,
  IN EFI_GUID      *Protocol,
  IN BOOLEAN       RequireDevicePath
  )
{
  EFI_STATUS                Status;
  EFI_HANDLE                *Handles;
  EFI_DEVICE_PATH_PROTOCOL  *DevicePath;
  UINTN                     HandleCount;
  UINTN                     Count;
  UINTN                     Index;

  Handles     = NULL;
  HandleCount = 0;
  Count       = 0;
  Status      = gBS->LocateHandleBuffer (ByProtocol, Protocol, NULL, &HandleCount, &Handles);
  if (Status == EFI_NOT_FOUND) {
    Print (L"MISSING %s: 0 handles\r\n", Name);
    return;
  }

  if (EFI_ERROR (Status)) {
    Print (L"ERROR %s: %r\r\n", Name, Status);
    return;
  }

  for (Index = 0; Index < HandleCount; Index++) {
    if (RequireDevicePath) {
      // ConSplitter's virtual input handles have no device path.
      DevicePath = NULL;
      Status     = gBS->HandleProtocol (Handles[Index], &gEfiDevicePathProtocolGuid, (VOID **)&DevicePath);
      if (EFI_ERROR (Status) || (DevicePath == NULL)) {
        continue;
      }
    }

    Count++;
  }

  FreePool (Handles);
  Print (L"%s %s: %u handles\r\n", (Count > 0) ? L"PRESENT" : L"MISSING", Name, Count);
}

STATIC
VOID
PrintGraphics (VOID)
{
  EFI_STATUS                    Status;
  EFI_GRAPHICS_OUTPUT_PROTOCOL  *Gop;

  Gop    = NULL;
  Status = gBS->HandleProtocol (gST->ConsoleOutHandle, &gEfiGraphicsOutputProtocolGuid, (VOID **)&Gop);
  if (EFI_ERROR (Status)) {
    Status = gBS->LocateProtocol (&gEfiGraphicsOutputProtocolGuid, NULL, (VOID **)&Gop);
  }

  if (EFI_ERROR (Status) || (Gop == NULL) || (Gop->Mode == NULL) ||
      (Gop->Mode->Info == NULL) ||
      (Gop->Mode->SizeOfInfo < sizeof (EFI_GRAPHICS_OUTPUT_MODE_INFORMATION)))
  {
    Print (L"MISSING usable GOP mode\r\n");
    return;
  }

  Print (L"PRESENT GOP: %ux%u, stride %u pixels\r\n",
    Gop->Mode->Info->HorizontalResolution,
    Gop->Mode->Info->VerticalResolution,
    Gop->Mode->Info->PixelsPerScanLine);
  Print (L"  framebuffer 0x%Lx, bytes 0x%Lx, format %u\r\n",
    Gop->Mode->FrameBufferBase, (UINT64)Gop->Mode->FrameBufferSize,
    Gop->Mode->Info->PixelFormat);
}

STATIC
EFI_STATUS
PrintMemoryMap (VOID)
{
  EFI_STATUS             Status;
  EFI_MEMORY_DESCRIPTOR  *Map;
  EFI_MEMORY_DESCRIPTOR  *Descriptor;
  UINTN                  MapSize;
  UINTN                  Capacity;
  UINTN                  MapKey;
  UINTN                  DescriptorSize;
  UINT32                 DescriptorVersion;
  UINTN                  Attempt;
  UINTN                  Offset;
  UINT64                 TotalPages;
  UINT64                 ConventionalPages;
  UINT64                 RuntimePages;

  Map               = NULL;
  MapSize           = 0;
  DescriptorSize    = 0;
  DescriptorVersion = 0;
  Status            = gBS->GetMemoryMap (&MapSize, NULL, &MapKey, &DescriptorSize, &DescriptorVersion);
  if (Status != EFI_BUFFER_TOO_SMALL) {
    return EFI_ERROR (Status) ? Status : EFI_COMPROMISED_DATA;
  }

  // Each pool allocation can enlarge the map. Retry with descriptor slack,
  // preserving the returned required size and releasing the old allocation.
  for (Attempt = 0; Attempt < 5; Attempt++) {
    if ((DescriptorSize < sizeof (EFI_MEMORY_DESCRIPTOR)) ||
        (DescriptorSize > MAX_UINTN / 8) ||
        (MapSize > MAX_UINTN - DescriptorSize * 8))
    {
      return EFI_COMPROMISED_DATA;
    }

    Capacity = MapSize + DescriptorSize * 8;
    Map      = AllocatePool (Capacity);
    if (Map == NULL) {
      return EFI_OUT_OF_RESOURCES;
    }

    MapSize = Capacity;
    Status  = gBS->GetMemoryMap (&MapSize, Map, &MapKey, &DescriptorSize, &DescriptorVersion);
    if (Status != EFI_BUFFER_TOO_SMALL) {
      break;
    }

    FreePool (Map);
    Map = NULL;
  }

  if (EFI_ERROR (Status)) {
    if (Map != NULL) {
      FreePool (Map);
    }

    return Status;
  }

  if ((DescriptorSize < sizeof (EFI_MEMORY_DESCRIPTOR)) ||
      (MapSize > Capacity) || (MapSize == 0) || (MapSize % DescriptorSize != 0))
  {
    FreePool (Map);
    return EFI_COMPROMISED_DATA;
  }

  TotalPages        = 0;
  ConventionalPages = 0;
  RuntimePages      = 0;
  for (Offset = 0; Offset < MapSize; Offset += DescriptorSize) {
    Descriptor = (EFI_MEMORY_DESCRIPTOR *)((UINT8 *)Map + Offset);
    if (Descriptor->NumberOfPages > MAX_UINT64 - TotalPages) {
      FreePool (Map);
      return EFI_COMPROMISED_DATA;
    }

    TotalPages += Descriptor->NumberOfPages;
    if (Descriptor->Type == EfiConventionalMemory) {
      ConventionalPages += Descriptor->NumberOfPages;
    }

    if ((Descriptor->Attribute & EFI_MEMORY_RUNTIME) != 0) {
      RuntimePages += Descriptor->NumberOfPages;
    }
  }

  // Divide page counts directly: no potentially overflowing byte conversion.
  Print (L"PASS memory map: %u descriptors, size %u, version %u\r\n",
    MapSize / DescriptorSize, DescriptorSize, DescriptorVersion);
  Print (L"  mapped %Lu MiB, conventional %Lu MiB, runtime %Lu MiB\r\n",
    TotalPages / 256, ConventionalPages / 256, RuntimePages / 256);
  FreePool (Map);
  return EFI_SUCCESS;
}

STATIC
VOID
PrintTablePresence (IN CONST CHAR16 *Name, IN EFI_GUID *Guid)
{
  EFI_STATUS  Status;
  VOID        *Table;

  Table  = NULL;
  Status = EfiGetSystemConfigurationTable (Guid, &Table);
  Print (L"%s %s table\r\n", (!EFI_ERROR (Status) && (Table != NULL)) ? L"PRESENT" : L"MISSING", Name);
}

EFI_STATUS
EFIAPI
UefiMain (IN EFI_HANDLE ImageHandle, IN EFI_SYSTEM_TABLE *SystemTable)
{
  EFI_STATUS  Status;

  (VOID)ImageHandle;
  (VOID)SystemTable;

  Print (L"\r\nCupid ARM64 EFI application diagnostics\r\n");
  Print (L"PASS: independent EFI application entered\r\n");
  PrintGraphics ();
  Status = PrintMemoryMap ();
  if (EFI_ERROR (Status)) {
    Print (L"ERROR memory map: %r\r\n", Status);
  }

  PrintHandleCount (L"physical text input", &gEfiSimpleTextInProtocolGuid, TRUE);
  PrintHandleCount (L"physical extended input", &gEfiSimpleTextInputExProtocolGuid, TRUE);
  PrintHandleCount (L"Block I/O", &gEfiBlockIoProtocolGuid, FALSE);
  PrintHandleCount (L"file systems", &gEfiSimpleFileSystemProtocolGuid, FALSE);
  PrintHandleCount (L"USB I/O", &gEfiUsbIoProtocolGuid, FALSE);
  PrintTablePresence (L"ACPI 2.0+", &gEfiAcpi20TableGuid);
  PrintTablePresence (L"ACPI 1.0", &gEfiAcpi10TableGuid);
  PrintTablePresence (L"SMBIOS 2.x", &gEfiSmbiosTableGuid);
  PrintTablePresence (L"SMBIOS 3.x", &gEfiSmbios3TableGuid);
  Print (L"Diagnostics complete; presence does not validate hardware.\r\n");
  Print (L"EFI launch success does not establish Windows readiness.\r\n");
  return EFI_SUCCESS;
}
