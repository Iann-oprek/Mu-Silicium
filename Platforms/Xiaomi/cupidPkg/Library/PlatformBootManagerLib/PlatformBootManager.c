/** @file
  Experimental Xiaomi 12 (cupid) firmware-menu bring-up policy.

  This instance uses the existing GOP and firmware-volume menu. Device input,
  UFS and USB operation still require validation on the physical device.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>

#include <Library/ArmLib.h>
#include <Library/DebugLib.h>
#include <Library/DxeServicesLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/MsBootOptionsLib.h>
#include <Library/PlatformBootManagerLib.h>
#include <Library/UefiBootManagerLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiLib.h>

#include <Guid/EventGroup.h>

#include <Protocol/DevicePath.h>
#include <Protocol/GraphicsOutput.h>
#include <Protocol/SimpleTextIn.h>
#include <Protocol/SimpleTextInEx.h>

#include <Configuration/BootDevices.h>

// Must match CupidDiagnostics.inf. The application is loaded through its FV
// device path so the normal UEFI image loading policy remains in effect.
STATIC CONST EFI_GUID mCupidDiagnosticsFile = {
  0x8d7f4fb7, 0xa3d6, 0x48b8, {0x8e, 0x96, 0x28, 0xdb, 0x39, 0xc6, 0x0b, 0xe3}
};

STATIC
VOID
RunDiagnostics (VOID)
{
  EFI_STATUS                Status;
  EFI_DEVICE_PATH_PROTOCOL *DevicePath;
  EFI_HANDLE                ImageHandle;

  DevicePath  = NULL;
  ImageHandle = NULL;
  Status = GetFileDevicePathFromAnyFv (&mCupidDiagnosticsFile, EFI_SECTION_PE32, 0, &DevicePath);
  if (EFI_ERROR (Status)) {
    Print (L"Cupid diagnostics: FV lookup failed: %r\r\n", Status);
    return;
  }

  Status = gBS->LoadImage (FALSE, gImageHandle, DevicePath, NULL, 0, &ImageHandle);
  FreePool (DevicePath);
  Print (L"Cupid diagnostics LoadImage: %r\r\n", Status);
  if (EFI_ERROR (Status)) {
    // LoadImage may return a handle for an image rejected by policy. Never
    // start such an image; release it if one was created.
    if (ImageHandle != NULL) {
      gBS->UnloadImage (ImageHandle);
    }
    return;
  }

  Status = gBS->StartImage (ImageHandle, NULL, NULL);
  Print (L"Cupid diagnostics returned: %r\r\n", Status);
}

STATIC
VOID
PrintBringUpStatus (VOID)
{
  DEBUG ((DEBUG_WARN, "cupid UEFI: experimental / input, UFS, USB unvalidated\n"));

  if (gST->ConOut != NULL) {
    Print (L"\r\ncupid UEFI bring-up\r\n");
    Print (L"experimental / input, UFS, USB unvalidated\r\n");
  }
}

STATIC
VOID
WaitForInspection (IN CONST CHAR16 *Reason)
{
  PrintBringUpStatus ();
  if (gST->ConOut != NULL) {
    Print (L"%s\r\nBring-up paused. Restart the device manually.\r\n", Reason);
  }

  // Wait for interrupts instead of polling or consuming a CPU with Stall().
  // Boot services and their timer interrupts remain available for inspection.
  for (;;) {
    ArmCallWFI ();
  }
}

STATIC
BOOLEAN
RegisterInputConsoles (IN EFI_GUID *InputProtocol)
{
  EFI_STATUS                Status;
  EFI_HANDLE               *Handles;
  UINTN                     HandleCount;
  UINTN                     Index;
  EFI_DEVICE_PATH_PROTOCOL *DevicePath;
  BOOLEAN                   Found;

  Handles     = NULL;
  HandleCount = 0;
  Found       = FALSE;
  Status      = gBS->LocateHandleBuffer (ByProtocol, InputProtocol, NULL, &HandleCount, &Handles);
  if (EFI_ERROR (Status)) {
    return FALSE;
  }

  for (Index = 0; Index < HandleCount; Index++) {
    // ConSplitter exposes virtual input even when no input device exists.
    // Only register actual controller handles that also carry a device path.
    Status = gBS->HandleProtocol (Handles[Index], &gEfiDevicePathProtocolGuid, (VOID **)&DevicePath);
    if (EFI_ERROR (Status) || (DevicePath == NULL)) {
      continue;
    }

    Status = EfiBootManagerUpdateConsoleVariable (ConIn, DevicePath, NULL);
    if (!EFI_ERROR (Status)) {
      Found = TRUE;
    } else {
      DEBUG ((DEBUG_WARN, "cupid UEFI: unable to register input console: %r\n", Status));
    }
  }

  FreePool (Handles);
  return Found;
}

VOID
EFIAPI
PlatformBootManagerBeforeConsole (VOID)
{
  EFI_STATUS Status;

  Status = EfiBootManagerUpdateConsoleVariable (ConOut, (EFI_DEVICE_PATH_PROTOCOL *)&DisplayDevicePath, NULL);
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_WARN, "cupid UEFI: unable to register GOP ConOut: %r\n", Status));
  }

  Status = EfiBootManagerUpdateConsoleVariable (ErrOut, (EFI_DEVICE_PATH_PROTOCOL *)&DisplayDevicePath, NULL);
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_WARN, "cupid UEFI: unable to register GOP ErrOut: %r\n", Status));
  }

  EfiEventGroupSignal (&gEfiEndOfDxeEventGroupGuid);
  EfiBootManagerDispatchDeferredImages ();
  // BdsDxe connects the default consoles after this callback returns.
}

VOID
EFIAPI
PlatformBootManagerAfterConsole (VOID)
{
  EFI_STATUS                   Status;
  EFI_BOOT_MANAGER_LOAD_OPTION Menu = {0};
  BOOLEAN                      HasInput;

  EfiBootManagerConnectAll ();
  HasInput  = RegisterInputConsoles (&gEfiSimpleTextInProtocolGuid);
  HasInput |= RegisterInputConsoles (&gEfiSimpleTextInputExProtocolGuid);
  Status    = EfiBootManagerConnectAllDefaultConsoles ();
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_WARN, "cupid UEFI: console connection is incomplete: %r\n", Status));
  }

  PrintBringUpStatus ();
  // This read-only application needs no input or external media. Its entry
  // and return test the EFI application path before a Windows loader is tried.
  if (gST->ConOut != NULL) {
    RunDiagnostics ();
  }
  if ((gST->ConOut == NULL) || (gST->ConIn == NULL) || !HasInput) {
    WaitForInspection (L"No usable input/output console has been established.");
  }

  // Build a transient load option for the application already in this FV.
  // No volume-up key, external disk, or default OS boot option is required.
  Status = MsBootOptionsLibGetBootManagerMenu (&Menu, NULL);
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "cupid UEFI: firmware menu is unavailable: %r\n", Status));
    WaitForInspection (L"The firmware-volume Boot Manager menu is unavailable.");
  }

  EfiBootManagerBoot (&Menu);
  DEBUG ((DEBUG_WARN, "cupid UEFI: firmware menu returned: %r\n", Menu.Status));
  EfiBootManagerFreeLoadOption (&Menu);
  WaitForInspection (L"The firmware menu returned. Device boot support is unvalidated.");
}

VOID
EFIAPI
PlatformBootManagerWaitCallback (IN UINT16 TimeoutRemain)
{
  (VOID)TimeoutRemain;
}

VOID
EFIAPI
PlatformBootManagerUnableToBoot (VOID)
{
  WaitForInspection (L"No bootable option is available for this bring-up build.");
}

VOID
EFIAPI
PlatformBootManagerBdsEntry (VOID)
{
  // The core-only bring-up requires no vendor or ACPI initialization here.
}

VOID
EFIAPI
PlatformBootManagerProcessBootCompletion (IN EFI_BOOT_MANAGER_LOAD_OPTION *BootOption)
{
  (VOID)BootOption;
}

VOID
EFIAPI
PlatformBootManagerPriorityBoot (IN UINT16 **BootNext)
{
  (VOID)BootNext;
}

VOID
EFIAPI
PlatformBootManagerDeadloop (VOID)
{
  WaitForInspection (L"Boot processing stopped in the experimental firmware.");
}

VOID
EFIAPI
PlatformBootManagerOnDemandConInConnect (VOID)
{
  EfiBootManagerConnectConsoleVariable (ConIn);
}
