/*
 * Host checks for the actual Cupid EFI diagnostics application.
 *
 * Uses the checked-in EDK2 types and headers, with boot-service/library mocks.
 * Only the services used for inspection are populated; an unexpected service
 * call fails immediately instead of touching any device or persistent state.
 *
 * SPDX-License-Identifier: BSD-2-Clause-Patent
 */

#include <assert.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#undef NULL
#include "../../Platforms/Xiaomi/cupidPkg/Application/CupidDiagnostics/CupidDiagnostics.c"

EFI_BOOT_SERVICES  *gBS;
EFI_SYSTEM_TABLE   *gST;

EFI_GUID gEfiAcpi20TableGuid = { .Data1 = 1 };
EFI_GUID gEfiAcpi10TableGuid = { .Data1 = 2 };
EFI_GUID gEfiSmbiosTableGuid = { .Data1 = 3 };
EFI_GUID gEfiSmbios3TableGuid = { .Data1 = 4 };
EFI_GUID gEfiSimpleTextInProtocolGuid = { .Data1 = 5 };
EFI_GUID gEfiSimpleTextInputExProtocolGuid = { .Data1 = 6 };
EFI_GUID gEfiBlockIoProtocolGuid = { .Data1 = 7 };
EFI_GUID gEfiSimpleFileSystemProtocolGuid = { .Data1 = 8 };
EFI_GUID gEfiUsbIoProtocolGuid = { .Data1 = 9 };
EFI_GUID gEfiGraphicsOutputProtocolGuid = { .Data1 = 10 };
EFI_GUID gEfiDevicePathProtocolGuid = { .Data1 = 11 };

enum MAP_CASE {
  MAP_VALID, MAP_INITIAL_ERROR, MAP_INITIAL_UNEXPECTED_SUCCESS,
  MAP_SMALL_INITIAL_DESCRIPTOR, MAP_DESCRIPTOR_OVERFLOW, MAP_CAPACITY_OVERFLOW,
  MAP_GROW_ONCE, MAP_NEVER_STABLE, MAP_FINAL_ERROR, MAP_SMALL_FINAL_DESCRIPTOR,
  MAP_FINAL_TOO_LARGE, MAP_FINAL_EMPTY, MAP_FINAL_PARTIAL_DESCRIPTOR,
  MAP_PAGE_OVERFLOW, MAP_HUGE_PAGE_COUNT
};

static EFI_BOOT_SERVICES mBootServices;
static EFI_SYSTEM_TABLE mSystemTable;
static enum MAP_CASE mMapCase;
static unsigned mMapCalls, mAllocations, mFrees, mOutstanding, mFailAllocation;
static UINTN mLastAllocationSize, mReportedInputCount, mReportedExtendedCount;
static UINTN mReportedDescriptorCount, mReportedDescriptorSize;
static UINT64 mReportedMappedMiB, mReportedConventionalMiB, mReportedRuntimeMiB;
static unsigned mMissingHandles, mMissingTables, mGopMissing, mEntryPrinted;
static BOOLEAN mExposeInput;
static EFI_DEVICE_PATH_PROTOCOL mDevicePath;

static int
WideEquals (const CHAR16 *Wide, const char *Ascii)
{
  while (*Ascii != '\0' && *Wide == (unsigned char)*Ascii) {
    Wide++;
    Ascii++;
  }
  return *Wide == 0 && *Ascii == '\0';
}

UINTN EFIAPI
Print (IN CONST CHAR16 *Format, ...)
{
  va_list Args;
  const CHAR16 *Name;

  va_start (Args, Format);
  if (WideEquals (Format, "%s %s: %u handles\r\n")) {
    const CHAR16 *State = va_arg (Args, const CHAR16 *);
    Name = va_arg (Args, const CHAR16 *);
    UINTN Count = va_arg (Args, UINTN);
    assert (WideEquals (State, Count ? "PRESENT" : "MISSING"));
    if (WideEquals (Name, "physical text input")) {
      mReportedInputCount = Count;
    } else if (WideEquals (Name, "physical extended input")) {
      mReportedExtendedCount = Count;
    }
  } else if (WideEquals (Format, "MISSING %s: 0 handles\r\n")) {
    mMissingHandles++;
  } else if (WideEquals (Format, "%s %s table\r\n")) {
    assert (WideEquals (va_arg (Args, const CHAR16 *), "MISSING"));
    mMissingTables++;
  } else if (WideEquals (Format, "MISSING usable GOP mode\r\n")) {
    mGopMissing++;
  } else if (WideEquals (Format, "PASS: independent EFI application entered\r\n")) {
    mEntryPrinted++;
  } else if (WideEquals (Format, "PASS memory map: %u descriptors, size %u, version %u\r\n")) {
    mReportedDescriptorCount = va_arg (Args, UINTN);
    mReportedDescriptorSize = va_arg (Args, UINTN);
    assert (va_arg (Args, unsigned int) == EFI_MEMORY_DESCRIPTOR_VERSION);
  } else if (WideEquals (Format, "  mapped %Lu MiB, conventional %Lu MiB, runtime %Lu MiB\r\n")) {
    mReportedMappedMiB = va_arg (Args, UINT64);
    mReportedConventionalMiB = va_arg (Args, UINT64);
    mReportedRuntimeMiB = va_arg (Args, UINT64);
  }
  va_end (Args);
  return 0;
}

VOID *EFIAPI
AllocatePool (IN UINTN Size)
{
  mAllocations++;
  if (mFailAllocation == mAllocations) {
    return NULL;
  }
  assert (Size > 0 && Size < 16384);
  VOID *Buffer = malloc ((size_t)Size);
  assert (Buffer != NULL);
  mLastAllocationSize = Size;
  mOutstanding++;
  return Buffer;
}

VOID EFIAPI
FreePool (IN VOID *Buffer)
{
  assert (Buffer != NULL && mOutstanding > 0);
  mFrees++;
  mOutstanding--;
  free (Buffer);
}

static EFI_STATUS EFIAPI
MockGetMemoryMap (UINTN *Size, EFI_MEMORY_DESCRIPTOR *Map, UINTN *Key,
                  UINTN *DescriptorSize, UINT32 *Version)
{
  const UINTN Stride = sizeof (EFI_MEMORY_DESCRIPTOR) + 8;
  UINTN Index;

  mMapCalls++;
  *Key = 1;
  *Version = EFI_MEMORY_DESCRIPTOR_VERSION;
  *DescriptorSize = Stride;
  if (Map == NULL) {
    assert (mMapCalls == 1 && *Size == 0);
    *Size = 3 * Stride;
    if (mMapCase == MAP_INITIAL_ERROR) {
      return EFI_DEVICE_ERROR;
    }
    if (mMapCase == MAP_INITIAL_UNEXPECTED_SUCCESS) {
      return EFI_SUCCESS;
    }
    if (mMapCase == MAP_SMALL_INITIAL_DESCRIPTOR) {
      *DescriptorSize = sizeof (EFI_MEMORY_DESCRIPTOR) - 1;
    } else if (mMapCase == MAP_DESCRIPTOR_OVERFLOW) {
      *DescriptorSize = MAX_UINTN / 8 + 1;
    } else if (mMapCase == MAP_CAPACITY_OVERFLOW) {
      *Size = MAX_UINTN - Stride;
    }
    return EFI_BUFFER_TOO_SMALL;
  }

  assert (*Size == mLastAllocationSize);
  if (mMapCase == MAP_NEVER_STABLE ||
      (mMapCase == MAP_GROW_ONCE && mMapCalls == 2)) {
    *Size += Stride;
    return EFI_BUFFER_TOO_SMALL;
  }
  if (mMapCase == MAP_FINAL_ERROR) {
    return EFI_DEVICE_ERROR;
  }
  if (mMapCase == MAP_SMALL_FINAL_DESCRIPTOR) {
    *DescriptorSize = sizeof (EFI_MEMORY_DESCRIPTOR) - 1;
  }
  if (mMapCase == MAP_FINAL_TOO_LARGE) {
    *Size += Stride;
    return EFI_SUCCESS;
  }
  if (mMapCase == MAP_FINAL_EMPTY) {
    *Size = 0;
    return EFI_SUCCESS;
  }

  memset (Map, 0, (size_t)*Size);
  for (Index = 0; Index < 3; Index++) {
    EFI_MEMORY_DESCRIPTOR *Entry = (VOID *)((UINT8 *)Map + Index * Stride);
    Entry->Type = Index == 0 ? EfiConventionalMemory : EfiReservedMemoryType;
    Entry->NumberOfPages = Index == 0 ? 512 : 256;
    Entry->Attribute = Index == 1 ? EFI_MEMORY_RUNTIME : 0;
    if (mMapCase == MAP_PAGE_OVERFLOW || mMapCase == MAP_HUGE_PAGE_COUNT) {
      Entry->NumberOfPages = Index == 0 ? MAX_UINT64 : 0;
    }
    if (mMapCase == MAP_PAGE_OVERFLOW && Index == 1) {
      Entry->NumberOfPages = 1;
    }
  }
  *Size = 3 * Stride;
  if (mMapCase == MAP_FINAL_PARTIAL_DESCRIPTOR) {
    (*Size)--;
  }
  return EFI_SUCCESS;
}

static EFI_STATUS EFIAPI
MockLocateHandleBuffer (EFI_LOCATE_SEARCH_TYPE SearchType, EFI_GUID *Protocol,
                        VOID *SearchKey, UINTN *Count, EFI_HANDLE **Handles)
{
  UINTN Index;
  assert (SearchType == ByProtocol && SearchKey == NULL);
  if (!mExposeInput || (Protocol != &gEfiSimpleTextInProtocolGuid &&
                        Protocol != &gEfiSimpleTextInputExProtocolGuid)) {
    return EFI_NOT_FOUND;
  }
  *Count = 4;
  *Handles = AllocatePool (*Count * sizeof **Handles);
  assert (*Handles != NULL);
  for (Index = 0; Index < *Count; Index++) {
    (*Handles)[Index] = (EFI_HANDLE)(uintptr_t)(Index + 1);
  }
  return EFI_SUCCESS;
}

static EFI_STATUS EFIAPI
MockHandleProtocol (EFI_HANDLE Handle, EFI_GUID *Protocol, VOID **Interface)
{
  *Interface = NULL;
  if (Protocol != &gEfiDevicePathProtocolGuid) {
    assert (Protocol == &gEfiGraphicsOutputProtocolGuid);
    return EFI_NOT_FOUND;
  }
  if (Handle == (EFI_HANDLE)(uintptr_t)1) {
    return EFI_NOT_FOUND; // ConSplitter-style virtual input.
  }
  if (Handle == (EFI_HANDLE)(uintptr_t)2) {
    return EFI_SUCCESS; // Invalid success with a NULL interface.
  }
  if (Handle == (EFI_HANDLE)(uintptr_t)3) {
    *Interface = &mDevicePath;
    return EFI_SUCCESS;
  }
  assert (Handle == (EFI_HANDLE)(uintptr_t)4);
  return EFI_DEVICE_ERROR;
}

static EFI_STATUS EFIAPI
MockLocateProtocol (EFI_GUID *Protocol, VOID *Registration, VOID **Interface)
{
  assert (Protocol == &gEfiGraphicsOutputProtocolGuid && Registration == NULL);
  *Interface = NULL;
  return EFI_NOT_FOUND;
}

EFI_STATUS EFIAPI
EfiGetSystemConfigurationTable (IN EFI_GUID *Guid, OUT VOID **Table)
{
  assert (Guid == &gEfiAcpi20TableGuid || Guid == &gEfiAcpi10TableGuid ||
          Guid == &gEfiSmbiosTableGuid || Guid == &gEfiSmbios3TableGuid);
  *Table = NULL;
  return EFI_NOT_FOUND;
}

static void
Reset (enum MAP_CASE MapCase)
{
  assert (mOutstanding == 0);
  memset (&mBootServices, 0, sizeof mBootServices);
  memset (&mSystemTable, 0, sizeof mSystemTable);
  mBootServices.GetMemoryMap = MockGetMemoryMap;
  mBootServices.LocateHandleBuffer = MockLocateHandleBuffer;
  mBootServices.HandleProtocol = MockHandleProtocol;
  mBootServices.LocateProtocol = MockLocateProtocol;
  gBS = &mBootServices;
  gST = &mSystemTable;
  mMapCase = MapCase;
  mMapCalls = mAllocations = mFrees = mFailAllocation = 0;
  mReportedInputCount = mReportedExtendedCount = 0;
  mReportedDescriptorCount = mReportedDescriptorSize = 0;
  mReportedMappedMiB = mReportedConventionalMiB = mReportedRuntimeMiB = 0;
  mMissingHandles = mMissingTables = mGopMissing = mEntryPrinted = 0;
  mExposeInput = FALSE;
}

static void
CheckMap (enum MAP_CASE MapCase, EFI_STATUS Expected)
{
  Reset (MapCase);
  assert (PrintMemoryMap () == Expected);
  assert (mOutstanding == 0 && mAllocations == mFrees);
}

int
main (void)
{
  CheckMap (MAP_VALID, EFI_SUCCESS);
  assert (mReportedDescriptorCount == 3);
  assert (mReportedDescriptorSize == sizeof (EFI_MEMORY_DESCRIPTOR) + 8);
  assert (mReportedMappedMiB == 4 && mReportedConventionalMiB == 2 && mReportedRuntimeMiB == 1);
  CheckMap (MAP_GROW_ONCE, EFI_SUCCESS);
  assert (mMapCalls == 3 && mAllocations == 2 && mFrees == 2);
  CheckMap (MAP_NEVER_STABLE, EFI_BUFFER_TOO_SMALL);
  assert (mMapCalls == 6 && mAllocations == 5 && mFrees == 5);
  CheckMap (MAP_INITIAL_ERROR, EFI_DEVICE_ERROR);
  CheckMap (MAP_INITIAL_UNEXPECTED_SUCCESS, EFI_COMPROMISED_DATA);
  CheckMap (MAP_SMALL_INITIAL_DESCRIPTOR, EFI_COMPROMISED_DATA);
  CheckMap (MAP_DESCRIPTOR_OVERFLOW, EFI_COMPROMISED_DATA);
  CheckMap (MAP_CAPACITY_OVERFLOW, EFI_COMPROMISED_DATA);
  CheckMap (MAP_FINAL_ERROR, EFI_DEVICE_ERROR);
  CheckMap (MAP_SMALL_FINAL_DESCRIPTOR, EFI_COMPROMISED_DATA);
  CheckMap (MAP_FINAL_TOO_LARGE, EFI_COMPROMISED_DATA);
  CheckMap (MAP_FINAL_EMPTY, EFI_COMPROMISED_DATA);
  CheckMap (MAP_FINAL_PARTIAL_DESCRIPTOR, EFI_COMPROMISED_DATA);
  CheckMap (MAP_PAGE_OVERFLOW, EFI_COMPROMISED_DATA);
  CheckMap (MAP_HUGE_PAGE_COUNT, EFI_SUCCESS);
  assert (mReportedMappedMiB == MAX_UINT64 / 256);

  Reset (MAP_VALID);
  mFailAllocation = 1;
  assert (PrintMemoryMap () == EFI_OUT_OF_RESOURCES);
  assert (mOutstanding == 0 && mMapCalls == 1 && mFrees == 0);

  Reset (MAP_VALID);
  assert (UefiMain (NULL, gST) == EFI_SUCCESS);
  assert (mEntryPrinted == 1 && mGopMissing == 1);
  assert (mMissingHandles == 5 && mMissingTables == 4);
  assert (mOutstanding == 0 && mAllocations == mFrees);

  Reset (MAP_VALID);
  mExposeInput = TRUE;
  assert (UefiMain (NULL, gST) == EFI_SUCCESS);
  assert (mReportedInputCount == 1 && mReportedExtendedCount == 1);
  assert (mMissingHandles == 3 && mMissingTables == 4);
  assert (mOutstanding == 0 && mAllocations == mFrees);

  puts ("PASS CupidDiagnostics host tests (18 scenarios; real app and EDK2 headers)");
  return 0;
}
