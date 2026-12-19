##
#  akitawoa64Pkg: the Windows on ARM64 (woa64) build of the Pixel 8a firmware. Same phone and SoC as akitaPkg (whose drivers
#  and libraries it references), plus the Woa64* drivers Windows needs. iOS builds use akitaPkg and never see these.
#  Copyright (c) 2011 - 2022, ARM Limited. All rights reserved.
#  Copyright (c) 2014, Linaro Limited. All rights reserved.
#  Copyright (c) 2015 - 2020, Intel Corporation. All rights reserved.
#  Copyright (c) 2018, Bingxing Wang. All rights reserved.
#  Copyright (c) Microsoft Corporation.
#  Copyright (c) 2026, AkIOS contributors.
#
#  SPDX-License-Identifier: BSD-2-Clause-Patent
##

################################################################################
#
# Defines Section - statements that will be processed to create a Makefile.
#
################################################################################
[Defines]
  PLATFORM_NAME                  = akitawoa64
  PLATFORM_GUID                  = D69CBF8F-10AA-4971-A694-D77933116CEE
  PLATFORM_VERSION               = 0.1
  DSC_SPECIFICATION              = 0x00010005
  OUTPUT_DIRECTORY               = Build/akitawoa64Pkg
  SUPPORTED_ARCHITECTURES        = AARCH64
  BUILD_TARGETS                  = RELEASE|DEBUG
  SKUID_IDENTIFIER               = DEFAULT
  FLASH_DEFINITION               = akitawoa64Pkg/akitawoa64.fdf
  USE_CUSTOM_DISPLAY_DRIVER      = 0

  #
  # woa64 build switches (TRUE/FALSE)
  #   WOA64_USB_LOG: the firmware log over USB (a CDC-ACM serial port; phase A: until ExitBootServices)
  #
  DEFINE WOA64_USB_LOG           = TRUE
  #   WOA64_USB_OS: that port stays up under the OS and carries the OS's bytes too (needs WOA64_EL2MON, and the
  #   DSDT's USB0 device off, so that the OS leaves the controller alone)
  DEFINE WOA64_USB_OS            = TRUE
  #   WOA64_RTC_BASE: the firmware clock's date at counter 0, Unix seconds (Woa64RtcLib); 1472731200 = 2016-09-01
  #   12:00:00 UTC, inside the 14901 build's development certificate (2015-10-28 to 2017-01-28)
  DEFINE WOA64_RTC_BASE          = 1472731200
  #   WOA64_RTC_PMIC: the clock starts from the phone's own real-time clock (the main PMIC's, read once at start);
  #   WOA64_RTC_BASE is then only what is used when that clock cannot be read
  DEFINE WOA64_RTC_PMIC          = TRUE
  #   WOA64_POSTMORTEM: bring-up post-mortem image: dump RAM to Data at ReadyToBoot (overwrites it), log ntoskrnl's
  #   KiBugCheckData, reset; boots no OS. FALSE for the normal image (tools: build it as a separate image)
  DEFINE WOA64_POSTMORTEM        = FALSE
  #   WOA64_RESET_TO_FASTBOOT: bring-up: set the reboot mode to "bootloader" before ExitBootServices, so a
  #   reset after the hand-off stops in fastboot with RAM intact (for the post-mortem image)
  DEFINE WOA64_RESET_TO_FASTBOOT = TRUE
  DEFINE WOA64_EL2MON              = TRUE


!include ZumaPkg/ZumaPkg.dsc.inc

[PcdsFixedAtBuild]
  #
  # DDR Memory
  #
  gArmTokenSpaceGuid.PcdSystemMemoryBase|0x80000000

  #
  # UEFI Stack
  #
  gArmPlatformTokenSpaceGuid.PcdCPUCoresStackBase|0xC4400000
  gArmPlatformTokenSpaceGuid.PcdCPUCorePrimaryStackSize|0x40000

  #
  # SMBIOS
  #
  gSiliciumPkgTokenSpaceGuid.PcdSmbiosSystemManufacturer|"Google"
  gSiliciumPkgTokenSpaceGuid.PcdSmbiosSystemModel|"Pixel 8a"
  gSiliciumPkgTokenSpaceGuid.PcdSmbiosSystemRetailModel|"akita"
  gSiliciumPkgTokenSpaceGuid.PcdSmbiosSystemRetailSku|"Pixel_8a_akita"
  gSiliciumPkgTokenSpaceGuid.PcdSmbiosSystemBoardModel|"Pixel 8a"

  #
  # Simple Frame Buffer
  #
  gSiliciumPkgTokenSpaceGuid.PcdFrameBufferWidth|1080
  gSiliciumPkgTokenSpaceGuid.PcdFrameBufferHeight|2400
  gSiliciumPkgTokenSpaceGuid.PcdFrameBufferColorDepth|32

[PcdsFixedAtBuild]
  gAkitawoa64PkgTokenSpaceGuid.PcdWoa64RtcBase|$(WOA64_RTC_BASE)

[PcdsFeatureFlag]
  gAkitawoa64PkgTokenSpaceGuid.PcdWoa64RtcPmic|$(WOA64_RTC_PMIC)
  gAkitawoa64PkgTokenSpaceGuid.PcdWoa64UsbUnderOs|$(WOA64_USB_OS)


[LibraryClasses]
  #
  # Memory Libraries
  #
  MemoryMapLib|akitawoa64Pkg/Library/Woa64MemoryMapLib/Woa64MemoryMapLib.inf
  # SEC: zuma's platform setup plus ABL's device tree /chosen values (x0 at entry) -> HOB (Woa64Chosen.h)
  PlatformSecLib|akitawoa64Pkg/Library/Woa64PlatformSecLib/Woa64PlatformSecLib.inf
  PlatformPeiLib|akitawoa64Pkg/Library/Woa64PlatformPeiLib/Woa64PlatformPeiLib.inf
  # debug text to pstore only, never onto the panel (keeps the logo through ExitBootServices)
  SerialPortLib|akitawoa64Pkg/Library/Woa64PstoreSerialPortLib/Woa64PstoreSerialPortLib.inf
  # the clock: the PMIC's real-time clock read at start (or WOA64_RTC_BASE) plus the arch counter, in place of
  # SiliciumPkg's null library
  RealTimeClockLib|akitawoa64Pkg/Library/Woa64RtcLib/Woa64RtcLib.inf

  #
  # Storage Libraries (EDK2's SCSI bus and disk drivers, over the UFS pass-through)
  #
  UefiScsiLib|MdePkg/Library/UefiScsiLib/UefiScsiLib.inf

[Components]
  #
  # ACPI Tables
  #
  #akita/AcpiTables.inf

  #
  # Storage
  #
  akitawoa64Pkg/Drivers/Woa64UfsDxe/Woa64UfsDxe.inf   # ZumaUfsDxe with the Windows partitions writable
  akitaPkg/Drivers/AkitaSlotDxe/AkitaSlotDxe.inf
  # Windows on ARM64 (woa64) drivers (akitawoa64Pkg only)
  akitawoa64Pkg/Drivers/Woa64ConsoleDxe/Woa64ConsoleDxe.inf
  akitawoa64Pkg/Drivers/Woa64WatchdogDxe/Woa64WatchdogDxe.inf
  akitawoa64Pkg/Drivers/Woa64RngDxe/Woa64RngDxe.inf
  akitawoa64Pkg/Drivers/Woa64ChosenDxe/Woa64ChosenDxe.inf   # W64C: ABL /chosen values for Windows drivers
  # bring-up tool (not in the firmware volume): the ACPI tables as installed, run from the ESP
  ShellPkg/Application/AcpiViewApp/AcpiViewApp.inf {
    <LibraryClasses>
      AcpiViewCommandLib|ShellPkg/Library/UefiShellAcpiViewCommandLib/UefiShellAcpiViewCommandLib.inf
      ShellLib|ShellPkg/Library/UefiShellLib/UefiShellLib.inf
      ShellCommandLib|ShellPkg/Library/UefiShellCommandLib/UefiShellCommandLib.inf
      HandleParsingLib|ShellPkg/Library/UefiHandleParsingLib/UefiHandleParsingLib.inf
      FileHandleLib|MdePkg/Library/UefiFileHandleLib/UefiFileHandleLib.inf
      SortLib|MdeModulePkg/Library/UefiSortLib/UefiSortLib.inf
      OrderedCollectionLib|MdePkg/Library/BaseOrderedCollectionRedBlackTreeLib/BaseOrderedCollectionRedBlackTreeLib.inf
      BcfgCommandLib|ShellPkg/Library/UefiShellBcfgCommandLib/UefiShellBcfgCommandLib.inf
  }
!if $(WOA64_USB_LOG) == TRUE
  akitawoa64Pkg/Drivers/Woa64UsbSerialDxe/Woa64UsbSerialDxe.inf
!endif
!if $(WOA64_POSTMORTEM) == TRUE
  akitawoa64Pkg/Drivers/Woa64PostMortemDxe/Woa64PostMortemDxe.inf
!endif
!if $(WOA64_RESET_TO_FASTBOOT) == TRUE
  akitawoa64Pkg/Drivers/Woa64RebootModeDxe/Woa64RebootModeDxe.inf
!endif
!if $(WOA64_EL2MON) == TRUE
  akitawoa64Pkg/Drivers/Woa64El2MonitorDxe/Woa64El2MonitorDxe.inf
!endif
  # an EFI serial port over the serial library (the pstore log): applications' serial output lands there too
  MdeModulePkg/Universal/SerialDxe/SerialDxe.inf
  MdeModulePkg/Bus/Scsi/ScsiBusDxe/ScsiBusDxe.inf
  MdeModulePkg/Bus/Scsi/ScsiDiskDxe/ScsiDiskDxe.inf

