/*
 * The woa64 firmware's DSDT for the Pixel 8a (akita, Tensor G3 "zuma").
 *
 * The nine processors (ACPI0007, _UID = the MADT's ACPI processor UID), and the SoC blocks Windows drivers will need,
 * with their registers and interrupts from akita's Android device tree (GSIV = the tree's SPI + 32). The devices carry
 * project-private IDs (AKWP....): their Windows drivers are AkiWP's own, so no inbox driver binds to them by accident.
 *
 * Copyright (c) 2026, AkIOS contributors.
 * SPDX-License-Identifier: BSD-2-Clause-Patent
 */
DefinitionBlock ("DSDT.aml", "DSDT", 2, "AKIOS ", "AKITAWOA", 0x00000002)
{
    Scope (\_SB)
    {
        // cores 0-3: Cortex-A510, 4-7: Cortex-A715, 8: Cortex-X3 (MPIDR Aff1 = the UID)
        Device (CPU0) { Name (_HID, "ACPI0007") Name (_UID, 0) }
        Device (CPU1) { Name (_HID, "ACPI0007") Name (_UID, 1) }
        Device (CPU2) { Name (_HID, "ACPI0007") Name (_UID, 2) }
        Device (CPU3) { Name (_HID, "ACPI0007") Name (_UID, 3) }
        Device (CPU4) { Name (_HID, "ACPI0007") Name (_UID, 4) }
        Device (CPU5) { Name (_HID, "ACPI0007") Name (_UID, 5) }
        Device (CPU6) { Name (_HID, "ACPI0007") Name (_UID, 6) }
        Device (CPU7) { Name (_HID, "ACPI0007") Name (_UID, 7) }
        Device (CPU8) { Name (_HID, "ACPI0007") Name (_UID, 8) }

        // UFS host (samsung,exynos-ufs, ufs@13200000): HCI, vendor HCI, UniPro, UFS-P (protector), PHY, CPort
        Device (UFS0)
        {
            // Woa64Ufs.sys (woa64/akita/Woa64Ufs): our Storport miniport for this Exynos host. No storufs IDs
            // (QCOM24A5, CC_010901, _CLS 01/09/01): storufs needed the monitor to emulate the host (UFS_EMULATE)
            // and lost completion interrupts on it (boots r6-r8)
            Name (_HID, "AKWP0001")
            Name (_UID, 0)
            Name (_CCA, 0)                      // not cache-coherent
            Name (_CRS, ResourceTemplate ()
            {
                // one range, as on Qualcomm (storufs' QCOM24A5 path reaches the PHY at HCI + 0x3000): UFSHCI,
                // vendor HCI, UniPro, CPort. The Exynos PHY and FMP stay the firmware's (set up before ExitBootServices)
                Memory32Fixed (ReadWrite, 0x13200000, 0x00010000)
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive) { 498 }
            })
        }

        // USB device/dual-role controller (Synopsys DWC_usb31 1.10a, dwc3@11210000) and its link + eUSB2 PHY
        Device (USB0)
        {
            Name (_HID, "INT3445")              // Windows' generic DWC3 device-mode ID: ufxsynopsys.sys (USB function)
            Name (_CID, "AKWP0002")
            Name (_UID, 0)
            Name (_STA, 0)                      // off: the firmware keeps the port (its serial link under the OS)
            Name (_CCA, 0)
            Name (_CRS, ResourceTemplate ()
            {
                Memory32Fixed (ReadWrite, 0x11210000, 0x00010000)
                Memory32Fixed (ReadWrite, 0x11100000, 0x00020000)
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive) { 434 }
            })
        }

        // display: DECON0 (drmdecon@19470000, main registers) and the DSI host (drmdsim@19440000); the firmware's
        // framebuffer (GOP, A8R8G8B8 1080 x 2400, scanned out by DECON0 from DRAM) is drawn by Woa64Display
        Device (DSP0)
        {
            Name (_HID, "AKWP0003")
            Name (_UID, 0)
            Name (_CRS, ResourceTemplate ()
            {
                Memory32Fixed (ReadWrite, 0x19470000, 0x00006000)
                Memory32Fixed (ReadWrite, 0x19440000, 0x00000300)
                Memory32Fixed (ReadWrite, 0xFAC00000, 0x00A00000)                     // framebuffer (Display Reserved)
                // DECON0 frame start/done (SPI 275/274) are left out until a driver services them: Woa64Display only
                // copies into the framebuffer, and an unclaimed level interrupt would storm
            })
        }

        // touch screen: Goodix GT9895 on the SPI controller spi@111D0000 (USI2 of HSI0), run by Woa64Touch (polled:
        // its interrupt line gpn0-0 is read as a pin). In this order: the SPI controller, CMU_HSI0 from its muxes,
        // sysreg_hsi0, the gpn0 bank (interrupt line), the pinctrl@10C40000 banks (gpp21-2, reset), ACPM's mailbox and
        // SRAM (the chip's supplies are PMIC regulators, switched through Google's power firmware)
        Device (TCH0)
        {
            Name (_HID, "AKWP0004")
            Name (_UID, 0)
            Name (_CRS, ResourceTemplate ()
            {
                Memory32Fixed (ReadWrite, 0x111D0000, 0x00000100)
                Memory32Fixed (ReadWrite, 0x11001000, 0x00002000)
                Memory32Fixed (ReadWrite, 0x11021000, 0x00001000)
                Memory32Fixed (ReadWrite, 0x15060000, 0x00001000)
                Memory32Fixed (ReadWrite, 0x10C40000, 0x00001000)
                Memory32Fixed (ReadWrite, 0x15110000, 0x00001000)
                Memory32Fixed (ReadWrite, 0x15700000, 0x00058000)
            })
        }

        // keys: power (gpa4-0), volume down (gpa4-1), volume up (gpa6-2) of the always-on pin controller
        // pinctrl@154D0000, active low; Woa64Buttons reads them (polled, read-only)
        Device (BTN0)
        {
            Name (_HID, "AKWP0005")
            Name (_UID, 0)
            Name (_CRS, ResourceTemplate ()
            {
                Memory32Fixed (ReadWrite, 0x154D0000, 0x00001000)
            })
        }

        // battery: the MAX77759 fuel gauge (i2c address 0x36) and charger (0x69) on hsi2c@10CB0000 (USI, 400 kHz, left
        // configured by the bootloader); Woa64Battery reads both over that controller (polled, read-only on the chips)
        Device (BAT0)
        {
            Name (_HID, "AKWP0006")
            Name (_UID, 0)
            Name (_CRS, ResourceTemplate ()
            {
                Memory32Fixed (ReadWrite, 0x10CB0000, 0x00001000)
            })
        }

        // thermal guard: the SoC's TMU sensors, read through ACPM (APM mailbox 0x15110000, SRAM 0x15700000). No _CRS:
        // TCH0 owns those ranges (Woa64Touch uses ACPM's PMIC channel); Woa64Thermal maps them itself, channel 9 only
        Device (THM0)
        {
            Name (_HID, "AKWP0007")
            Name (_UID, 0)
        }

        // GPU (Woa64Gpu): Mali-G715. The driver maps G3D's registers itself once it saw the power domains on; the
        // _CRS has only the JOB interrupt (mali@1F000000's "JOB", SPI 347: a kept GPU's jobs wake on it; the MMU and
        // GPU interrupts, 380 and 378, are not taken)
        Device (GPU0)
        {
            Name (_HID, "AKWP0008")
            Name (_UID, 0)
            Name (_CRS, ResourceTemplate ()
            {
                Interrupt (ResourceConsumer, Level, ActiveHigh, Exclusive) { 379 }
            })
        }

        // Wi-Fi stage 1 (Woa64Wifi): BCM4383 on PCIe channel 1, the driver owns the link (no root complex for pci.sys)
        Device (WLN0)
        {
            Name (_HID, "AKWP0009")
            Name (_UID, 0)
        }

        // cellular modem stage A (Woa64Modem): Exynos 5300 on PCIe channel 0 + shared RAM outside Windows' memory map;
        // the driver owns the link and maps everything itself (polled, no _CRS yet)
        Device (MDM0)
        {
            Name (_HID, "AKWP000A")
            Name (_UID, 0)
        }
    }
}
