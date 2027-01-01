"""Tests for Linux hardware & system characteristics collector (BIOS, CPU, RAM, Disks, GPU, Battery)."""

import json

from typer.testing import CliRunner

from sentinux.cli import app as cli_app
from sentinux.collectors.hardware import (
    classify_disk_type,
    collect_hardware_info,
    is_arm_arch,
    parse_arm_cpuinfo,
    parse_device_tree_info,
    parse_dmidecode_memory,
    parse_drm_gpu_devices,
    parse_lsblk_json,
    parse_lscpu,
    parse_meminfo,
    parse_vcgencmd_bootloader_version,
    parse_vcgencmd_temp,
)
from sentinux.executors.base import CommandResult
from tests.conftest import FakeExecutor

runner = CliRunner()


def test_parse_dmidecode_memory_extracts_sticks_and_skips_empty_slots():
    sample = """
Handle 0x0010, DMI type 17, 40 bytes
Memory Device
\tSize: 8192 MB
\tForm Factor: SODIMM
\tLocator: ChannelA-DIMM0
\tType: DDR4
\tSpeed: 2400 MT/s
\tManufacturer: Samsung
\tConfigured Memory Speed: 2400 MT/s

Handle 0x0011, DMI type 17, 40 bytes
Memory Device
\tSize: No Module Installed
\tLocator: ChannelB-DIMM0
\tType: Unknown
"""
    modules = parse_dmidecode_memory(sample)
    assert len(modules) == 1
    assert modules[0].locator == "ChannelA-DIMM0"
    assert modules[0].size_gb == 8.0
    assert modules[0].memory_type == "DDR4"
    assert modules[0].speed_mts == "2400 MT/s"
    assert modules[0].manufacturer == "Samsung"


def test_parse_lsblk_json_detects_nvme_luks_hdd_and_skips_empty():
    payload = {
        "blockdevices": [
            {"name": "loop0", "type": "loop", "size": 50000000, "tran": None, "rota": False},
            {"name": "sda", "type": "disk", "size": 0, "model": "SD/MMC", "tran": "usb", "rota": True},
            {
                "name": "nvme0n1",
                "type": "disk",
                "size": 512110190592,
                "model": "SAMSUNG MZVLQ512",
                "tran": "nvme",
                "rota": False,
                "children": [
                    {
                        "name": "nvme0n1p2",
                        "type": "part",
                        "fstype": "crypto_LUKS",
                        "children": [{"name": "cryptroot", "type": "crypt", "mountpoint": "/"}],
                    }
                ],
            },
            {
                "name": "sdb",
                "type": "disk",
                "size": 1000204886016,
                "model": "WDC WD10EZEX",
                "tran": "sata",
                "rota": True,
                "children": [{"name": "sdb1", "type": "part", "mountpoint": "/mnt/data"}],
            },
        ]
    }
    disks = parse_lsblk_json(json.dumps(payload))
    assert len(disks) == 2
    assert disks[0].name == "/dev/nvme0n1"
    assert disks[0].disk_type == "NVMe SSD"
    assert disks[0].encrypted_luks is True
    assert "/" in disks[0].mountpoints
    assert disks[1].disk_type == "HDD (disque mécanique)"
    assert disks[1].encrypted_luks is False
    assert classify_disk_type("sdc", "sata", False) == "SATA SSD"


def test_collect_hardware_info_full_mock():
    ex = FakeExecutor(
        files={
            "/etc/os-release": 'PRETTY_NAME="Ubuntu 24.04.5 LTS"\n',
            "/proc/uptime": "7325.4 1000.0\n",
            "/proc/loadavg": "0.42 0.38 0.31 1/500 1234\n",
            "/sys/firmware/efi": "",
            "/sys/class/tpm/tpm0/tpm_version_major": "2\n",
            "/proc/meminfo": "MemTotal:       16384000 kB\nMemAvailable:    8192000 kB\nSwapTotal:       2097152 kB\nSwapFree:        2097152 kB\n",
        },
        commands={
            "hostname; uname -r": CommandResult(
                "os", 0, "thinkpad\n6.8.0-50-generic\nx86_64\n2026-12-25 17:30:00 CET\nGNOME\nwayland\n", ""
            ),
            "sys_vendor": CommandResult(
                "dmi",
                0,
                "sys_vendor=LENOVO\nproduct_name=20KES5JL1D\nproduct_version=ThinkPad X280\n"
                "board_vendor=LENOVO\nboard_name=20KES5JL1D\nchassis_type=10\n"
                "bios_vendor=LENOVO\nbios_version=N20ET67W (1.52)\nbios_date=11/15/2023\n",
                "",
            ),
            "mokutil --sb-state": CommandResult("sb", 0, "SecureBoot enabled\n", ""),
            "LC_ALL=C lscpu": CommandResult(
                "lscpu",
                0,
                "Model name: Intel(R) Core(TM) i5-8350U CPU @ 1.70GHz\n"
                "Vendor ID: GenuineIntel\nCPU(s): 8\nCore(s) per socket: 4\nSocket(s): 1\n"
                "CPU max MHz: 3600.0000\nCPU min MHz: 400.0000\nVirtualization: VT-x\n"
                "L3 cache: 6 MiB\n",
                "",
            ),
            "scaling_cur_freq": CommandResult("freq", 0, "2400000\n", ""),
            "thermal_zone": CommandResult("temp", 0, "x86_pkg_temp=48500\n", ""),
            "dmidecode -t memory": CommandResult("dmi", 1, "", "permission denied"),
            "lsblk -J": CommandResult("lsblk", 0, '{"blockdevices":[]}', ""),
            "df -B1": CommandResult("df", 0, "Filesystem Type 1B-blocks Used Available Use% Mounted on\n", ""),
            "lspci": CommandResult("gpu", 0, "00:02.0 VGA compatible controller: Intel UHD Graphics 620\n", ""),
            "/sys/class/net": CommandResult("net", 0, "wlp2s0|wifi|up||192.168.1.20/24\n", ""),
            "/sys/class/power_supply": CommandResult("bat", 0, "BAT0|Discharging|82|40000|48000|215|LGC|01AV470\n", ""),
        },
    )
    hw = collect_hardware_info(ex)
    assert hw.vendor == "LENOVO"
    assert hw.product_version == "ThinkPad X280"
    assert hw.bios_version == "N20ET67W (1.52)"
    assert hw.bios_date == "11/15/2023"
    assert hw.boot_mode == "UEFI"
    assert hw.secure_boot == "Activé"
    assert hw.tpm_version == "TPM 2.0"
    assert hw.cpu_cores == 4
    assert hw.cpu_threads == 8
    assert hw.cpu_cur_mhz == 2400.0
    assert hw.cpu_max_mhz == 3600.0
    assert hw.cpu_temp_c == 48.5
    assert hw.ram_total_gb > 15.0
    assert hw.gpus == ["Intel UHD Graphics 620"]
    assert hw.network_interfaces[0].kind == "Wi-Fi"
    assert hw.batteries[0].capacity_percent == 82
    assert hw.batteries[0].health_percent == 83.3
    assert hw.batteries[0].cycle_count == 215
    assert parse_lscpu("CPU(s): 8")["cpu(s)"] == "8"
    assert parse_meminfo("MemTotal: 100 kB")["MemTotal"] == 100


def test_cli_sysinfo_runs_locally():
    res = runner.invoke(cli_app, ["sysinfo"])
    assert res.exit_code == 0
    assert "BIOS / UEFI" in res.stdout
    assert "RAM" in res.stdout


def test_arm_hardware_parsers_device_tree_vcgencmd_big_little_and_drm():
    assert is_arm_arch("aarch64") is True
    assert is_arm_arch("armv7l") is True
    assert is_arm_arch("x86_64") is False

    dt = parse_device_tree_info(
        "Raspberry Pi 5 Model B Rev 1.0\x00",
        "raspberrypi,5-model-b\x00brcm,bcm2712\x00",
    )
    assert dt["vendor"] == "Raspberry Pi"
    assert dt["model_name"] == "Raspberry Pi 5 Model B Rev 1.0"
    assert dt["board_name"] == "Broadcom BCM2712"
    assert dt["chassis_type"] == "SBC / Raspberry Pi"

    ver, date = parse_vcgencmd_bootloader_version(
        "2025/05/08 15:13:17\n"
        "version 69471177610574351c01025216f4552905b983b2 (release)\n"
        "timestamp 1746713597\n"
    )
    assert ver == "694711776105 (release)"
    assert date == "2025/05/08"

    ver3, date3 = parse_vcgencmd_bootloader_version(
        "Oct 17 2024 15:42:01\nCopyright (c) 2012 Broadcom\nversion abcdef1234567890 (clean) (release)\n"
    )
    assert ver3 == "abcdef123456 (clean) (release)"
    assert date3 == "Oct 17 2024"

    assert parse_vcgencmd_temp("temp=48.2'C\n") == 48.2
    assert parse_vcgencmd_temp("invalid") is None

    big_little = parse_lscpu("Model name: Cortex-A55\nModel name: Cortex-A76\nCPU(s): 8\n")
    assert big_little["model name"] == "Cortex-A55 + Cortex-A76"

    arm_ci = parse_arm_cpuinfo(
        "processor\t: 0\nprocessor\t: 1\nHardware\t: BCM2835\nModel\t\t: Raspberry Pi 4 Model B Rev 1.5\n"
    )
    assert arm_ci["processor_count"] == "2"
    assert arm_ci["model"] == "Raspberry Pi 4 Model B Rev 1.5"

    drm_out = (
        "---\nDRIVER=simple-framebuffer\nOF_COMPATIBLE_0=simple-framebuffer\n"
        "---\nDRIVER=v3d\nOF_COMPATIBLE_0=brcm,2712-v3d\n"
        "---\nDRIVER=panfrost\nOF_COMPATIBLE_0=arm,mali-g610\n"
    )
    gpus = parse_drm_gpu_devices(drm_out)
    assert gpus == ["Broadcom VideoCore VII (v3d)", "ARM Mali (panfrost)"]


def test_collect_hardware_info_raspberry_pi_5_arm64_trixie():
    ran_cmds: list[str] = []

    class CapturingFake(FakeExecutor):
        def run(self, command: str, *, timeout: int = 30, use_sudo: bool = False) -> CommandResult:
            ran_cmds.append(command)
            return super().run(command, timeout=timeout, use_sudo=use_sudo)

    lsblk_rpi = json.dumps(
        {
            "blockdevices": [
                {
                    "name": "mmcblk0",
                    "type": "disk",
                    "size": 63864569856,
                    "model": "SC64G",
                    "tran": "mmc",
                    "rota": False,
                    "children": [{"name": "mmcblk0p2", "type": "part", "mountpoint": "/"}],
                },
                {
                    "name": "nvme0n1",
                    "type": "disk",
                    "size": 256060514304,
                    "model": "Raspberry Pi SSD 256GB",
                    "tran": "nvme",
                    "rota": False,
                },
            ]
        }
    )

    ex = CapturingFake(
        files={
            "/etc/os-release": 'PRETTY_NAME="Debian GNU/Linux 13 (trixie)"\nID=debian\nVERSION_ID="13"\n',
            "/proc/uptime": "86400.0 100.0\n",
            "/proc/loadavg": "0.12 0.15 0.10 1/210 999\n",
            "/proc/meminfo": "MemTotal:        8192000 kB\nMemAvailable:    6144000 kB\nSwapTotal:        524288 kB\nSwapFree:         524288 kB\n",
        },
        commands={
            "hostname; uname -r": CommandResult(
                "os", 0, "rpi5\n6.12.20+rpt-rpi-2712\naarch64\n2027-01-01 19:50:00 CET\n\n\n", ""
            ),
            "sys_vendor": CommandResult("dmi", 0, "sys_vendor=\nproduct_name=\n", ""),
            "/proc/device-tree/model": CommandResult(
                "dt",
                0,
                "Raspberry Pi 5 Model B Rev 1.0\n---COMPAT---\nraspberrypi,5-model-b|brcm,bcm2712|\n",
                "",
            ),
            "command -v vcgencmd": CommandResult("which", 0, "/usr/bin/vcgencmd\n", ""),
            "vcgencmd bootloader_version": CommandResult(
                "vc",
                0,
                "2025/05/08 15:13:17\nversion 69471177610574351c01025216f4552905b983b2 (release)\n",
                "",
            ),
            "LC_ALL=C lscpu": CommandResult(
                "lscpu",
                0,
                "Architecture: aarch64\nModel name: Cortex-A76\nVendor ID: ARM\nCPU(s): 4\n"
                "Core(s) per socket: 4\nSocket(s): 1\nCPU max MHz: 2400.0000\nCPU min MHz: 1500.0000\n",
                "",
            ),
            "scaling_cur_freq": CommandResult("freq", 0, "1800000\n", ""),
            "thermal_zone": CommandResult("temp", 0, "", ""),
            "vcgencmd measure_temp": CommandResult("temp", 0, "temp=51.4'C\n", ""),
            "lsblk -J": CommandResult("lsblk", 0, lsblk_rpi, ""),
            "df -B1": CommandResult("df", 0, "Filesystem Type 1B-blocks Used Available Use% Mounted on\n", ""),
            "lspci": CommandResult("gpu", 0, "", ""),
            "/sys/class/drm/card": CommandResult(
                "drm", 0, "---\nDRIVER=v3d\nOF_COMPATIBLE_0=brcm,2712-v3d\n", ""
            ),
            "/sys/class/net": CommandResult("net", 0, "eth0|wired|up|1000|192.168.1.42/24\n", ""),
        },
    )

    hw = collect_hardware_info(ex)
    assert hw.arch == "aarch64"
    assert hw.vendor == "Raspberry Pi"
    assert hw.model_name == "Raspberry Pi 5 Model B Rev 1.0"
    assert hw.board_name == "Broadcom BCM2712"
    assert hw.chassis_type == "SBC / Raspberry Pi"
    assert hw.bios_vendor == "Raspberry Pi Firmware"
    assert hw.bios_version == "694711776105 (release)"
    assert hw.bios_date == "2025/05/08"
    assert hw.boot_mode == "Raspberry Pi EEPROM (ARM)"
    assert hw.secure_boot == "Non applicable (ARM sans UEFI)"
    assert hw.cpu_model == "Cortex-A76"
    assert hw.cpu_cores == 4 and hw.cpu_threads == 4
    assert hw.cpu_cur_mhz == 1800.0 and hw.cpu_max_mhz == 2400.0
    assert hw.cpu_temp_c == 51.4
    assert hw.gpus == ["Broadcom VideoCore VII (v3d)"]
    assert "SMBIOS" in hw.ram_details_note
    assert any(d.disk_type == "eMMC / Carte SD" for d in hw.disks)
    assert any(d.disk_type == "NVMe SSD" for d in hw.disks)
    assert not any("dmidecode" in c for c in ran_cmds)
    assert not any("mokutil" in c for c in ran_cmds)
