"""Tests for Linux hardware & system characteristics collector (BIOS, CPU, RAM, Disks, GPU, Battery)."""

import json

from typer.testing import CliRunner

from sentinux.cli import app as cli_app
from sentinux.collectors.hardware import (
    classify_disk_type,
    collect_hardware_info,
    parse_dmidecode_memory,
    parse_lsblk_json,
    parse_lscpu,
    parse_meminfo,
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
