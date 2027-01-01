"""Comprehensive Linux hardware & system characteristics collector (Ubuntu, Debian, Fedora)."""

from __future__ import annotations

import json
import re
from typing import Any

from sentinux.executors.base import CommandExecutor
from sentinux.models import (
    BatteryInfo,
    DiskInfo,
    HardwareInfo,
    MountUsage,
    NetworkInterfaceInfo,
    RamModuleInfo,
)

# Standard SMBIOS chassis type IDs -> readable French labels
CHASSIS_TYPES: dict[str, str] = {
    "3": "PC de bureau (Desktop)",
    "4": "PC compact (Low Profile)",
    "6": "Mini-tour",
    "7": "Tour",
    "8": "Portable",
    "9": "PC portable (Laptop)",
    "10": "PC portable (Notebook)",
    "13": "Tout-en-un (All-in-One)",
    "14": "Ultraportable (Sub-Notebook)",
    "17": "Serveur",
    "23": "Serveur Rack",
    "30": "Tablette",
    "31": "Convertible 2-en-1",
    "32": "Détachable",
}


def is_arm_arch(arch: str) -> bool:
    """Return True if uname -m reports an ARM / AArch64 architecture."""
    return (arch or "").strip().lower().startswith(("aarch64", "arm"))


_KNOWN_SOC_NAMES: dict[str, str] = {
    "brcm,bcm2712": "Broadcom BCM2712",
    "brcm,bcm2711": "Broadcom BCM2711",
    "brcm,bcm2837": "Broadcom BCM2837",
    "brcm,bcm2836": "Broadcom BCM2836",
    "brcm,bcm2835": "Broadcom BCM2835",
    "rockchip,rk3588": "Rockchip RK3588",
    "rockchip,rk3566": "Rockchip RK3566",
    "rockchip,rk3399": "Rockchip RK3399",
    "allwinner,sun50i-h616": "Allwinner H616",
    "amlogic,g12b": "Amlogic G12B",
}


def parse_device_tree_info(model_raw: str, compatible_raw: str = "") -> dict[str, str]:
    """Parse Linux ARM Device Tree `/proc/device-tree/model` and `compatible` metadata."""
    model = model_raw.replace("\x00", " ").strip()
    model = " ".join(model.split())

    compat_tokens = [
        tok.strip()
        for tok in re.split(r"[\x00|\n]+", compatible_raw or "")
        if tok.strip()
    ]
    soc = ""
    for tok in reversed(compat_tokens):
        low = tok.lower()
        if low in _KNOWN_SOC_NAMES:
            soc = _KNOWN_SOC_NAMES[low]
            break
    if not soc and compat_tokens:
        soc = compat_tokens[-1]

    low_model = model.lower()
    vendor = ""
    chassis = ""
    if "raspberry pi" in low_model:
        vendor = "Raspberry Pi"
        chassis = "SBC / Raspberry Pi"
    elif any(k in low_model for k in ("orange pi", "banana pi", "rock", "radxa", "odroid", "pine", "jetson", "beagle", "nanopi", "libre")):
        vendor = model.split()[0]
        chassis = "SBC ARM"
    elif model:
        chassis = "SBC / ARM"

    return {
        "vendor": vendor,
        "model_name": model,
        "board_name": soc,
        "chassis_type": chassis,
    }


def parse_vcgencmd_bootloader_version(output: str) -> tuple[str, str]:
    """Parse `vcgencmd bootloader_version` or `vcgencmd version` into `(version, date)`."""
    lines = [ln.strip() for ln in output.splitlines() if ln.strip()]
    if not lines:
        return "", ""

    date_str = ""
    version_str = ""

    # First line is typically date/timestamp: "2025/05/08 15:13:17" or "Oct 17 2024 15:42:01"
    m_iso = re.match(r"^(\d{4}[/-]\d{2}[/-]\d{2})", lines[0])
    m_mon = re.match(r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{4})", lines[0])
    if m_iso:
        date_str = m_iso.group(1)
    elif m_mon:
        date_str = m_mon.group(1)

    for ln in lines:
        if ln.lower().startswith("version "):
            rest = ln[len("version ") :].strip()
            parts = rest.split()
            if parts:
                hash_short = parts[0][:12]
                tags = " ".join(parts[1:])
                version_str = f"{hash_short} {tags}".strip()
            break

    return version_str, date_str


def parse_vcgencmd_temp(output: str) -> float | None:
    """Parse `vcgencmd measure_temp` (e.g. `temp=48.2'C`) into Celsius float."""
    m = re.search(r"temp\s*=\s*(-?\d+(?:\.\d+)?)", output or "", flags=re.IGNORECASE)
    if not m:
        return None
    val = float(m.group(1))
    return round(val, 1) if 10.0 <= val <= 115.0 else None


def parse_arm_cpuinfo(content: str) -> dict[str, str]:
    """Extract fallback CPU/board metadata and processor count from ARM `/proc/cpuinfo`."""
    out: dict[str, str] = {}
    proc_count = 0
    for line in content.splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        kl = k.strip().lower()
        val = v.strip()
        if kl == "processor":
            proc_count += 1
        elif kl in ("model name", "hardware", "model", "revision") and val and kl not in out:
            out[kl] = val
    if proc_count > 0:
        out["processor_count"] = str(proc_count)
    return out


def parse_drm_gpu_devices(output: str) -> list[str]:
    """Parse `/sys/class/drm/card*/device/uevent` blocks for non-PCI ARM GPUs (VideoCore, Mali, Adreno...)."""
    gpus: list[str] = []
    seen: set[str] = set()
    blocks = output.split("---")
    for block in blocks:
        kv: dict[str, str] = {}
        for line in block.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                kv[k.strip().upper()] = v.strip()
        drv = kv.get("DRIVER", "").lower()
        compat = kv.get("OF_COMPATIBLE_0", "")
        low_c = compat.lower()
        if not drv and not compat:
            continue
        if drv == "simple-framebuffer" or "simple-framebuffer" in low_c:
            continue

        label = ""
        if drv in ("v3d", "vc4") or "brcm," in low_c and any(t in low_c for t in ("vc4", "vc5", "vc6", "v3d", "2712", "2711")):
            if "2712" in low_c:
                label = f"Broadcom VideoCore VII ({drv or 'v3d'})"
            elif "2711" in low_c:
                label = f"Broadcom VideoCore VI ({drv or 'v3d'})"
            else:
                label = f"Broadcom VideoCore ({drv or 'vc4'})"
        elif drv in ("panfrost", "panthor", "lima") or "mali" in low_c:
            label = f"ARM Mali ({drv or compat})"
        elif drv == "msm" or "adreno" in low_c:
            label = f"Qualcomm Adreno ({drv or compat})"
        elif drv == "asahi":
            label = "Apple Silicon GPU (asahi)"
        elif drv == "tegra":
            label = "NVIDIA Tegra GPU (tegra)"
        elif drv or compat:
            label = f"{compat} ({drv})" if (compat and drv) else (compat or drv)

        if label and label not in seen:
            seen.add(label)
            gpus.append(label)
    return gpus


def parse_lscpu(output: str) -> dict[str, str]:
    """Parse `LC_ALL=C lscpu` key: value lines (combining big.LITTLE ARM Model name lines)."""
    data: dict[str, str] = {}
    for line in output.splitlines():
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        k = key.strip().lower()
        v = val.strip()
        if k == "model name" and k in data and v and v not in data[k]:
            data[k] = f"{data[k]} + {v}"
        elif k not in data:
            data[k] = v
    return data


def _to_float(raw: str | None) -> float | None:
    if not raw:
        return None
    cleaned = raw.strip().replace(",", ".")
    m = re.search(r"-?\d+(?:\.\d+)?", cleaned)
    return float(m.group(0)) if m else None


def parse_meminfo(content: str) -> dict[str, int]:
    """Parse /proc/meminfo into kB integers."""
    values: dict[str, int] = {}
    for line in content.splitlines():
        if ":" not in line:
            continue
        k, rest = line.split(":", 1)
        m = re.search(r"(\d+)", rest)
        if m:
            values[k.strip()] = int(m.group(1))
    return values


def parse_dmidecode_memory(output: str) -> list[RamModuleInfo]:
    """Parse `LC_ALL=C dmidecode -t memory` into installed RAM sticks."""
    modules: list[RamModuleInfo] = []
    blocks = output.split("Memory Device")
    for block in blocks[1:]:
        fields_map: dict[str, str] = {}
        for line in block.splitlines():
            if ":" not in line:
                continue
            k, v = line.split(":", 1)
            fields_map[k.strip().lower()] = v.strip()

        size_raw = fields_map.get("size", "")
        if not size_raw or "no module" in size_raw.lower() or "unknown" in size_raw.lower():
            continue

        size_gb = 0.0
        m = re.search(r"(\d+(?:\.\d+)?)\s*(GB|MB|GiB|MiB)", size_raw, flags=re.IGNORECASE)
        if m:
            val = float(m.group(1))
            unit = m.group(2).lower()
            size_gb = round(val / 1024.0, 2) if "m" in unit else round(val, 2)

        speed = fields_map.get("configured memory speed") or fields_map.get("speed") or ""
        if speed.lower() in ("unknown", "none"):
            speed = ""
        mtype = fields_map.get("type", "")
        if mtype.lower() in ("unknown", "other"):
            mtype = ""
        manuf = fields_map.get("manufacturer", "")
        if manuf.lower() in ("unknown", "not specified", "no dimm", "none"):
            manuf = ""
        form_factor = fields_map.get("form factor", "")
        if form_factor.lower() in ("unknown", "other"):
            form_factor = ""

        modules.append(
            RamModuleInfo(
                locator=fields_map.get("locator", "DIMM"),
                size_gb=size_gb,
                memory_type=mtype,
                speed_mts=speed,
                form_factor=form_factor,
                manufacturer=manuf,
            )
        )
    return modules


def _collect_children_meta(node: dict[str, Any]) -> tuple[bool, list[str]]:
    """Recursively inspect lsblk children for LUKS encryption and mountpoints."""
    encrypted = False
    mounts: list[str] = []

    fstype = str(node.get("fstype") or "").lower()
    ntype = str(node.get("type") or "").lower()
    if "luks" in fstype or ntype == "crypt":
        encrypted = True

    mp = node.get("mountpoint")
    if mp and isinstance(mp, str) and not mp.startswith("/snap/"):
        mounts.append(mp)
    for extra_mp in node.get("mountpoints") or []:
        if extra_mp and isinstance(extra_mp, str) and not extra_mp.startswith("/snap/") and extra_mp not in mounts:
            mounts.append(extra_mp)

    for child in node.get("children") or []:
        c_enc, c_mounts = _collect_children_meta(child)
        encrypted = encrypted or c_enc
        for cm in c_mounts:
            if cm not in mounts:
                mounts.append(cm)

    return encrypted, mounts


def classify_disk_type(name: str, transport: str, rota: bool | int | None) -> str:
    """Classify Linux block device into NVMe SSD, SATA SSD, HDD, USB, MMC, or Virtual."""
    tran = (transport or "").lower().strip()
    lname = (name or "").lower().strip()
    is_rotational = bool(rota)

    if tran == "nvme" or lname.startswith("nvme"):
        return "NVMe SSD"
    if tran == "usb":
        return "Disque / Clé USB"
    if lname.startswith("mmcblk") or tran == "mmc":
        return "eMMC / Carte SD"
    if lname.startswith(("vd", "xvd")):
        return "Disque virtuel (VM)"
    if is_rotational:
        return "HDD (disque mécanique)"
    if tran in ("sata", "ata", "sas"):
        return "SATA SSD"
    return "SSD" if rota is False or rota == 0 else "Disque"


def parse_lsblk_json(raw_json: str) -> list[DiskInfo]:
    """Parse `lsblk -J -b -o NAME,TYPE,SIZE,MODEL,TRAN,ROTA,FSTYPE,MOUNTPOINT`."""
    try:
        data = json.loads(raw_json)
    except Exception:
        return []

    disks: list[DiskInfo] = []
    for dev in data.get("blockdevices", []):
        dtype = str(dev.get("type") or "").lower()
        name = str(dev.get("name") or "")
        if dtype != "disk" or name.startswith(("loop", "ram", "zram", "sr")):
            continue

        size_bytes = dev.get("size") or 0
        try:
            size_bytes = int(size_bytes)
        except (TypeError, ValueError):
            size_bytes = 0
        if size_bytes <= 0:
            # Skip empty card readers (e.g. SD/MMC size=0)
            continue

        transport = str(dev.get("tran") or "").strip()
        rota = dev.get("rota")
        model = str(dev.get("model") or "").strip()
        encrypted, mounts = _collect_children_meta(dev)

        disks.append(
            DiskInfo(
                name=f"/dev/{name}",
                model=model or "Disque générique",
                disk_type=classify_disk_type(name, transport, rota),
                transport=transport or ("nvme" if name.startswith("nvme") else "inconnu"),
                size_gb=round(size_bytes / (1024**3), 1),
                encrypted_luks=encrypted,
                mountpoints=mounts[:6],
            )
        )
    return disks


def parse_df_mounts(output: str) -> list[MountUsage]:
    """Parse `LC_ALL=C df -B1 -T -x tmpfs -x devtmpfs -x squashfs -x overlay`."""
    mounts: list[MountUsage] = []
    seen_mp: set[str] = set()
    for line in output.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 7:
            continue
        fs, fstype, size_b, used_b, avail_b, pct_str = parts[:6]
        mp = " ".join(parts[6:])
        if mp.startswith(("/snap/", "/run/", "/sys/", "/proc/")) or mp in seen_mp:
            continue
        seen_mp.add(mp)
        try:
            s_gb = round(int(size_b) / (1024**3), 1)
            u_gb = round(int(used_b) / (1024**3), 1)
            a_gb = round(int(avail_b) / (1024**3), 1)
            pct = float(pct_str.rstrip("%"))
        except ValueError:
            continue
        if s_gb <= 0:
            continue
        mounts.append(
            MountUsage(
                filesystem=fs,
                mountpoint=mp,
                fstype=fstype,
                size_gb=s_gb,
                used_gb=u_gb,
                avail_gb=a_gb,
                used_percent=pct,
            )
        )
    return mounts


def _format_uptime(uptime_seconds: float) -> str:
    total_min = int(uptime_seconds // 60)
    days, rem_min = divmod(total_min, 1440)
    hours, mins = divmod(rem_min, 60)
    parts: list[str] = []
    if days:
        parts.append(f"{days} j")
    if hours:
        parts.append(f"{hours} h")
    parts.append(f"{mins} min")
    return " ".join(parts)


def collect_hardware_info(executor: CommandExecutor) -> HardwareInfo:
    """Collect detailed hardware, BIOS/UEFI, CPU, RAM, storage, GPU, network, and battery info."""
    info = HardwareInfo()

    # 1. OS, kernel, uptime, desktop, system time
    os_res = executor.run(
        "hostname; uname -r; uname -m; "
        "date '+%Y-%m-%d %H:%M:%S %Z'; "
        "echo \"${XDG_CURRENT_DESKTOP:-}\"; "
        "echo \"${XDG_SESSION_TYPE:-}\""
    )
    os_lines = os_res.stdout.splitlines() if os_res.ok else []
    info.hostname = os_lines[0].strip() if len(os_lines) > 0 else ""
    info.kernel = os_lines[1].strip() if len(os_lines) > 1 else ""
    info.arch = os_lines[2].strip() if len(os_lines) > 2 else ""
    info.system_time = os_lines[3].strip() if len(os_lines) > 3 else ""
    info.desktop_env = os_lines[4].strip() if len(os_lines) > 4 else ""
    info.display_server = os_lines[5].strip() if len(os_lines) > 5 else ""

    os_rel = executor.read_file("/etc/os-release") or ""
    m_os = re.search(r'^PRETTY_NAME=["\']?([^"\'\n]+)', os_rel, flags=re.MULTILINE)
    if m_os:
        info.os_name = m_os.group(1).strip()

    uptime_raw = executor.read_file("/proc/uptime") or ""
    if uptime_raw.strip():
        try:
            info.uptime_human = _format_uptime(float(uptime_raw.split()[0]))
        except ValueError:
            pass

    load_raw = executor.read_file("/proc/loadavg") or ""
    if load_raw.strip():
        info.load_avg = " / ".join(load_raw.split()[:3])

    # 2. DMI / Machine / Motherboard / BIOS / UEFI / Secure Boot / TPM
    dmi_fields = [
        "sys_vendor",
        "product_name",
        "product_version",
        "board_vendor",
        "board_name",
        "chassis_type",
        "bios_vendor",
        "bios_version",
        "bios_date",
    ]
    dmi_cmd = "; ".join(
        f"printf '{k}='; tr -d '\\0\\n' < /sys/class/dmi/id/{k} 2>/dev/null || true; echo ''"
        for k in dmi_fields
    )
    dmi_res = executor.run(dmi_cmd)
    dmi: dict[str, str] = {}
    for line in dmi_res.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            val = v.strip()
            if val.lower() not in ("", "none", "to be filled by o.e.m.", "default string"):
                dmi[k.strip()] = val

    info.vendor = dmi.get("sys_vendor", "")
    info.model_name = dmi.get("product_name", "")
    info.product_version = dmi.get("product_version", "")
    info.board_vendor = dmi.get("board_vendor", "")
    info.board_name = dmi.get("board_name", "")
    chassis_code = dmi.get("chassis_type", "")
    info.chassis_type = CHASSIS_TYPES.get(chassis_code, chassis_code)
    info.bios_vendor = dmi.get("bios_vendor", "")
    info.bios_version = dmi.get("bios_version", "")
    info.bios_date = dmi.get("bios_date", "")

    is_arm = is_arm_arch(info.arch)
    has_dmi = bool(dmi)
    has_dt = False
    cpuinfo_cache: str | None = None

    # ARM / Raspberry Pi Device Tree fallback when SMBIOS/DMI is absent
    if not has_dmi or is_arm:
        dt_res = executor.run(
            "if [ -r /proc/device-tree/model ]; then "
            "tr '\\0' ' ' < /proc/device-tree/model 2>/dev/null; echo ''; "
            "echo '---COMPAT---'; "
            "tr '\\0' '|' < /proc/device-tree/compatible 2>/dev/null || true; "
            "fi; true",
            timeout=5,
        )
        if dt_res.ok and dt_res.stdout.strip():
            has_dt = True
            if "---COMPAT---" in dt_res.stdout:
                dt_model_raw, dt_compat_raw = dt_res.stdout.split("---COMPAT---", 1)
            else:
                dt_model_raw, dt_compat_raw = dt_res.stdout, ""
            dt_info = parse_device_tree_info(dt_model_raw, dt_compat_raw)
            if not info.vendor:
                info.vendor = dt_info["vendor"]
            if not info.model_name:
                info.model_name = dt_info["model_name"]
            if not info.board_name:
                info.board_name = dt_info["board_name"]
            if not info.chassis_type:
                info.chassis_type = dt_info["chassis_type"]

    has_efi = executor.file_exists("/sys/firmware/efi")
    has_vcgencmd: bool | None = None
    if has_efi:
        info.boot_mode = "UEFI"
        sb_res = executor.run(
            "mokutil --sb-state 2>/dev/null || "
            "(ls /sys/firmware/efi/efivars/SecureBoot-* >/dev/null 2>&1 && "
            "od -An -t u1 -j 4 -N 1 /sys/firmware/efi/efivars/SecureBoot-* 2>/dev/null) || true"
        )
        sb_out = sb_res.stdout.strip().lower()
        if "secureboot enabled" in sb_out or sb_out == "1":
            info.secure_boot = "Activé"
        elif "secureboot disabled" in sb_out or sb_out == "0":
            info.secure_boot = "Désactivé"
        else:
            info.secure_boot = "Inconnu / Non UEFI"
    elif is_arm or has_dt:
        has_vcgencmd = executor.command_exists("vcgencmd")
        is_rpi = "raspberry pi" in (info.model_name or "").lower()
        if has_vcgencmd:
            fw_res = executor.run(
                "vcgencmd bootloader_version 2>/dev/null || vcgencmd version 2>/dev/null || true",
                timeout=5,
            )
            fw_ver, fw_date = parse_vcgencmd_bootloader_version(fw_res.stdout)
            if not info.bios_vendor:
                info.bios_vendor = "Raspberry Pi Firmware" if is_rpi else "ARM Firmware"
            if fw_ver and not info.bios_version:
                info.bios_version = fw_ver
            if fw_date and not info.bios_date:
                info.bios_date = fw_date
            info.boot_mode = "Raspberry Pi EEPROM (ARM)" if is_rpi else "Device Tree (ARM)"
        else:
            info.boot_mode = "Device Tree (ARM)"
            if not info.bios_vendor and is_rpi:
                info.bios_vendor = "Raspberry Pi Firmware"
        info.secure_boot = "Non applicable (ARM sans UEFI)"
    else:
        info.boot_mode = "Legacy BIOS"
        sb_res = executor.run(
            "mokutil --sb-state 2>/dev/null || "
            "(ls /sys/firmware/efi/efivars/SecureBoot-* >/dev/null 2>&1 && "
            "od -An -t u1 -j 4 -N 1 /sys/firmware/efi/efivars/SecureBoot-* 2>/dev/null) || true"
        )
        sb_out = sb_res.stdout.strip().lower()
        if "secureboot enabled" in sb_out or sb_out == "1":
            info.secure_boot = "Activé"
        elif "secureboot disabled" in sb_out or sb_out == "0":
            info.secure_boot = "Désactivé"
        else:
            info.secure_boot = "Inconnu / Non UEFI"

    tpm_ver = (executor.read_file("/sys/class/tpm/tpm0/tpm_version_major") or "").strip()
    if tpm_ver == "2":
        info.tpm_version = "TPM 2.0"
    elif tpm_ver == "1":
        info.tpm_version = "TPM 1.2"
    elif executor.file_exists("/dev/tpmrm0") or executor.file_exists("/dev/tpm0"):
        info.tpm_version = "TPM présent"
    else:
        info.tpm_version = "Absent / Non détecté"

    # 3. CPU model, cores, threads, frequencies, cache, virtualization, temperature
    lscpu_res = executor.run("LC_ALL=C lscpu 2>/dev/null")
    cpu_map = parse_lscpu(lscpu_res.stdout) if lscpu_res.ok else {}
    info.cpu_model = cpu_map.get("model name", "")
    info.cpu_vendor = cpu_map.get("vendor id", "")
    info.cpu_virtualization = cpu_map.get("virtualization", "")
    info.cpu_cache_l1 = " / ".join(
        x for x in (cpu_map.get("l1d cache", ""), cpu_map.get("l1i cache", "")) if x
    )
    info.cpu_cache_l2 = cpu_map.get("l2 cache", "")
    info.cpu_cache_l3 = cpu_map.get("l3 cache", "")
    info.cpu_max_mhz = _to_float(cpu_map.get("cpu max mhz"))
    info.cpu_min_mhz = _to_float(cpu_map.get("cpu min mhz"))

    try:
        threads = int(cpu_map.get("cpu(s)", "0"))
    except ValueError:
        threads = 0
    try:
        cores_per_sock = int(cpu_map.get("core(s) per socket", "0"))
        sockets = int(cpu_map.get("socket(s)", "1"))
        cores = cores_per_sock * max(sockets, 1)
    except ValueError:
        cores = 0
    info.cpu_threads = threads
    info.cpu_cores = cores or threads

    # Current CPU frequency from scaling_cur_freq or /proc/cpuinfo
    freq_res = executor.run(
        "cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq 2>/dev/null || "
        "awk -F: '/cpu MHz/{sum+=$2; n++} END{if(n>0) printf \"%.1f\", sum/n}' /proc/cpuinfo 2>/dev/null"
    )
    if freq_res.ok and freq_res.stdout.strip():
        val = _to_float(freq_res.stdout.strip())
        if val is not None:
            # scaling_cur_freq is in kHz (> 100000), /proc/cpuinfo is in MHz
            info.cpu_cur_mhz = round(val / 1000.0, 1) if val > 100000 else round(val, 1)

    if not info.cpu_model or info.cpu_threads == 0 or (is_arm and not info.model_name):
        cpuinfo_cache = executor.read_file("/proc/cpuinfo") or ""
        arm_cpu = parse_arm_cpuinfo(cpuinfo_cache)
        if not info.cpu_model:
            info.cpu_model = arm_cpu.get("model name") or arm_cpu.get("hardware") or arm_cpu.get("model") or ""
        if info.cpu_threads == 0 and arm_cpu.get("processor_count"):
            info.cpu_threads = int(arm_cpu["processor_count"])
            if info.cpu_cores == 0:
                info.cpu_cores = info.cpu_threads
        if is_arm and not info.model_name and arm_cpu.get("model"):
            info.model_name = arm_cpu["model"]
            if "raspberry pi" in info.model_name.lower() and not info.vendor:
                info.vendor = "Raspberry Pi"
                if not info.chassis_type:
                    info.chassis_type = "SBC / Raspberry Pi"

    # CPU temperature (thermal_zone* + Raspberry Pi vcgencmd fallback)
    temp_res = executor.run(
        "for z in /sys/class/thermal/thermal_zone*; do "
        "t=$(cat \"$z/type\" 2>/dev/null); v=$(cat \"$z/temp\" 2>/dev/null); "
        "echo \"$t=$v\"; done 2>/dev/null"
    )
    temps: list[float] = []
    preferred_temp: float | None = None
    for line in temp_res.stdout.splitlines():
        if "=" not in line:
            continue
        ztype, raw_v = line.split("=", 1)
        v = _to_float(raw_v)
        if v is None or v <= 0:
            continue
        c_val = round(v / 1000.0, 1) if v > 200 else round(v, 1)
        if 10.0 <= c_val <= 115.0:
            temps.append(c_val)
            if any(k in ztype.lower() for k in ("x86_pkg_temp", "coretemp", "k10temp", "cpu", "tctl", "soc-thermal", "bcm2835")):
                preferred_temp = c_val
    info.cpu_temp_c = preferred_temp if preferred_temp is not None else (max(temps) if temps else None)
    if info.cpu_temp_c is None and (has_vcgencmd or (is_arm and executor.command_exists("vcgencmd"))):
        vc_temp = executor.run("vcgencmd measure_temp 2>/dev/null || true", timeout=5)
        info.cpu_temp_c = parse_vcgencmd_temp(vc_temp.stdout)

    # 4. RAM & Swap (+ dmidecode detailed RAM specs on SMBIOS systems)
    mem_raw = executor.read_file("/proc/meminfo") or ""
    mem = parse_meminfo(mem_raw)
    total_kb = mem.get("MemTotal", 0)
    avail_kb = mem.get("MemAvailable", mem.get("MemFree", 0))
    used_kb = max(0, total_kb - avail_kb)
    swap_total_kb = mem.get("SwapTotal", 0)
    swap_free_kb = mem.get("SwapFree", 0)
    if total_kb > 0:
        info.ram_total_gb = round(total_kb / (1024**2), 2)
        info.ram_available_gb = round(avail_kb / (1024**2), 2)
        info.ram_used_gb = round(used_kb / (1024**2), 2)
        info.ram_percent = round((used_kb / total_kb) * 100.0, 1)
    if swap_total_kb > 0:
        info.swap_total_gb = round(swap_total_kb / (1024**2), 2)
        info.swap_used_gb = round(max(0, swap_total_kb - swap_free_kb) / (1024**2), 2)

    if is_arm and not has_dmi:
        info.ram_details_note = (
            "Mémoire soudée (SoC ARM / Device Tree — pas de table SMBIOS/dmidecode)."
        )
    else:
        dmi_mem_res = executor.run(
            "command -v dmidecode >/dev/null 2>&1 && LC_ALL=C dmidecode -t memory || true"
        )
        if dmi_mem_res.ok and "Memory Device" in dmi_mem_res.stdout:
            modules = parse_dmidecode_memory(dmi_mem_res.stdout)
            info.ram_modules = modules
            types = sorted({m.memory_type for m in modules if m.memory_type})
            speeds = sorted({m.speed_mts for m in modules if m.speed_mts})
            info.ram_type = " / ".join(types)
            info.ram_speed = " / ".join(speeds)
        else:
            info.ram_details_note = (
                "Détails matériels RAM (DDR4/DDR5, MT/s, barrettes) accessibles avec privilèges sudo (dmidecode)."
            )

    # 5. Disks & Mounted Filesystems
    lsblk_res = executor.run(
        "LC_ALL=C lsblk -J -b -o NAME,TYPE,SIZE,MODEL,TRAN,ROTA,FSTYPE,MOUNTPOINT 2>/dev/null"
    )
    if lsblk_res.ok and lsblk_res.stdout.strip():
        info.disks = parse_lsblk_json(lsblk_res.stdout)

    df_res = executor.run(
        "LC_ALL=C df -B1 -T -x tmpfs -x devtmpfs -x squashfs -x overlay 2>/dev/null"
    )
    if df_res.ok and df_res.stdout.strip():
        info.mounts = parse_df_mounts(df_res.stdout)

    # 6. GPUs (lspci, with DRM Device Tree fallback for ARM SoCs like Raspberry Pi VideoCore / Mali)
    gpu_res = executor.run("LC_ALL=C lspci 2>/dev/null | grep -iE 'vga|3d|display' || true")
    gpus: list[str] = []
    for line in gpu_res.stdout.splitlines():
        parts = line.split(":", 2)
        if len(parts) == 3:
            gpus.append(parts[2].strip())
    if not gpus and (is_arm or has_dt):
        drm_res = executor.run(
            "for d in /sys/class/drm/card*/device/uevent; do "
            "[ -r \"$d\" ] && { echo '---'; cat \"$d\"; }; done 2>/dev/null || true",
            timeout=5,
        )
        if drm_res.ok and drm_res.stdout.strip():
            gpus = parse_drm_gpu_devices(drm_res.stdout)
    info.gpus = gpus

    # 7. Network Hardware Interfaces
    net_res = executor.run(
        "for i in /sys/class/net/*; do "
        "n=$(basename \"$i\"); [ \"$n\" = \"lo\" ] && continue; "
        "st=$(cat \"$i/operstate\" 2>/dev/null || echo unknown); "
        "sp=$(cat \"$i/speed\" 2>/dev/null || echo ''); "
        "wl=$([ -d \"$i/wireless\" ] && echo wifi || echo wired); "
        "ip4=$(ip -4 -o addr show dev \"$n\" 2>/dev/null | awk '{print $4}' | head -n1); "
        "echo \"$n|$wl|$st|$sp|$ip4\"; done"
    )
    ifaces: list[NetworkInterfaceInfo] = []
    for line in net_res.stdout.splitlines():
        parts = line.split("|")
        if len(parts) < 5:
            continue
        name, wl, state, speed, ip4 = [p.strip() for p in parts[:5]]
        if name.startswith(("docker", "br-", "veth", "virbr")):
            kind = "Virtuel / Conteneur"
        elif name.startswith(("wg", "tun", "tap", "tailscale")):
            kind = "VPN / Tunnel"
        elif wl == "wifi":
            kind = "Wi-Fi"
        else:
            kind = "Ethernet"
        speed_txt = f"{speed} Mb/s" if speed.isdigit() and int(speed) > 0 else ""
        ifaces.append(
            NetworkInterfaceInfo(
                name=name,
                kind=kind,
                state=state.upper(),
                speed_mbps=speed_txt,
                ipv4=ip4,
            )
        )
    info.network_interfaces = ifaces

    # 8. Batteries (Laptops)
    bat_res = executor.run(
        "for b in /sys/class/power_supply/BAT*; do [ -d \"$b\" ] || continue; "
        "bn=$(basename \"$b\"); "
        "st=$(cat \"$b/status\" 2>/dev/null); "
        "cap=$(cat \"$b/capacity\" 2>/dev/null); "
        "ef=$(cat \"$b/energy_full\" 2>/dev/null || cat \"$b/charge_full\" 2>/dev/null); "
        "ed=$(cat \"$b/energy_full_design\" 2>/dev/null || cat \"$b/charge_full_design\" 2>/dev/null); "
        "cyc=$(cat \"$b/cycle_count\" 2>/dev/null); "
        "mf=$(cat \"$b/manufacturer\" 2>/dev/null); "
        "md=$(cat \"$b/model_name\" 2>/dev/null); "
        "echo \"$bn|$st|$cap|$ef|$ed|$cyc|$mf|$md\"; done"
    )
    bats: list[BatteryInfo] = []
    for line in bat_res.stdout.splitlines():
        parts = line.split("|")
        if len(parts) < 8:
            continue
        bn, st, cap, ef, ed, cyc, mf, md = [p.strip() for p in parts[:8]]
        try:
            cap_i = int(cap)
        except ValueError:
            cap_i = 0
        health: float | None = None
        try:
            ef_f, ed_f = float(ef), float(ed)
            if ed_f > 0:
                health = round(min(100.0, (ef_f / ed_f) * 100.0), 1)
        except ValueError:
            pass
        cyc_i: int | None = None
        if cyc.isdigit() and int(cyc) > 0:
            cyc_i = int(cyc)
        bats.append(
            BatteryInfo(
                name=bn,
                status=st or "Inconnu",
                capacity_percent=cap_i,
                health_percent=health,
                cycle_count=cyc_i,
                manufacturer=mf,
                model_name=md,
            )
        )
    info.batteries = bats

    return info
