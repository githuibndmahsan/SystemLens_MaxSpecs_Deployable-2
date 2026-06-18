#!/usr/bin/env python3
"""
SystemLens Local Scanner Agent
Strict No-Fake Hardware Detection

Purpose:
- Runs on the user's own computer.
- Exposes http://127.0.0.1:8787/api/scan for the hosted SystemLens dashboard.
- Uses OS-native commands/APIs to collect maximum genuine specs.
- Never invents missing values. Missing/restricted fields include a reason.

No external Python packages are required. Optional OS tools improve detection:
Windows: PowerShell CIM/WMI, Get-PhysicalDisk, Get-Tpm, Confirm-SecureBootUEFI, powercfg
macOS: system_profiler, sysctl, ioreg, pmset
Linux: lscpu, /proc, lsblk, lspci, dmidecode, smartctl, upower
"""

from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import traceback
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional

AGENT_VERSION = "1.0.0-no-fake-maxspecs"
DEFAULT_PORT = 8787

# ----------------------------- strict field model -----------------------------


def now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).astimezone().isoformat(timespec="seconds")


def field(
    label: str,
    value: Any = None,
    *,
    unit: Optional[str] = None,
    source: str = "detected",
    method: str = "",
    reason: str = "",
    confidence: str = "high",
) -> Dict[str, Any]:
    """A single strict diagnostic field. No fake values allowed."""
    if value == "":
        value = None
    if value is None:
        return {
            "label": label,
            "value": None,
            "unit": unit,
            "source": source if source not in ("detected", "estimated") else "not_available",
            "method": method,
            "reason": reason or "Not exposed by this operating system/API or permission is required.",
            "confidence": "none" if source != "estimated" else "low",
        }
    return {
        "label": label,
        "value": value,
        "unit": unit,
        "source": source,
        "method": method,
        "reason": reason,
        "confidence": confidence,
    }


def na(label: str, reason: str, method: str = "") -> Dict[str, Any]:
    return field(label, None, source="not_available", reason=reason, method=method, confidence="none")


def restricted(label: str, reason: str, method: str = "") -> Dict[str, Any]:
    return field(label, None, source="restricted", reason=reason, method=method, confidence="none")


def estimated(label: str, value: Any, reason: str, method: str = "inference") -> Dict[str, Any]:
    return field(label, value, source="estimated", method=method, reason=reason, confidence="medium")


def safe_int(v: Any) -> Optional[int]:
    try:
        if v is None or v == "":
            return None
        return int(float(str(v).strip()))
    except Exception:
        return None


def safe_float(v: Any) -> Optional[float]:
    try:
        if v is None or v == "":
            return None
        return float(str(v).strip())
    except Exception:
        return None


def bytes_to_gb(v: Any, ndigits: int = 2) -> Optional[float]:
    n = safe_float(v)
    if n is None:
        return None
    return round(n / (1024 ** 3), ndigits)


def kb_to_mb(v: Any, ndigits: int = 2) -> Optional[float]:
    n = safe_float(v)
    if n is None:
        return None
    return round(n / 1024, ndigits)


# ----------------------------- command helpers --------------------------------


def run_cmd(cmd: List[str], timeout: int = 10) -> Dict[str, Any]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        return {
            "ok": p.returncode == 0,
            "returncode": p.returncode,
            "stdout": p.stdout.strip(),
            "stderr": p.stderr.strip(),
            "cmd": cmd,
        }
    except FileNotFoundError:
        return {"ok": False, "returncode": 127, "stdout": "", "stderr": "Command not found", "cmd": cmd}
    except subprocess.TimeoutExpired:
        return {"ok": False, "returncode": 124, "stdout": "", "stderr": "Timeout", "cmd": cmd}
    except Exception as e:
        return {"ok": False, "returncode": 1, "stdout": "", "stderr": str(e), "cmd": cmd}


def parse_json_maybe(s: str) -> Any:
    if not s:
        return None
    try:
        return json.loads(s)
    except Exception:
        return None


def ensure_list(x: Any) -> List[Any]:
    if x is None:
        return []
    return x if isinstance(x, list) else [x]


# ----------------------------- inference helpers ------------------------------


def estimate_intel_generation(cpu_name: str) -> Optional[str]:
    if not cpu_name:
        return None
    s = cpu_name
    # Intel Core Ultra 7 265 / 155H style
    m = re.search(r"Core\(TM\)?\s+Ultra\s+\d+\s+(\d{3})", s, re.I)
    if m:
        lead = int(m.group(1)[0])
        # Intel Core Ultra 100-series = Series 1, 200-series = Series 2
        return f"Intel Core Ultra Series {lead} platform"
    # i7-1185G7, i5-1240P, i9-13900K, i7-1065G7, i5-8365U
    m = re.search(r"i[3579][-\s]?(\d{4,5})", s, re.I)
    if m:
        digits = m.group(1)
        gen = int(digits[:2]) if len(digits) >= 5 else int(digits[0])
        # 10th gen often 10xxx / 10xxGx; 11+ are five digits generally.
        if len(digits) == 4 and digits.startswith("10"):
            gen = 10
        elif len(digits) == 4:
            gen = int(digits[0])
        return f"{gen}th Gen Intel platform"
    # N100/N200 etc
    if re.search(r"\bN\d{3}\b", s):
        return "Intel N-series platform"
    return None


def estimate_amd_generation(cpu_name: str) -> Optional[str]:
    if not cpu_name:
        return None
    m = re.search(r"Ryzen\s+\d+\s+(\d{4})", cpu_name, re.I)
    if m:
        series = m.group(1)[0] + "000"
        return f"AMD Ryzen {series} series platform"
    return None


def estimate_platform_generation(cpu_name: str) -> Optional[str]:
    return estimate_intel_generation(cpu_name) or estimate_amd_generation(cpu_name)


def platform_type_from_chassis(chassis: Any, model: str = "") -> Optional[str]:
    # WMI chassis types: 8 portable, 9 laptop, 10 notebook, 14 sub-notebook, 30 tablet, 31 convertible, 32 detachable.
    types = ensure_list(chassis)
    laptop_codes = {8, 9, 10, 14, 30, 31, 32}
    desktop_codes = {3, 4, 5, 6, 7, 15, 16}
    workstation_codes = {35}
    for t in types:
        ti = safe_int(t)
        if ti in laptop_codes:
            return "Mobile Laptop Platform"
        if ti in workstation_codes:
            return "Workstation Platform"
        if ti in desktop_codes:
            return "Desktop Platform"
    if re.search(r"laptop|notebook|probook|thinkpad|latitude|elitebook|inspiron", model or "", re.I):
        return "Mobile Laptop Platform"
    return None


def component_tier(component: str, value: Any, context: Dict[str, Any]) -> Dict[str, Any]:
    """Practical positioning, always based on detected/estimated fields, not fake specs."""
    try:
        if component == "ram_size_gb":
            gb = safe_float(value) or 0
            if gb < 4:
                tier = "Very Low"
            elif gb < 8:
                tier = "Low"
            elif gb < 16:
                tier = "Basic / Average"
            elif gb < 32:
                tier = "Good"
            elif gb < 64:
                tier = "Excellent"
            else:
                tier = "Professional / Workstation"
            return {"tier": tier, "basis": f"Detected installed memory: {gb:g} GB"}
        if component == "storage_type":
            v = str(value or "").lower()
            if "nvme" in v:
                tier = "Very Good / Excellent"
            elif "ssd" in v:
                tier = "Good"
            elif "hdd" in v or "hard" in v:
                tier = "Slow / Outdated"
            else:
                tier = "Unknown"
            return {"tier": tier, "basis": f"Detected storage media/interface: {value}"}
        if component == "secure_boot":
            return {"tier": "Secure" if value is True else "Needs Attention", "basis": "Detected Secure Boot status"}
        if component == "tpm":
            return {"tier": "Enterprise Ready" if value else "Needs Attention", "basis": "Detected TPM status"}
    except Exception:
        pass
    return {"tier": "Unknown", "basis": "Insufficient detected data"}


# ----------------------------- Windows scanner --------------------------------


def ps_json(script: str, timeout: int = 15) -> Any:
    ps = shutil.which("powershell") or shutil.which("pwsh")
    if not ps:
        return None
    wrapped = (
        "$ErrorActionPreference='SilentlyContinue'; "
        "$ProgressPreference='SilentlyContinue'; "
        f"{script} | ConvertTo-Json -Depth 8 -Compress"
    )
    res = run_cmd([ps, "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", wrapped], timeout=timeout)
    if not res["ok"] and not res["stdout"]:
        return None
    return parse_json_maybe(res["stdout"])


def ps_raw(script: str, timeout: int = 10) -> str:
    ps = shutil.which("powershell") or shutil.which("pwsh")
    if not ps:
        return ""
    res = run_cmd([ps, "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script], timeout=timeout)
    return res["stdout"].strip()


def win_battery_report_xml() -> Dict[str, Any]:
    # Best-effort parse of powercfg XML. May require admin on some systems.
    out: Dict[str, Any] = {}
    try:
        path = os.path.join(tempfile.gettempdir(), f"systemlens_battery_{os.getpid()}.xml")
        res = run_cmd(["powercfg", "/batteryreport", "/output", path, "/xml"], timeout=15)
        if not os.path.exists(path):
            return out
        import xml.etree.ElementTree as ET
        tree = ET.parse(path)
        root = tree.getroot()
        text = ET.tostring(root, encoding="unicode", method="xml")
        # Powercfg schemas differ, so use very tolerant regex extraction.
        for key in ["DesignCapacity", "FullChargeCapacity", "CycleCount"]:
            m = re.search(rf"<{key}>([^<]+)</{key}>", text, re.I)
            if m:
                out[key] = m.group(1)
        try:
            os.remove(path)
        except Exception:
            pass
    except Exception:
        pass
    return out


def scan_windows() -> Dict[str, Any]:
    data: Dict[str, Any] = {}
    method = "Windows PowerShell CIM/WMI"

    osinfo = ps_json("Get-CimInstance Win32_OperatingSystem | Select Caption,Version,BuildNumber,OSArchitecture,LastBootUpTime,InstallDate,Manufacturer") or {}
    cs = ps_json("Get-CimInstance Win32_ComputerSystem | Select Manufacturer,Model,Name,SystemType,TotalPhysicalMemory,PCSystemType,ChassisSKUNumber") or {}
    enclosure = ps_json("Get-CimInstance Win32_SystemEnclosure | Select ChassisTypes,SerialNumber,SMBIOSAssetTag,Manufacturer") or {}
    cpu = ps_json("Get-CimInstance Win32_Processor | Select Name,Manufacturer,NumberOfCores,NumberOfLogicalProcessors,MaxClockSpeed,CurrentClockSpeed,L2CacheSize,L3CacheSize,VirtualizationFirmwareEnabled,SocketDesignation,ProcessorId,Architecture,Family,Stepping,Revision,ThreadCount")
    cpu0 = ensure_list(cpu)[0] if ensure_list(cpu) else {}
    board = ps_json("Get-CimInstance Win32_BaseBoard | Select Manufacturer,Product,Version,SerialNumber") or {}
    bios = ps_json("Get-CimInstance Win32_BIOS | Select Manufacturer,SMBIOSBIOSVersion,Version,ReleaseDate,SerialNumber,BIOSVersion") or {}
    mem = ps_json("Get-CimInstance Win32_PhysicalMemory | Select Manufacturer,PartNumber,SerialNumber,Capacity,Speed,ConfiguredClockSpeed,MemoryType,SMBIOSMemoryType,FormFactor,DeviceLocator,BankLabel,DataWidth,TotalWidth")
    disks = ps_json("Get-CimInstance Win32_DiskDrive | Select Model,Manufacturer,SerialNumber,FirmwareRevision,InterfaceType,MediaType,Size,Partitions,Status,PNPDeviceID")
    phys = ps_json("Get-PhysicalDisk | Select FriendlyName,SerialNumber,MediaType,BusType,HealthStatus,OperationalStatus,Size,SpindleSpeed,FirmwareVersion", timeout=12)
    logical_disks = ps_json("Get-CimInstance Win32_LogicalDisk | Select DeviceID,DriveType,FileSystem,Size,FreeSpace,VolumeName")
    gpu = ps_json("Get-CimInstance Win32_VideoController | Select Name,AdapterRAM,DriverVersion,DriverDate,VideoProcessor,PNPDeviceID,Status,CurrentHorizontalResolution,CurrentVerticalResolution,CurrentRefreshRate")
    net = ps_json("Get-CimInstance Win32_NetworkAdapter | Where-Object {$_.PhysicalAdapter -eq $true} | Select Name,Manufacturer,AdapterType,MACAddress,NetEnabled,Speed,PNPDeviceID,ServiceName")
    batt = ps_json("Get-CimInstance Win32_Battery | Select Name,Manufacturer,EstimatedChargeRemaining,BatteryStatus,DesignCapacity,FullChargeCapacity,Status")
    battery_xml = win_battery_report_xml()

    # Security: TPM and Secure Boot
    tpm = ps_json("if (Get-Command Get-Tpm -ErrorAction SilentlyContinue) { Get-Tpm | Select TpmPresent,TpmReady,TpmEnabled,TpmActivated,ManufacturerIdTxt,SpecVersion } else { $null }", timeout=8)
    secure_boot_raw = ps_raw("try { Confirm-SecureBootUEFI } catch { 'RestrictedOrUnsupported' }", timeout=8)
    firewall = ps_json("Get-NetFirewallProfile | Select Name,Enabled", timeout=8)
    antivirus = ps_json("Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | Select displayName,productState,pathToSignedProductExe", timeout=8)

    # Chipset evidence: do not invent chipset name. Capture exposed controller names only.
    chipset_devices = ps_json(
        "Get-CimInstance Win32_PnPEntity | Where-Object { $_.Name -match 'chipset|SMBus|Host Bridge|PCI Express Root|LPC Controller|SATA AHCI|USB.*Host Controller|Thunderbolt|Memory Controller' } | Select Name,Manufacturer,DeviceID,Status,Service",
        timeout=20,
    )
    chipset_list = ensure_list(chipset_devices)
    chipset_name_direct = None
    chipset_mfr_direct = None
    for dev in chipset_list:
        nm = str(dev.get("Name", ""))
        if re.search(r"chipset", nm, re.I):
            chipset_name_direct = nm
            chipset_mfr_direct = dev.get("Manufacturer")
            break

    cpu_name = cpu0.get("Name") if isinstance(cpu0, dict) else ""
    platform_gen = estimate_platform_generation(cpu_name or "")
    platform_type = platform_type_from_chassis(enclosure.get("ChassisTypes"), cs.get("Model", ""))

    # OS/system
    data["system"] = {
        "device_name": field("Device Name", cs.get("Name") or socket.gethostname(), method=method),
        "manufacturer": field("Manufacturer", cs.get("Manufacturer"), method=method),
        "model": field("Model", cs.get("Model"), method=method),
        "platform_type": field("Platform Type", platform_type, method="Win32_SystemEnclosure/ComputerSystem", source="detected" if platform_type else "not_available", reason="Chassis type/model did not expose platform type." if not platform_type else ""),
        "os_name": field("Operating System", osinfo.get("Caption"), method=method),
        "os_version": field("OS Version", osinfo.get("Version"), method=method),
        "os_build": field("OS Build", osinfo.get("BuildNumber"), method=method),
        "architecture": field("Architecture", osinfo.get("OSArchitecture"), method=method),
        "last_boot": field("Last Boot", osinfo.get("LastBootUpTime"), method=method),
    }

    data["cpu"] = {
        "name": field("CPU Name", cpu0.get("Name"), method="Win32_Processor"),
        "manufacturer": field("CPU Manufacturer", cpu0.get("Manufacturer"), method="Win32_Processor"),
        "generation": estimated("CPU Generation", platform_gen, "Estimated from detected CPU model string; not a direct chipset reading.") if platform_gen else na("CPU Generation", "CPU generation could not be inferred safely from detected CPU model.", "regex inference"),
        "physical_cores": field("Physical Cores", cpu0.get("NumberOfCores"), method="Win32_Processor"),
        "logical_threads": field("Logical Threads", cpu0.get("NumberOfLogicalProcessors"), method="Win32_Processor"),
        "base_clock_mhz": na("Base Clock", "Win32_Processor does not reliably expose base clock on all systems."),
        "max_clock_mhz": field("Maximum Clock", cpu0.get("MaxClockSpeed"), unit="MHz", method="Win32_Processor"),
        "current_clock_mhz": field("Current Clock", cpu0.get("CurrentClockSpeed"), unit="MHz", method="Win32_Processor"),
        "socket": field("Socket", cpu0.get("SocketDesignation"), method="Win32_Processor"),
        "l2_cache_kb": field("L2 Cache", cpu0.get("L2CacheSize"), unit="KB", method="Win32_Processor"),
        "l3_cache_kb": field("L3 Cache", cpu0.get("L3CacheSize"), unit="KB", method="Win32_Processor"),
        "virtualization": field("Virtualization Firmware Enabled", cpu0.get("VirtualizationFirmwareEnabled"), method="Win32_Processor"),
        "processor_id": field("Processor ID", cpu0.get("ProcessorId"), method="Win32_Processor"),
        "tdp_watts": restricted("TDP", "TDP is not exposed by standard Windows CIM; requires vendor DB or privileged hardware sensor API."),
        "temperature_celsius": restricted("CPU Temperature", "CPU temperature requires ACPI thermal sensors, vendor drivers, LibreHardwareMonitor/OpenHardwareMonitor, or firmware API."),
    }

    # RAM
    mem_list = ensure_list(mem)
    total_capacity = sum([safe_int(x.get("Capacity")) or 0 for x in mem_list if isinstance(x, dict)]) or cs.get("TotalPhysicalMemory")
    modules = []
    for m in mem_list:
        if not isinstance(m, dict):
            continue
        modules.append({
            "manufacturer": field("Manufacturer", m.get("Manufacturer"), method="Win32_PhysicalMemory"),
            "part_number": field("Part Number", str(m.get("PartNumber") or "").strip() or None, method="Win32_PhysicalMemory"),
            "serial_number": field("Serial Number", str(m.get("SerialNumber") or "").strip() or None, method="Win32_PhysicalMemory"),
            "capacity_gb": field("Capacity", bytes_to_gb(m.get("Capacity")), unit="GB", method="Win32_PhysicalMemory"),
            "speed_mhz": field("Speed", m.get("Speed"), unit="MHz", method="Win32_PhysicalMemory"),
            "configured_speed_mhz": field("Configured Speed", m.get("ConfiguredClockSpeed"), unit="MHz", method="Win32_PhysicalMemory"),
            "smbios_memory_type": field("SMBIOS Memory Type", m.get("SMBIOSMemoryType"), method="Win32_PhysicalMemory"),
            "form_factor_code": field("Form Factor Code", m.get("FormFactor"), method="Win32_PhysicalMemory"),
            "slot": field("Slot", m.get("DeviceLocator"), method="Win32_PhysicalMemory"),
            "bank": field("Bank", m.get("BankLabel"), method="Win32_PhysicalMemory"),
        })
    data["ram"] = {
        "total_installed_gb": field("Total Installed RAM", bytes_to_gb(total_capacity), unit="GB", method="Win32_PhysicalMemory/ComputerSystem"),
        "module_count_detected": field("Installed Modules", len(modules) if modules else None, method="Win32_PhysicalMemory"),
        "modules": modules,
        "ram_type": restricted("RAM Type", "Windows reports SMBIOS memory type code; exact DDR label may require decoding/SMBIOS quality. Raw code is included per module."),
        "total_slots": restricted("Total Slots", "Total slot count is not reliably exposed without SMBIOS/dmidecode-equivalent vendor data."),
        "empty_slots": restricted("Empty Slots", "Empty slot count requires reliable SMBIOS slot enumeration."),
        "max_supported_memory_gb": restricted("Maximum Supported Memory", "Maximum RAM support requires motherboard/chipset documentation or SMBIOS memory array data."),
    }

    # Storage
    disk_list = ensure_list(disks)
    phys_list = ensure_list(phys)
    logical_list = ensure_list(logical_disks)
    drives = []
    for i, d in enumerate(disk_list):
        if not isinstance(d, dict):
            continue
        matched = None
        for p in phys_list:
            if not isinstance(p, dict):
                continue
            if p.get("SerialNumber") and d.get("SerialNumber") and str(p.get("SerialNumber")).strip() == str(d.get("SerialNumber")).strip():
                matched = p
                break
            if p.get("FriendlyName") and d.get("Model") and str(p.get("FriendlyName")).lower() in str(d.get("Model")).lower():
                matched = p
                break
        bus = (matched or {}).get("BusType") or d.get("InterfaceType")
        media = (matched or {}).get("MediaType") or d.get("MediaType")
        drives.append({
            "model": field("Drive Model", d.get("Model"), method="Win32_DiskDrive"),
            "manufacturer": field("Manufacturer", d.get("Manufacturer"), method="Win32_DiskDrive"),
            "serial_number": field("Serial Number", str(d.get("SerialNumber") or "").strip() or None, method="Win32_DiskDrive"),
            "firmware": field("Firmware", d.get("FirmwareRevision") or (matched or {}).get("FirmwareVersion"), method="Win32_DiskDrive/Get-PhysicalDisk"),
            "capacity_gb": field("Capacity", bytes_to_gb(d.get("Size")), unit="GB", method="Win32_DiskDrive"),
            "interface": field("Interface / Bus", bus, method="Win32_DiskDrive/Get-PhysicalDisk"),
            "media_type": field("Media Type", media, method="Get-PhysicalDisk/Win32_DiskDrive"),
            "health_status": field("Health Status", (matched or {}).get("HealthStatus"), method="Get-PhysicalDisk"),
            "operational_status": field("Operational Status", (matched or {}).get("OperationalStatus"), method="Get-PhysicalDisk"),
            "smart_details": restricted("SMART Details", "Detailed SMART attributes require smartctl/vendor tools and often administrator permission."),
            "temperature_celsius": restricted("Drive Temperature", "Requires SMART/NVMe log access via smartctl or vendor API."),
            "wear_level": restricted("Wear Level", "Requires SSD SMART/NVMe health log access."),
        })
    logicals = []
    for ld in logical_list:
        if not isinstance(ld, dict):
            continue
        logicals.append({
            "device": field("Logical Drive", ld.get("DeviceID"), method="Win32_LogicalDisk"),
            "file_system": field("File System", ld.get("FileSystem"), method="Win32_LogicalDisk"),
            "size_gb": field("Size", bytes_to_gb(ld.get("Size")), unit="GB", method="Win32_LogicalDisk"),
            "free_gb": field("Free", bytes_to_gb(ld.get("FreeSpace")), unit="GB", method="Win32_LogicalDisk"),
            "volume_name": field("Volume Name", ld.get("VolumeName"), method="Win32_LogicalDisk"),
        })
    data["storage"] = {"drives": drives, "logical_drives": logicals}

    # GPU/display
    gpus = []
    displays = []
    for g in ensure_list(gpu):
        if not isinstance(g, dict):
            continue
        gpus.append({
            "name": field("GPU Name", g.get("Name"), method="Win32_VideoController"),
            "vram_gb": field("VRAM", bytes_to_gb(g.get("AdapterRAM")), unit="GB", method="Win32_VideoController"),
            "driver_version": field("Driver Version", g.get("DriverVersion"), method="Win32_VideoController"),
            "driver_date": field("Driver Date", g.get("DriverDate"), method="Win32_VideoController"),
            "video_processor": field("Video Processor", g.get("VideoProcessor"), method="Win32_VideoController"),
            "temperature_celsius": restricted("GPU Temperature", "Requires vendor API/NVIDIA SMI/AMD tools/LibreHardwareMonitor."),
        })
        if g.get("CurrentHorizontalResolution") or g.get("CurrentVerticalResolution"):
            displays.append({
                "resolution": field("Resolution", f"{g.get('CurrentHorizontalResolution')} x {g.get('CurrentVerticalResolution')}", method="Win32_VideoController"),
                "refresh_rate": field("Refresh Rate", g.get("CurrentRefreshRate"), unit="Hz", method="Win32_VideoController"),
                "source_gpu": field("Source GPU", g.get("Name"), method="Win32_VideoController"),
                "panel_model": restricted("Panel Model", "Requires EDID parsing via registry/WMI/vendor APIs."),
            })
    data["gpu"] = {"devices": gpus}
    data["display"] = {"displays": displays}

    # Battery
    batt0 = ensure_list(batt)[0] if ensure_list(batt) else {}
    data["battery"] = {
        "present": field("Battery Present", bool(batt0), method="Win32_Battery"),
        "name": field("Battery Name", batt0.get("Name") if batt0 else None, method="Win32_Battery"),
        "manufacturer": field("Battery Manufacturer", batt0.get("Manufacturer") if batt0 else None, method="Win32_Battery"),
        "percentage": field("Battery Percentage", batt0.get("EstimatedChargeRemaining") if batt0 else None, unit="%", method="Win32_Battery"),
        "status": field("Battery Status", batt0.get("BatteryStatus") if batt0 else None, method="Win32_Battery"),
        "design_capacity_mwh": field("Design Capacity", battery_xml.get("DesignCapacity") or batt0.get("DesignCapacity") if batt0 else battery_xml.get("DesignCapacity"), unit="mWh", method="powercfg /batteryreport + Win32_Battery"),
        "full_charge_capacity_mwh": field("Full Charge Capacity", battery_xml.get("FullChargeCapacity") or batt0.get("FullChargeCapacity") if batt0 else battery_xml.get("FullChargeCapacity"), unit="mWh", method="powercfg /batteryreport + Win32_Battery"),
        "cycle_count": field("Cycle Count", battery_xml.get("CycleCount"), method="powercfg /batteryreport"),
    }

    # Network
    adapters = []
    for n in ensure_list(net):
        if not isinstance(n, dict):
            continue
        adapters.append({
            "name": field("Adapter Name", n.get("Name"), method="Win32_NetworkAdapter"),
            "manufacturer": field("Manufacturer", n.get("Manufacturer"), method="Win32_NetworkAdapter"),
            "type": field("Adapter Type", n.get("AdapterType"), method="Win32_NetworkAdapter"),
            "enabled": field("Enabled", n.get("NetEnabled"), method="Win32_NetworkAdapter"),
            "speed_mbps": field("Speed", round((safe_float(n.get("Speed")) or 0) / 1_000_000, 2) if n.get("Speed") else None, unit="Mbps", method="Win32_NetworkAdapter"),
            "mac_address": field("MAC Address", n.get("MACAddress"), method="Win32_NetworkAdapter"),
            "service": field("Driver Service", n.get("ServiceName"), method="Win32_NetworkAdapter"),
        })
    data["network"] = {"adapters": adapters}

    # Motherboard/BIOS/Security
    data["motherboard"] = {
        "manufacturer": field("Motherboard Manufacturer", board.get("Manufacturer"), method="Win32_BaseBoard"),
        "model": field("Motherboard Model", board.get("Product"), method="Win32_BaseBoard"),
        "version": field("Motherboard Version", board.get("Version"), method="Win32_BaseBoard"),
        "serial_number": field("Motherboard Serial", board.get("SerialNumber"), method="Win32_BaseBoard"),
        "bios_vendor": field("BIOS Vendor", bios.get("Manufacturer"), method="Win32_BIOS"),
        "bios_version": field("BIOS Version", bios.get("SMBIOSBIOSVersion") or bios.get("Version"), method="Win32_BIOS"),
        "bios_release_date": field("BIOS Release Date", bios.get("ReleaseDate"), method="Win32_BIOS"),
    }

    secure_boot_value = None
    secure_boot_source = "detected"
    secure_boot_reason = ""
    if secure_boot_raw.strip().lower() == "true":
        secure_boot_value = True
    elif secure_boot_raw.strip().lower() == "false":
        secure_boot_value = False
    else:
        secure_boot_source = "restricted"
        secure_boot_reason = "Confirm-SecureBootUEFI not supported or not permitted on this system."
    data["security"] = {
        "secure_boot": field("Secure Boot", secure_boot_value, source=secure_boot_source, method="Confirm-SecureBootUEFI", reason=secure_boot_reason),
        "tpm_present": field("TPM Present", tpm.get("TpmPresent") if isinstance(tpm, dict) else None, method="Get-Tpm"),
        "tpm_ready": field("TPM Ready", tpm.get("TpmReady") if isinstance(tpm, dict) else None, method="Get-Tpm"),
        "tpm_enabled": field("TPM Enabled", tpm.get("TpmEnabled") if isinstance(tpm, dict) else None, method="Get-Tpm"),
        "tpm_manufacturer": field("TPM Manufacturer", tpm.get("ManufacturerIdTxt") if isinstance(tpm, dict) else None, method="Get-Tpm"),
        "tpm_spec_version": field("TPM Spec Version", tpm.get("SpecVersion") if isinstance(tpm, dict) else None, method="Get-Tpm"),
        "firewall_profiles": field("Firewall Profiles", firewall, method="Get-NetFirewallProfile"),
        "antivirus_products": field("Antivirus Products", antivirus, method="SecurityCenter2 AntiVirusProduct"),
        "disk_encryption": restricted("Disk Encryption", "BitLocker status requires manage-bde/Get-BitLockerVolume; not enabled in this basic no-admin scan."),
    }

    # Chipset strict
    evidence_slim = []
    for dev in chipset_list[:30]:
        if isinstance(dev, dict):
            evidence_slim.append({
                "name": dev.get("Name"),
                "manufacturer": dev.get("Manufacturer"),
                "status": dev.get("Status"),
                "service": dev.get("Service"),
            })
    data["chipset"] = {
        "name": field("Chipset Name", chipset_name_direct, method="Win32_PnPEntity name contains 'chipset'", reason="No direct chipset device name was exposed by Windows PnP." if not chipset_name_direct else ""),
        "manufacturer": field("Chipset Manufacturer", chipset_mfr_direct, method="Win32_PnPEntity", reason="No direct chipset manufacturer was exposed." if not chipset_mfr_direct else ""),
        "series": restricted("Chipset Series", "Do not infer exact chipset series unless exposed by PnP/SMBIOS or imported from vendor database."),
        "platform_type": field("Platform Type", platform_type, method="Win32_SystemEnclosure/ComputerSystem", source="detected" if platform_type else "not_available", reason="Platform type not exposed." if not platform_type else ""),
        "platform_generation": estimated("Platform Generation", platform_gen, "Estimated from detected CPU model; chipset was not directly identified.") if platform_gen else na("Platform Generation", "Could not safely infer generation without direct chipset or CPU platform evidence."),
        "supported_cpu_family": estimated("Supported CPU Family", platform_gen, "Inferred from detected CPU model currently installed; not full motherboard CPU support list.") if platform_gen else restricted("Supported CPU Family", "Requires motherboard/chipset documentation or vendor database."),
        "supported_ram_type": restricted("Supported RAM Type", "Requires SMBIOS quality/vendor specs. RAM module raw SMBIOS codes are shown under RAM page when available."),
        "max_ram_support": restricted("Maximum RAM Support", "Requires motherboard/chipset vendor documentation or SMBIOS memory array data."),
        "pcie_generation": restricted("PCIe Generation", "Requires chipset/controller PCI capability enumeration, lspci-like data, or vendor specs."),
        "pcie_lanes": restricted("PCIe Lanes", "Requires CPU/chipset datasheet or privileged PCIe capability enumeration."),
        "sata_support": field("SATA Controller Evidence", [x for x in evidence_slim if re.search("SATA|AHCI", str(x.get("name")), re.I)] or None, method="Win32_PnPEntity"),
        "nvme_m2_support": estimated("NVMe / M.2 Support", any(str((p or {}).get("BusType", "")).lower() == "nvme" for p in phys_list), "Estimated from detected NVMe storage bus. It proves current NVMe device exists, not full slot capability.") if phys_list else restricted("NVMe / M.2 Support", "Requires storage bus evidence or motherboard specs."),
        "usb_support": field("USB Controller Evidence", [x for x in evidence_slim if re.search("USB", str(x.get("name")), re.I)] or None, method="Win32_PnPEntity"),
        "thunderbolt_support": field("Thunderbolt Evidence", [x for x in evidence_slim if re.search("Thunderbolt", str(x.get("name")), re.I)] or None, method="Win32_PnPEntity"),
        "tpm_support": field("TPM Support", tpm.get("TpmPresent") if isinstance(tpm, dict) else None, method="Get-Tpm"),
        "secure_boot_support": field("Secure Boot Support", secure_boot_value, source=secure_boot_source, method="Confirm-SecureBootUEFI", reason=secure_boot_reason),
        "health": field("Chipset Health", "Not directly measurable", source="detected", method="hardware principle", reason="Chipsets normally do not expose direct health metrics like SSD SMART or battery cycles."),
        "risk": estimated("Chipset Risk", "Needs Review" if not chipset_name_direct else "Low/Review", "Risk is capability-based because chipset health is not directly measurable."),
        "evidence_devices": field("Chipset/Controller Evidence", evidence_slim, method="Win32_PnPEntity"),
    }

    return data


# ----------------------------- macOS scanner ----------------------------------


def sp_json(types: List[str], timeout: int = 30) -> Dict[str, Any]:
    if not shutil.which("system_profiler"):
        return {}
    res = run_cmd(["system_profiler", "-json", *types], timeout=timeout)
    return parse_json_maybe(res["stdout"]) or {}


def mac_scan() -> Dict[str, Any]:
    hw = sp_json(["SPHardwareDataType", "SPMemoryDataType", "SPStorageDataType", "SPDisplaysDataType", "SPPowerDataType", "SPNetworkDataType", "SPThunderboltDataType"], timeout=45)
    hw0 = ensure_list(hw.get("SPHardwareDataType"))[0] if hw.get("SPHardwareDataType") else {}
    cpu_brand = run_cmd(["sysctl", "-n", "machdep.cpu.brand_string"], timeout=5)["stdout"]
    cpu_cores = run_cmd(["sysctl", "-n", "hw.physicalcpu"], timeout=5)["stdout"]
    cpu_threads = run_cmd(["sysctl", "-n", "hw.logicalcpu"], timeout=5)["stdout"]
    mem_bytes = run_cmd(["sysctl", "-n", "hw.memsize"], timeout=5)["stdout"]
    data = {
        "system": {
            "device_name": field("Device Name", socket.gethostname(), method="socket hostname"),
            "manufacturer": field("Manufacturer", "Apple", method="macOS platform"),
            "model": field("Model", hw0.get("machine_model") or hw0.get("machine_name"), method="system_profiler SPHardwareDataType"),
            "platform_type": estimated("Platform Type", "Mobile Laptop Platform" if "Book" in str(hw0.get("machine_name")) else "Desktop Platform", "Estimated from Apple model name."),
            "os_name": field("Operating System", f"macOS {platform.mac_ver()[0]}", method="platform.mac_ver"),
            "architecture": field("Architecture", platform.machine(), method="platform.machine"),
        },
        "cpu": {
            "name": field("CPU Name", cpu_brand or hw0.get("chip_type") or hw0.get("cpu_type"), method="sysctl/system_profiler"),
            "manufacturer": field("CPU Manufacturer", "Apple" if hw0.get("chip_type") else ("Intel" if "Intel" in cpu_brand else None), method="system_profiler/sysctl"),
            "generation": restricted("CPU Generation", "Apple/Intel platform generation requires model mapping; not inferred without vendor database."),
            "physical_cores": field("Physical Cores", safe_int(cpu_cores), method="sysctl hw.physicalcpu"),
            "logical_threads": field("Logical Threads", safe_int(cpu_threads), method="sysctl hw.logicalcpu"),
            "temperature_celsius": restricted("CPU Temperature", "Requires SMC access or privileged sensor utility."),
        },
        "ram": {
            "total_installed_gb": field("Total Installed RAM", bytes_to_gb(mem_bytes), unit="GB", method="sysctl hw.memsize"),
            "modules": field("Memory Modules", hw.get("SPMemoryDataType"), method="system_profiler SPMemoryDataType"),
        },
        "storage": {"drives": field("Storage Devices", hw.get("SPStorageDataType"), method="system_profiler SPStorageDataType")},
        "gpu": {"devices": field("Graphics/Displays", hw.get("SPDisplaysDataType"), method="system_profiler SPDisplaysDataType")},
        "display": {"displays": field("Displays", hw.get("SPDisplaysDataType"), method="system_profiler SPDisplaysDataType")},
        "battery": {"power": field("Battery / Power", hw.get("SPPowerDataType"), method="system_profiler SPPowerDataType")},
        "network": {"adapters": field("Network", hw.get("SPNetworkDataType"), method="system_profiler SPNetworkDataType")},
        "motherboard": {
            "serial_number": field("Serial Number", hw0.get("serial_number"), method="system_profiler SPHardwareDataType"),
            "bios_version": restricted("BIOS/UEFI Version", "macOS does not expose PC BIOS fields like Windows SMBIOS in the same form."),
        },
        "security": {
            "secure_boot": restricted("Secure Boot", "Mac Secure Boot state requires Apple Silicon/iBridge specific checks; not exposed consistently."),
            "tpm_present": restricted("TPM", "Macs do not expose TPM in the PC TPM format; Apple T2/Secure Enclave is different."),
        },
        "chipset": {
            "name": restricted("Chipset Name", "macOS does not expose a PC-style chipset name reliably."),
            "manufacturer": field("Chipset Manufacturer", "Apple" if hw0.get("chip_type") else None, method="system_profiler", reason="Only exposed for Apple Silicon SoC style platforms."),
            "platform_generation": restricted("Platform Generation", "Requires Apple model/SoC mapping database; not guessed."),
            "thunderbolt_support": field("Thunderbolt Evidence", hw.get("SPThunderboltDataType"), method="system_profiler SPThunderboltDataType"),
            "health": field("Chipset Health", "Not directly measurable", method="hardware principle", reason="No direct chipset health metric exists."),
        },
    }
    return data


# ----------------------------- Linux scanner ----------------------------------


def linux_scan() -> Dict[str, Any]:
    lscpu = parse_json_maybe(run_cmd(["lscpu", "-J"], timeout=8)["stdout"]) or {}
    cpu_map = {x.get("field", "").strip().rstrip(":"): x.get("data") for x in lscpu.get("lscpu", []) if isinstance(x, dict)}
    meminfo = {}
    try:
        with open("/proc/meminfo", "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                k, _, v = line.partition(":")
                meminfo[k] = v.strip().split()[0]
    except Exception:
        pass
    os_release = {}
    try:
        with open("/etc/os-release", "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                if "=" in line:
                    k, v = line.strip().split("=", 1)
                    os_release[k] = v.strip('"')
    except Exception:
        pass
    lsblk = parse_json_maybe(run_cmd(["lsblk", "-J", "-O", "-b"], timeout=12)["stdout"]) or {}
    lspci_out = run_cmd(["lspci", "-nn"], timeout=10)["stdout"] if shutil.which("lspci") else ""
    dmidecode_board = parse_json_maybe(run_cmd(["dmidecode", "--type", "2"], timeout=5)["stdout"]) if False else None
    dmi = {}
    for k in ["board_vendor", "board_name", "board_version", "board_serial", "bios_vendor", "bios_version", "bios_date", "product_name", "sys_vendor"]:
        path = f"/sys/class/dmi/id/{k}"
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                dmi[k] = f.read().strip()
        except Exception:
            pass
    chipset_lines = [ln for ln in lspci_out.splitlines() if re.search(r"host bridge|ISA bridge|SMBus|SATA|USB|Thunderbolt|PCI bridge", ln, re.I)]
    chipset_direct = next((ln for ln in chipset_lines if re.search(r"host bridge|ISA bridge|chipset", ln, re.I)), None)
    cpu_name = cpu_map.get("Model name")
    platform_gen = estimate_platform_generation(cpu_name or "")
    data = {
        "system": {
            "device_name": field("Device Name", socket.gethostname(), method="hostname"),
            "manufacturer": field("Manufacturer", dmi.get("sys_vendor"), method="/sys/class/dmi/id"),
            "model": field("Model", dmi.get("product_name"), method="/sys/class/dmi/id"),
            "os_name": field("Operating System", os_release.get("PRETTY_NAME"), method="/etc/os-release"),
            "kernel": field("Kernel", platform.release(), method="platform.release"),
            "architecture": field("Architecture", platform.machine(), method="platform.machine"),
        },
        "cpu": {
            "name": field("CPU Name", cpu_name, method="lscpu"),
            "manufacturer": field("CPU Manufacturer", cpu_map.get("Vendor ID"), method="lscpu"),
            "generation": estimated("CPU Generation", platform_gen, "Estimated from detected CPU model string.") if platform_gen else na("CPU Generation", "Could not safely infer CPU/platform generation."),
            "physical_cores": field("Physical Cores", cpu_map.get("Core(s) per socket"), method="lscpu"),
            "logical_threads": field("Logical Threads", cpu_map.get("CPU(s)"), method="lscpu"),
            "architecture": field("Architecture", cpu_map.get("Architecture"), method="lscpu"),
            "virtualization": field("Virtualization", cpu_map.get("Virtualization"), method="lscpu"),
            "l1_cache": field("L1 Cache", cpu_map.get("L1d cache"), method="lscpu"),
            "l2_cache": field("L2 Cache", cpu_map.get("L2 cache"), method="lscpu"),
            "l3_cache": field("L3 Cache", cpu_map.get("L3 cache"), method="lscpu"),
            "temperature_celsius": restricted("CPU Temperature", "Requires sensors/lm-sensors or privileged thermal zone access."),
        },
        "ram": {
            "total_installed_gb": field("Total Installed RAM", round((safe_float(meminfo.get("MemTotal")) or 0) / 1024 / 1024, 2) if meminfo.get("MemTotal") else None, unit="GB", method="/proc/meminfo"),
            "available_gb": field("Available RAM", round((safe_float(meminfo.get("MemAvailable")) or 0) / 1024 / 1024, 2) if meminfo.get("MemAvailable") else None, unit="GB", method="/proc/meminfo"),
            "modules": restricted("RAM Modules", "Requires dmidecode with root permission."),
        },
        "storage": {"drives": field("Block Devices", lsblk.get("blockdevices"), method="lsblk -J -O -b")},
        "gpu": {"devices": field("GPU/PCI Display Devices", [ln for ln in lspci_out.splitlines() if re.search(r"VGA|3D|Display", ln, re.I)] or None, method="lspci")},
        "display": {"displays": restricted("Display EDID", "Requires Xrandr/Wayland/DRM EDID access depending on session.")},
        "battery": {"present": restricted("Battery", "Use upower/acpi for battery data; not always installed or permissioned.")},
        "network": {"adapters": field("Network PCI Devices", [ln for ln in lspci_out.splitlines() if re.search(r"Ethernet|Network|Wireless", ln, re.I)] or None, method="lspci")},
        "motherboard": {
            "manufacturer": field("Motherboard Manufacturer", dmi.get("board_vendor"), method="/sys/class/dmi/id"),
            "model": field("Motherboard Model", dmi.get("board_name"), method="/sys/class/dmi/id"),
            "version": field("Motherboard Version", dmi.get("board_version"), method="/sys/class/dmi/id"),
            "serial_number": field("Motherboard Serial", dmi.get("board_serial"), method="/sys/class/dmi/id"),
            "bios_vendor": field("BIOS Vendor", dmi.get("bios_vendor"), method="/sys/class/dmi/id"),
            "bios_version": field("BIOS Version", dmi.get("bios_version"), method="/sys/class/dmi/id"),
            "bios_release_date": field("BIOS Release Date", dmi.get("bios_date"), method="/sys/class/dmi/id"),
        },
        "security": {
            "secure_boot": restricted("Secure Boot", "Requires mokutil/efivars permission."),
            "tpm_present": field("TPM Evidence", os.path.exists("/sys/class/tpm/tpm0"), method="/sys/class/tpm"),
        },
        "chipset": {
            "name": field("Chipset/Bridge Evidence", chipset_direct, method="lspci", reason="No host bridge/chipset line exposed by lspci." if not chipset_direct else ""),
            "manufacturer": restricted("Chipset Manufacturer", "Must be read from lspci evidence/vendor IDs or vendor database; not guessed."),
            "platform_generation": estimated("Platform Generation", platform_gen, "Estimated from detected CPU model; exact chipset not guessed.") if platform_gen else restricted("Platform Generation", "Requires chipset/CPU platform evidence."),
            "sata_support": field("SATA Evidence", [ln for ln in chipset_lines if re.search("SATA|AHCI", ln, re.I)] or None, method="lspci"),
            "usb_support": field("USB Evidence", [ln for ln in chipset_lines if re.search("USB", ln, re.I)] or None, method="lspci"),
            "thunderbolt_support": field("Thunderbolt Evidence", [ln for ln in chipset_lines if re.search("Thunderbolt", ln, re.I)] or None, method="lspci"),
            "health": field("Chipset Health", "Not directly measurable", method="hardware principle", reason="No direct chipset health metric exists."),
            "evidence_devices": field("Controller Evidence", chipset_lines, method="lspci"),
        },
    }
    return data


# ----------------------------- aggregation ------------------------------------


def add_positioning_and_recommendations(data: Dict[str, Any]) -> None:
    recs: List[Dict[str, Any]] = []
    positioning: Dict[str, Any] = {}

    # RAM recommendation
    ram_gb = ((data.get("ram") or {}).get("total_installed_gb") or {}).get("value")
    if ram_gb is not None:
        positioning["ram"] = component_tier("ram_size_gb", ram_gb, data)
        if safe_float(ram_gb) is not None and safe_float(ram_gb) < 16:
            recs.append({
                "component": "RAM",
                "priority": "Medium" if safe_float(ram_gb) >= 8 else "High",
                "title": "Consider RAM upgrade",
                "reason": f"Detected RAM is {ram_gb} GB. 16 GB or higher is better for modern multitasking and development.",
                "evidence": "detected",
            })
    else:
        positioning["ram"] = {"tier": "Unknown", "basis": "RAM capacity not detected."}

    # Storage recommendations based on bus/media evidence
    storage_text = json.dumps(data.get("storage", {}), default=str).lower()
    if "nvme" in storage_text:
        positioning["storage"] = component_tier("storage_type", "NVMe", data)
    elif "ssd" in storage_text:
        positioning["storage"] = component_tier("storage_type", "SSD", data)
    elif "hdd" in storage_text or "hard disk" in storage_text:
        positioning["storage"] = component_tier("storage_type", "HDD", data)
        recs.append({
            "component": "Storage",
            "priority": "High",
            "title": "Upgrade to SSD/NVMe",
            "reason": "Detected storage evidence suggests HDD/rotational media. SSD/NVMe gives much faster boot and app loading.",
            "evidence": "detected",
        })
    else:
        positioning["storage"] = {"tier": "Unknown", "basis": "Storage media type not detected."}

    # Security recommendations
    sec = data.get("security", {})
    sb = (sec.get("secure_boot") or {}).get("value")
    tpm = (sec.get("tpm_present") or {}).get("value")
    if sb is False:
        recs.append({"component": "Security", "priority": "Medium", "title": "Enable Secure Boot", "reason": "Secure Boot is detected as disabled.", "evidence": "detected"})
    if tpm is False:
        recs.append({"component": "Security", "priority": "Medium", "title": "TPM not detected", "reason": "TPM is needed for stronger enterprise security posture and Windows 11 readiness.", "evidence": "detected"})

    # Chipset no-fake note
    chip = data.get("chipset", {})
    chip_name = (chip.get("name") or {}).get("value")
    if not chip_name:
        recs.append({
            "component": "Chipset",
            "priority": "Info",
            "title": "Chipset name not directly exposed",
            "reason": "Exact chipset name was not exposed by the OS. The app shows controller evidence and estimated platform only when supported by detected CPU/motherboard data.",
            "evidence": "not_available",
        })

    data["hardware_positioning"] = positioning
    data["recommendations"] = recs
    data["data_accuracy_policy"] = {
        "no_fake_specs": True,
        "statement": "Every value is either detected, estimated with reason, restricted, or not available. Missing specs are never fabricated.",
    }

    # Confidence summary count fields recursively
    counts: Dict[str, int] = {}

    def walk(x: Any) -> None:
        if isinstance(x, dict):
            if "label" in x and "source" in x:
                counts[x.get("source", "unknown")] = counts.get(x.get("source", "unknown"), 0) + 1
            else:
                for v in x.values():
                    walk(v)
        elif isinstance(x, list):
            for v in x:
                walk(v)

    walk(data)
    data["confidence_summary"] = {**counts, "total_fields": sum(counts.values())}


def scan_all() -> Dict[str, Any]:
    start = time.time()
    base: Dict[str, Any] = {
        "agent": {
            "name": "SystemLens Local Scanner Agent",
            "version": AGENT_VERSION,
            "timestamp": now_iso(),
            "host": socket.gethostname(),
            "os_family": platform.system(),
            "python": sys.version.split()[0],
        }
    }
    try:
        sysname = platform.system().lower()
        if sysname == "windows":
            details = scan_windows()
        elif sysname == "darwin":
            details = mac_scan()
        elif sysname == "linux":
            details = linux_scan()
        else:
            details = {"error": f"Unsupported OS: {platform.system()}"}
        base.update(details)
        add_positioning_and_recommendations(base)
        base["agent"]["duration_seconds"] = round(time.time() - start, 2)
        base["ok"] = True
    except Exception as e:
        base["ok"] = False
        base["error"] = str(e)
        base["traceback"] = traceback.format_exc()
    return base


# ----------------------------- HTTP server ------------------------------------


class Handler(BaseHTTPRequestHandler):
    server_version = "SystemLensAgent/1.0"

    def _cors(self) -> None:
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
        # Required by Chromium Private Network Access when an HTTPS dashboard
        # hosted on Netlify/Vercel calls http://127.0.0.1 on the user's computer.
        self.send_header("Access-Control-Allow-Private-Network", "true")
        self.send_header("Cache-Control", "no-store")

    def _json(self, status: int, obj: Any) -> None:
        body = json.dumps(obj, ensure_ascii=False, indent=2, default=str).encode("utf-8")
        self.send_response(status)
        self._cors()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self) -> None:  # noqa: N802
        self.send_response(204)
        self._cors()
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        path = urllib.parse.urlparse(self.path).path
        if path in ("/", "/api/health"):
            self._json(200, {"ok": True, "agent": "SystemLens Local Scanner Agent", "version": AGENT_VERSION, "time": now_iso()})
        elif path == "/api/scan":
            self._json(200, scan_all())
        else:
            self._json(404, {"ok": False, "error": "Not found", "available": ["/api/health", "/api/scan"]})

    def log_message(self, fmt: str, *args: Any) -> None:
        sys.stderr.write("[%s] %s\n" % (self.log_date_time_string(), fmt % args))


def main() -> None:
    parser = argparse.ArgumentParser(description="SystemLens Local Scanner Agent")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host. Keep 127.0.0.1 for security.")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="Port to listen on.")
    parser.add_argument("--once", action="store_true", help="Print one JSON scan and exit.")
    parser.add_argument("--out", default="", help="Write one JSON scan to file and exit.")
    args = parser.parse_args()

    if args.once or args.out:
        result = scan_all()
        if args.out:
            with open(args.out, "w", encoding="utf-8") as f:
                json.dump(result, f, ensure_ascii=False, indent=2, default=str)
            print(f"Wrote {args.out}")
        else:
            print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
        return

    httpd = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"SystemLens Local Scanner Agent {AGENT_VERSION}")
    print(f"Listening on http://{args.host}:{args.port}")
    print("Open your hosted SystemLens dashboard and click: Connect Local Agent")
    print("Press Ctrl+C to stop.")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
