#!/usr/bin/env python3
"""
HOMEPORT NAS Monitor
====================
A zero-dependency, read-only NAS status collector and web server.

It collects:
  * CPU / memory / load / uptime
  * hwmon temperatures, fans, NVIDIA or AMD GPU data
  * ZFS pool capacity, health, scrub state, datasets and ARC statistics
  * per-disk SMART health (smartctl -j), including failing attributes
  * system services and optional APC UPS data
  * a rolling 5-minute history (60 points) for the web charts

The HTTP API returns JSON at /api/status. Static files are served from the
project root. No endpoint writes to the host.

Usage:
    sudo python3 server/nas_monitor.py --host 0.0.0.0 --port 8090

Only the Python standard library is required. `smartctl`, `zpool`, `zfs`,
`lsblk`, `nvidia-smi`, `ip`, `dmidecode`, `systemctl` and `apcaccess` are used
when present; missing tools degrade the corresponding section gracefully.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import mimetypes
import os
import platform
import re
import shutil
import signal
import socket
import storage_scan
import subprocess
import sys
import tempfile
import threading
import time
import uuid
import urllib.error
import urllib.request
from collections import Counter, deque
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlparse

BASE_DIR = Path(__file__).resolve().parent.parent
ASSETS_DIR = BASE_DIR / "assets"
VERSION = "1.2.14"
DEFAULT_INTERVAL = 5
DEFAULT_SMART_INTERVAL = 30
DEFAULT_STORAGE_INTERVAL = 30
STORAGE_SCAN_TIMEOUT = 15.0
DOCKER_MAX_RESPONSE = 8 * 1024 * 1024
MAX_CLIENTS = 32
# Absolute wall-clock budget for reading a request line and its headers.
# The socket timeout below only limits a single blocking operation, so a
# client trickling bytes could otherwise keep a handler thread forever.
HTTP_HEADER_TIMEOUT = 15.0
COMMAND_ENV = dict(os.environ, LC_ALL="C", LANG="C")
NOTIFY_REPEAT_SECONDS = 6 * 60 * 60
NOTIFY_DAILY_HOUR = 8
NOTIFY_RETRY_SECONDS = 60
NOTIFY_TEXT_LIMIT = 1900
NOTIFY_SEVERITIES = ("warning", "critical")
SLOW_ALERT_PREFIXES = (
    "smart:disk:",
    "zfs:pool:",
    "storage:md:",
    "ups:",
    "thermal:disk:",
)
# D-002: 磁盘身份与移除确认参数。
STATE_SCHEMA_VERSION = 2
LEGACY_STATE_DIRNAME = "legacy-v1"
MISSING_SCAN_CONFIRMATIONS = 3
DISK_ID_RE = re.compile(r"disk-[0-9a-f]{12}")
MD_ID_RE = re.compile(r"md-[A-Za-z0-9:_.-]{1,128}")
GENERIC_ALERT_KEYS = {"system:warming", "zfs:no-pools", "smart:no-data", "smart:unavailable", "thermal:no-sensors"}
POOL_IO_KSTAT_ROOT = Path("/proc/spl/kstat/zfs")
POOL_IO_IOSTAT_FIELDS = (
    "arc_read_bytes",
    "arc_write_bytes",
    "direct_read_bytes",
    "direct_write_bytes",
)

DEFAULT_SERVICES = [
    ("SMB", "smbd"),
    ("NFS", "nfs-server"),
    ("Docker", "docker"),
    ("Plex", "plexmediaserver"),
    ("Tailscale", "tailscaled"),
]

CPU_HWMON_NAMES = {"k10temp", "coretemp", "zenpower", "cpu_thermal", "soc_thermal", "cpu"}
GPU_HWMON_NAMES = {"amdgpu", "nouveau", "nvidia", "i915", "xe", "radeon"}
# Aspeed BMC 的显卡/hwmon 不属于显卡或温度展示范围，直接跳过。
IGNORED_HWMON_PREFIXES = ("aspeed",)
DIMM_HWMON_NAMES = {"jc42", "spd5118"}
SMART_KEY_ATTRS = {1, 5, 9, 10, 12, 160, 184, 187, 188, 190, 194, 196, 197, 198, 199, 231, 232, 233, 241}
# 只有这些“坏道 / 坏块”属性会参与健康告警。
SMART_CRITICAL_ATTRS = {5, 160, 184, 187, 197, 198}
# CRC 和重分配事件属于历史记录，只展示，不参与告警。
SMART_HISTORY_ATTRS = {196, 199}
SMART_ATTR_NAMES = {
    1: "读取错误率",
    5: "重分配扇区",
    9: "通电时间",
    10: "主轴重试次数",
    12: "通电次数",
    160: "不可纠正错误",
    184: "端到端错误",
    187: "已报告不可纠正错误",
    188: "命令超时",
    190: "气流温度",
    194: "温度",
    196: "重分配事件",
    197: "待映射扇区",
    198: "离线不可纠正",
    199: "接口 CRC 错误",
    231: "SSD 剩余寿命",
    232: "可用备用空间",
    233: "介质磨损指示",
    241: "累计写入量",
}
SMART_HISTORY_NOTES = {
    196: "历史重分配事件，不等同于当前坏道数",
    199: "SATA 链路历史 CRC 错误，通常与线材或背板有关",
}
NVME_ATTR_CODES = {
    "critical_warning": "01",
    "temperature": "02",
    "available_spare": "03",
    "available_spare_threshold": "04",
    "percentage_used": "05",
    "media_errors": "0E",
    "num_err_log_entries": "0F",
}
NVME_CRITICAL_LABELS = {
    0: "可用备用空间低于阈值",
    1: "温度超过阈值",
    2: "可靠性下降",
    3: "进入只读模式",
    4: "易失内存备份失败",
    5: "持久内存区域只读",
}
SMART_NON_NUMERIC_CODES = {
    "error_log": "LOG",
    "overall": "OVR",
    "num_err_log_entries": "0F",
    "unsafe_shutdowns": "0C",
}
# Remember which smartctl pass-through type worked, so USB bridges are not
# probed with all four types on every SMART cycle.
_SMART_TYPE_CACHE: dict[str, str] = {}
_SMART_TYPE_CACHE_LOCK = threading.Lock()


def smart_type_cache_get(device: str) -> str | None:
    with _SMART_TYPE_CACHE_LOCK:
        return _SMART_TYPE_CACHE.get(device)


def smart_type_cache_set(device: str, device_type: str) -> None:
    with _SMART_TYPE_CACHE_LOCK:
        _SMART_TYPE_CACHE[device] = device_type


def smart_type_cache_discard(device: str) -> None:
    with _SMART_TYPE_CACHE_LOCK:
        _SMART_TYPE_CACHE.pop(device, None)


def smart_type_cache_prune(present_devices: set[str]) -> None:
    """Drop cached pass-through types for devices that are no longer present."""
    with _SMART_TYPE_CACHE_LOCK:
        for device in list(_SMART_TYPE_CACHE):
            if device not in present_devices:
                _SMART_TYPE_CACHE.pop(device, None)

# Single source for temperature alert levels. Frontend renders these severities
# instead of keeping a second copy of the thresholds.
TEMP_LIMITS = {
    "cpu": (80.0, 90.0),
    "gpu": (80.0, 88.0),
    "hdd": (46.0, 53.0),
    "ssd": (60.0, 70.0),
    "nvme": (70.0, 80.0),
    "dimm": (80.0, 85.0),
}


def temperature_severity(kind: str | None, value) -> str | None:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    limits = TEMP_LIMITS.get(str(kind or ""))
    if not limits:
        return None
    warning, critical = limits
    if number >= critical:
        return "critical"
    if number >= warning:
        return "warning"
    return "ok"


# ---------------------------------------------------------------------------
# small utilities
# ---------------------------------------------------------------------------


def command_path(name: str) -> str | None:
    found = shutil.which(name)
    if found:
        return found
    for prefix in ("/sbin", "/usr/sbin"):
        candidate = Path(prefix) / name
        if candidate.is_file():
            return str(candidate)
    return None


def normalize_host_header(value: str) -> str:
    """Return the hostname part of a Host header (ports and brackets removed)."""
    text = str(value or "").strip().lower()
    if not text:
        return ""
    if text.startswith("["):
        end = text.find("]")
        if end <= 1:
            return ""
        host = text[1:end]
        rest = text[end + 1:]
        if rest and not re.fullmatch(r":\d+", rest):
            return ""
        return host
    if text.count(":") == 1:
        host, port = text.rsplit(":", 1)
        if port.isdigit():
            return host
    return text


def parse_allowed_hosts(value) -> set[str]:
    if value is None:
        return set()
    items = re.split(r"[,;\s]+", value) if isinstance(value, str) else [str(item) for item in value]
    return {host for host in (normalize_host_header(item) for item in items) if host}


def host_header_allowed(host_header: str, allowed: set[str]) -> bool:
    if not allowed:
        return True
    return normalize_host_header(host_header) in allowed


def run(args: list[str], timeout: float = 4.0) -> tuple[int, str, str]:
    """Run a fixed argument list without a shell. Never raises."""
    try:
        proc = subprocess.run(
            args,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            timeout=timeout,
            check=False,
            env=COMMAND_ENV,
        )
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except (FileNotFoundError, PermissionError, subprocess.TimeoutExpired, OSError) as exc:
        return 127, "", str(exc)


def read_text(path: str | Path) -> str:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace").strip()
    except (OSError, ValueError):
        return ""


def read_int(path: str | Path) -> int | None:
    text = read_text(path)
    if not text:
        return None
    try:
        return int(text)
    except (TypeError, ValueError):
        try:
            return int(float(text))
        except (TypeError, ValueError):
            return None


def as_int(value, default=None):
    try:
        if value is None or value == "":
            return default
        return int(float(value))
    except (TypeError, ValueError, OverflowError):
        return default


def as_float(value, default=None):
    try:
        if value is None or value == "":
            return default
        return float(value)
    except (TypeError, ValueError, OverflowError):
        return default


def smart_raw_int(value):
    """SMART raw.value is usually an int, occasionally a string like '8 (0 0)'."""
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str):
        match = re.match(r"\s*(-?\d+)", value)
        if match:
            return int(match.group(1))
    return None


def smart_code(attr_id) -> str | None:
    """Format a SMART item id as two-digit uppercase hex (197 -> C5, 0E stays 0E)."""
    if isinstance(attr_id, str):
        if attr_id in NVME_ATTR_CODES:
            return NVME_ATTR_CODES[attr_id]
        if attr_id in SMART_NON_NUMERIC_CODES:
            return SMART_NON_NUMERIC_CODES[attr_id]
    try:
        numeric = int(attr_id)
    except (TypeError, ValueError):
        return None
    return f"{numeric:02X}"


def iso_now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def iso_at(timestamp) -> str | None:
    try:
        value = float(timestamp)
    except (TypeError, ValueError):
        return None
    if value <= 0:
        return None
    return datetime.fromtimestamp(value).astimezone().isoformat(timespec="seconds")


def _parse_iso_timestamp(value) -> float | None:
    if isinstance(value, (int, float)):
        return float(value) or None
    if not value:
        return None
    try:
        return datetime.fromisoformat(str(value)).timestamp()
    except (TypeError, ValueError, OSError):
        return None


def _freshness_state(raw, now: float | None = None) -> dict:
    """Evaluate data freshness from the timestamps stored in snapshot meta."""
    now = time.time() if now is None else float(now)
    if not isinstance(raw, dict) or not raw:
        return {
            "level": "ok",
            "fastStale": False,
            "slowStale": False,
            "smartReady": True,
            "fastAgeSeconds": None,
            "slowAgeSeconds": None,
        }

    fast_at = _parse_iso_timestamp(raw.get("fastAt"))
    slow_attempt_at = _parse_iso_timestamp(raw.get("slowAttemptAt"))
    slow_at = _parse_iso_timestamp(raw.get("slowAt"))
    fast_max = max(15, int(as_float(raw.get("fastMaxAgeSeconds"), 15) or 15))
    slow_max = max(30, int(as_float(raw.get("slowMaxAgeSeconds"), 90) or 90))
    smart_ready = bool(raw.get("smartReady", True))

    fast_age = max(0.0, now - fast_at) if fast_at is not None else None
    slow_age = max(0.0, now - slow_at) if slow_at is not None else None
    fast_stale = fast_at is None or now - fast_at > fast_max
    if smart_ready:
        slow_stale = slow_at is None or now - slow_at > slow_max
    elif slow_attempt_at is not None:
        slow_stale = now - slow_attempt_at > slow_max
    else:
        slow_stale = False

    if fast_stale:
        level = "stale"
    elif smart_ready:
        level = "degraded" if slow_stale else "ok"
    else:
        level = "degraded" if slow_stale else "warming"

    return {
        "level": level,
        "fastStale": fast_stale,
        "slowStale": slow_stale,
        "smartReady": smart_ready,
        "fastAgeSeconds": round(fast_age, 1) if fast_age is not None else None,
        "slowAgeSeconds": round(slow_age, 1) if slow_age is not None else None,
        "fastMaxAgeSeconds": fast_max,
        "slowMaxAgeSeconds": slow_max,
    }


def decorate_snapshot_freshness(snapshot: dict, now: float | None = None) -> dict:
    """Return a copy of snapshot with freshness evaluated at request time."""
    data = dict(snapshot)
    meta = dict(snapshot.get("meta") or {})
    raw = meta.get("freshness")
    if isinstance(raw, dict) and raw:
        freshness = dict(raw)
        freshness.update(_freshness_state(raw, now))
        meta["freshness"] = freshness
    data["meta"] = meta
    return data


def safe_percent(value, total) -> float:
    try:
        total_value = float(total)
        if total_value <= 0:
            return 0.0
        return max(0.0, min(100.0, float(value) / total_value * 100.0))
    except (TypeError, ValueError):
        return 0.0


def rate(hits, misses) -> float | None:
    try:
        total = int(hits) + int(misses)
        if total <= 0:
            return None
        return round(int(hits) / total * 100.0, 1)
    except (TypeError, ValueError):
        return None


def interval_hit_rate(previous, hits, misses) -> float | None:
    """Hit rate for the interval between two cumulative arcstats samples."""
    if previous is None or hits is None or misses is None:
        return None
    previous_hits, previous_misses = previous
    try:
        delta_hits = int(hits) - int(previous_hits)
        delta_misses = int(misses) - int(previous_misses)
    except (TypeError, ValueError):
        return None
    if delta_hits < 0 or delta_misses < 0:
        return None
    return rate(delta_hits, delta_misses)


# ---------------------------------------------------------------------------
# CPU, memory, uptime
# ---------------------------------------------------------------------------


class CpuTracker:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._previous = None

    @staticmethod
    def _read() -> tuple[tuple[int, ...], dict[str, tuple[int, ...]]]:
        text = read_text("/proc/stat")
        total = None
        cores: dict[str, tuple[int, ...]] = {}
        for line in text.splitlines():
            if not line.startswith("cpu"):
                continue
            parts = line.split()
            if len(parts) < 5:
                continue
            values = tuple(as_int(item, 0) or 0 for item in parts[1:9])
            if parts[0] == "cpu":
                total = values
            elif parts[0][3:].isdigit():
                cores[parts[0]] = values
        return total or tuple(), cores

    def sample(self) -> dict:
        with self._lock:
            if self._previous is None:
                # Keep the first reading as the baseline and take a second
                # reading after a short interval, otherwise the first sample
                # compares a reading with itself and reports 0.0% CPU.
                self._previous = self._read()
                time.sleep(0.2)
                current = self._read()
            else:
                current = self._read()
                if self._previous[0] and sum(current[0]) <= sum(self._previous[0]):
                    time.sleep(0.15)
                    current = self._read()

            previous = self._previous
            self._previous = current
            overall = self._delta(previous[0], current[0])
            cores = []
            for name in sorted(current[1], key=lambda item: int(item[3:]) if item[3:].isdigit() else 0):
                if name in previous[1]:
                    cores.append(self._delta(previous[1][name], current[1][name]))
            return {
                "usage": round(overall["usage"], 1),
                "user": round(overall["user"], 1),
                "system": round(overall["system"], 1),
                "iowait": round(overall["iowait"], 1),
                "perCore": [round(item["usage"], 1) for item in cores],
            }

    @staticmethod
    def _delta(before, after) -> dict:
        if not before or not after:
            return {"usage": 0.0, "user": 0.0, "system": 0.0, "iowait": 0.0}
        values_before = list(before) + [0] * max(0, 8 - len(before))
        values_after = list(after) + [0] * max(0, 8 - len(after))
        deltas = [max(0, values_after[i] - values_before[i]) for i in range(8)]
        total = sum(deltas)
        if total <= 0:
            return {"usage": 0.0, "user": 0.0, "system": 0.0, "iowait": 0.0}
        idle = deltas[3] + deltas[4]
        user = deltas[0] + deltas[1]
        system = deltas[2] + deltas[5] + deltas[6]
        return {
            "usage": max(0.0, min(100.0, (total - idle) / total * 100.0)),
            "user": user / total * 100.0,
            "system": system / total * 100.0,
            "iowait": deltas[4] / total * 100.0,
        }


class RaplTracker:
    """Compute Intel RAPL package power from the cumulative energy counter."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._previous = None
        self._path = self._find_path()
        self._max_range = read_int(self._path.parent / "max_energy_range_uj") if self._path else None

    @staticmethod
    def _find_path() -> Path | None:
        candidates = sorted(Path("/sys/class/powercap").glob("intel-rapl:[0-9]*/energy_uj"))
        for path in candidates:
            name = read_text(path.parent / "name").lower()
            if "package" in name or ":0" in path.parent.name:
                return path
        return candidates[0] if candidates else None

    def sample(self) -> float | None:
        if not self._path:
            return None
        value = read_int(self._path)
        if value is None:
            return None
        now = time.monotonic()
        with self._lock:
            watts = None
            if self._previous is not None:
                previous_value, previous_time = self._previous
                delta = value - previous_value
                if delta < 0 and self._max_range:
                    delta += self._max_range
                elapsed = max(0.05, now - previous_time)
                if delta >= 0:
                    watts = delta / 1_000_000.0 / elapsed
            self._previous = (value, now)
        return round(watts, 1) if watts is not None else None


def collect_cpu(tracker: CpuTracker) -> dict:
    info_text = read_text("/proc/cpuinfo")
    model = ""
    mhz_values = []
    core_keys = set()
    physical_id = None
    for line in info_text.splitlines():
        if ":" not in line:
            continue
        key, value = [part.strip() for part in line.split(":", 1)]
        if key == "model name" and not model:
            model = value
        elif key in ("Hardware", "Processor") and not model:
            model = value
        elif key == "cpu MHz":
            mhz_values.append(as_float(value))
        elif key == "physical id":
            physical_id = value
        elif key == "core id":
            core_keys.add((physical_id, value))

    threads = os.cpu_count() or len(mhz_values) or 1
    cores = len(core_keys) if core_keys else threads

    frequencies = []
    for path in sorted(Path("/sys/devices/system/cpu").glob("cpu[0-9]*/cpufreq/scaling_cur_freq")):
        value = read_int(path)
        if value:
            frequencies.append(value / 1_000_000.0)
    current_ghz = round(sum(frequencies) / len(frequencies), 2) if frequencies else None

    max_freq = read_int("/sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq")
    max_ghz = round(max_freq / 1_000_000.0, 2) if max_freq else (round(max(mhz_values) / 1000.0, 2) if mhz_values else None)

    try:
        load = list(os.getloadavg())
    except OSError:
        load = []

    try:
        processes = len([name for name in os.listdir("/proc") if name.isdigit()])
    except OSError:
        processes = None

    sample = tracker.sample()
    cpu = {
        "model": model or platform.processor() or "Unknown CPU",
        "cores": cores,
        "threads": threads,
        "baseGhz": None,
        "maxGhz": max_ghz,
        "currentGhz": current_ghz,
        "usage": sample["usage"],
        "user": sample["user"],
        "system": sample["system"],
        "iowait": sample["iowait"],
        "load": [round(value, 2) for value in load[:3]],
        "temperature": None,
        "perCore": sample["perCore"],
        "processes": processes,
    }
    return cpu


def collect_memory() -> dict:
    values: dict[str, int] = {}
    for line in read_text("/proc/meminfo").splitlines():
        if ":" not in line:
            continue
        key, rest = line.split(":", 1)
        parts = rest.strip().split()
        if parts:
            values[key] = (as_int(parts[0], 0) or 0) * 1024

    total = values.get("MemTotal", 0)
    available = values.get("MemAvailable")
    if available is None:
        available = values.get("MemFree", 0) + values.get("Buffers", 0) + values.get("Cached", 0)
    used = max(0, total - available)
    cached = values.get("Cached", 0) + values.get("SReclaimable", 0)
    return {
        "totalBytes": total,
        "usedBytes": used,
        "availableBytes": available,
        "cachedBytes": cached,
        "buffersBytes": values.get("Buffers", 0),
        "swapTotalBytes": values.get("SwapTotal", 0),
        "swapUsedBytes": max(0, values.get("SwapTotal", 0) - values.get("SwapFree", 0)),
        "arcBytes": None,
        "percent": round(safe_percent(used, total), 1) if total > 0 else None,
        "type": "",
        "modules": None,
    }


def collect_uptime() -> tuple[int, str]:
    parts = read_text("/proc/uptime").split()
    value = as_float(parts[0]) if parts else None
    if value is None:
        return 0, iso_now()
    boot = datetime.fromtimestamp(time.time() - value).astimezone().isoformat(timespec="seconds")
    return int(value), boot


def collect_memory_hardware(memory: dict) -> None:
    dmidecode = command_path("dmidecode")
    if not dmidecode:
        return
    code, output, _ = run([dmidecode, "-t", "memory"], timeout=4)
    if code != 0 or not output:
        return
    count = 0
    memory_type = ""
    speed = ""
    ecc = False
    for block in re.split(r"\n\s*\n", output):
        if "Memory Device" not in block:
            continue
        size_match = re.search(r"^\s*Size:\s*(.+)$", block, re.MULTILINE)
        if not size_match or "No Module Installed" in size_match.group(1) or "Unknown" in size_match.group(1):
            continue
        count += 1
        type_match = re.search(r"^\s*Type:\s*(.+)$", block, re.MULTILINE)
        if type_match and not memory_type:
            memory_type = type_match.group(1).strip()
        speed_match = re.search(r"^\s*(?:Configured Memory Speed|Speed):\s*(\d+)", block, re.MULTILINE)
        if speed_match and not speed:
            speed = speed_match.group(1)
        ecc_match = re.search(r"Error Correction Type:\s*(.+)", block)
        if ecc_match and ecc_match.group(1).strip().lower() not in ("none", "unknown", ""):
            ecc = True
    if count:
        memory["modules"] = count
        label = memory_type or "内存"
        if ecc and "ECC" not in label.upper():
            label += " ECC"
        if speed:
            label += " " + speed
        memory["type"] = label


# ---------------------------------------------------------------------------
# ZFS
# ---------------------------------------------------------------------------


def collect_arc() -> dict:
    text = read_text("/proc/spl/kstat/zfs/arcstats")
    stats: dict[str, int] = {}
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 3:
            value = as_int(parts[2])
            if value is not None:
                stats[parts[0]] = value
    if not stats:
        return {
            "available": False,
            "hitRate": None,
            "dataHitRate": None,
            "metadataHitRate": None,
            "sizeBytes": None,
            "maxBytes": None,
            "targetBytes": None,
            "hits": None,
            "misses": None,
            "mruBytes": None,
            "mfuBytes": None,
        }

    data_hits = (stats.get("demand_data_hits", 0) + stats.get("prefetch_data_hits", 0))
    data_misses = (stats.get("demand_data_misses", 0) + stats.get("prefetch_data_misses", 0))
    meta_hits = (stats.get("demand_metadata_hits", 0) + stats.get("prefetch_metadata_hits", 0))
    meta_misses = (stats.get("demand_metadata_misses", 0) + stats.get("prefetch_metadata_misses", 0))
    return {
        "available": True,
        "hitRate": rate(stats.get("hits", 0), stats.get("misses", 0)),
        "dataHitRate": rate(data_hits, data_misses),
        "metadataHitRate": rate(meta_hits, meta_misses),
        "sizeBytes": stats.get("size"),
        "maxBytes": stats.get("c_max") or stats.get("c"),
        "targetBytes": stats.get("c"),
        "hits": stats.get("hits"),
        "misses": stats.get("misses"),
        "mruBytes": stats.get("mru_size"),
        "mfuBytes": stats.get("mfu_size"),
    }


def collect_pools_fast() -> list[dict]:
    zpool = command_path("zpool")
    if not zpool:
        return []
    code, output, _ = run(
        [zpool, "list", "-Hp", "-o", "name,size,alloc,free,health,capacity,fragmentation,dedupratio"],
        timeout=4,
    )
    if code != 0:
        return []
    pools = []
    for line in output.splitlines():
        parts = line.split("\t")
        if len(parts) < 8:
            parts = line.split()
        if len(parts) < 8:
            continue
        name = parts[0]
        size = as_int(parts[1])
        alloc = as_int(parts[2])
        free = as_int(parts[3])
        health = parts[4]
        capacity = as_float(str(parts[5]).rstrip("%"))
        fragmentation = as_float(str(parts[6]).rstrip("%"))
        dedup = as_float(str(parts[7]).rstrip("xX"))
        pools.append({
            "name": name,
            "health": health,
            "sizeBytes": size,
            "allocBytes": alloc,
            "freeBytes": free,
            "capacity": round(capacity, 1) if capacity is not None else round(safe_percent(alloc, size), 1),
            "fragmentation": round(fragmentation, 0) if fragmentation is not None else None,
            "dedupRatio": dedup,
            # Do not infer data integrity from the pool health here. Only a
            # successful `zpool status` errors line may mark the pool clean.
            "errors": "",
            "status": None,
            "action": None,
            "scan": None,
            "datasets": [],
            "readBps": None,
            "writeBps": None,
        })
    return pools


def parse_pool_iostats(text: str) -> dict[str, int] | None:
    """Return pool-wide read/write bytes from the OpenZFS iostats kstat."""
    values: dict[str, int] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 3 or parts[0] not in POOL_IO_IOSTAT_FIELDS:
            continue
        value = as_int(parts[2])
        if value is not None:
            values[parts[0]] = value
    if len(values) != len(POOL_IO_IOSTAT_FIELDS):
        return None
    return {
        "readBytes": values["arc_read_bytes"] + values["direct_read_bytes"],
        "writeBytes": values["arc_write_bytes"] + values["direct_write_bytes"],
    }


def parse_objset_iostats(text: str) -> tuple[int | None, int | None] | None:
    """Read cumulative bytes from one per-dataset objset kstat."""
    values: dict[str, int] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 3 or parts[0] not in ("nread", "nwritten"):
            continue
        value = as_int(parts[2])
        if value is not None:
            values[parts[0]] = value
    if not values:
        return None
    return values.get("nread"), values.get("nwritten")


def collect_pool_io_counters(pool_name: str, root: str | Path = POOL_IO_KSTAT_ROOT) -> dict[str, int] | None:
    """Return cumulative pool I/O; fall back to summing dataset objsets on older ZFS."""
    pool_dir = Path(root) / str(pool_name)
    counters = parse_pool_iostats(read_text(pool_dir / "iostats"))
    if counters:
        return counters
    try:
        paths = sorted(pool_dir.glob("objset-*"))
    except OSError:
        paths = []
    read_bytes = 0
    write_bytes = 0
    found_read = False
    found_write = False
    for path in paths:
        parsed = parse_objset_iostats(read_text(path))
        if parsed is None:
            continue
        read, write = parsed
        if read is not None:
            read_bytes += read
            found_read = True
        if write is not None:
            write_bytes += write
            found_write = True
    if not found_read or not found_write:
        return None
    return {"readBytes": read_bytes, "writeBytes": write_bytes}


class PoolIoTracker:
    """Derive per-pool read/write B/s from cumulative ZFS kstat counters."""

    def __init__(self, root: str | Path = POOL_IO_KSTAT_ROOT) -> None:
        self._root = root
        self._lock = threading.Lock()
        self._previous: dict[str, tuple[float, dict[str, int]]] = {}

    def sample(self, pool_names: list[str], now: float | None = None) -> dict[str, dict[str, int | None]]:
        stamp = time.monotonic() if now is None else float(now)
        names = [str(name) for name in pool_names if name]
        results: dict[str, dict[str, int | None]] = {}
        with self._lock:
            next_previous: dict[str, tuple[float, dict[str, int]]] = {}
            for name in names:
                results[name] = {"readBps": None, "writeBps": None}
                current = collect_pool_io_counters(name, self._root)
                if current is None:
                    continue
                previous = self._previous.get(name)
                if previous is not None:
                    elapsed = stamp - previous[0]
                    if elapsed > 0:
                        read_delta = current["readBytes"] - previous[1]["readBytes"]
                        write_delta = current["writeBytes"] - previous[1]["writeBytes"]
                        if read_delta >= 0:
                            results[name]["readBps"] = round(read_delta / elapsed)
                        if write_delta >= 0:
                            results[name]["writeBps"] = round(write_delta / elapsed)
                next_previous[name] = (stamp, current)
            self._previous = next_previous
        return results


def merge_pools(fast_pools: list[dict], slow_pools: list[dict]) -> list[dict]:
    """Overlay current fast pool values on the cached slow pool details."""
    if not fast_pools:
        return [dict(item) for item in (slow_pools or []) if isinstance(item, dict)]
    slow_by_name = {
        item.get("name"): item
        for item in (slow_pools or [])
        if isinstance(item, dict) and item.get("name")
    }
    merged = []
    for item in fast_pools:
        if not isinstance(item, dict):
            continue
        pool = dict(item)
        cached = slow_by_name.get(pool.get("name"))
        if cached:
            for key in ("errors", "status", "action", "scan", "datasets", "raidLevel"):
                if key in cached:
                    pool[key] = cached[key]
        merged.append(pool)
    return merged


class ArcHitRateTracker:
    """Turn cumulative ZFS ARC hit/miss counters into per-interval hit rate."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._previous: tuple[int, int] | None = None

    def sample(self, arc: dict) -> dict:
        if not arc.get("available"):
            return arc
        hits = arc.get("hits")
        misses = arc.get("misses")
        with self._lock:
            previous = self._previous
            if hits is not None and misses is not None:
                self._previous = (hits, misses)
            interval = interval_hit_rate(previous, hits, misses)
        if interval is None:
            return arc
        result = dict(arc)
        result["intervalHitRate"] = interval
        return result


def normalize_device(path: str) -> str:
    """Strip a partition suffix only; keep names like dm-0, md0 and by-id hashes intact."""
    name = path.rstrip("/").split("/")[-1]
    if not name:
        return name
    for pattern in (
        r"(nvme\d+n\d+)p\d+",      # nvme0n1p1 -> nvme0n1
        r"(sd[a-z]+)\d+",          # sda1 -> sda
        r"(vd[a-z]+)\d+",          # vda1 -> vda
        r"(xvd[a-z]+)\d+",         # xvda1 -> xvda
        r"(hd[a-z]+)\d+",          # hda1 -> hda
        r"(mmcblk\d+)p\d+",        # mmcblk0p1 -> mmcblk0
    ):
        match = re.fullmatch(pattern, name)
        if match:
            return match.group(1)
    return name


def parse_scan_date(text: str) -> str | None:
    match = re.search(r"\bon\s+(.+?)\s*$", text)
    if not match:
        return None
    date_text = re.sub(r"\s+", " ", match.group(1)).strip().rstrip(".")
    formats = ("%a %b %d %H:%M:%S %Y", "%a %b %d %H:%M:%S %Z %Y", "%Y-%m-%d %H:%M:%S")
    for fmt in formats:
        try:
            return datetime.strptime(date_text, fmt).astimezone().isoformat(timespec="seconds")
        except ValueError:
            continue
    return None


def parse_zpool_status(output: str, pool_name: str) -> tuple[dict | None, str, dict[str, dict], str, str]:
    scan = None
    errors = ""
    status = ""
    action = ""
    members: dict[str, dict] = {}
    section = "data"
    lines = output.splitlines()

    for index, line in enumerate(lines):
        stripped = line.strip()

        if stripped.startswith("scan:"):
            scan_text = stripped[5:].strip()
            cursor = index + 1
            while cursor < len(lines):
                next_line = lines[cursor].strip()
                if not next_line:
                    break
                if re.match(r"^(config:|errors:|status:|action:|see:|pool:|state:)", next_line):
                    break
                scan_text += " " + next_line
                cursor += 1
            scan_type = "resilver" if scan_text.lower().startswith("resilver") else "scrub"
            progress_match = re.search(r"([\d.]+)%\s+done", scan_text)
            error_match = re.search(r"(?:with|,)\s+(\d+)\s+errors", scan_text)
            scan = {
                "type": scan_type,
                "state": "IN_PROGRESS" if "in progress" in scan_text.lower() else "FINISHED",
                "progress": as_float(progress_match.group(1)) if progress_match else (100 if "in progress" not in scan_text.lower() else None),
                "errors": as_int(error_match.group(1), 0) if error_match else None,
                "endedAt": parse_scan_date(scan_text) if "in progress" not in scan_text.lower() else None,
                "raw": scan_text,
            }

        if stripped.startswith("errors:"):
            errors = stripped[7:].strip()
            if not errors:
                extra = []
                cursor = index + 1
                while cursor < len(lines):
                    next_line = lines[cursor].strip()
                    if not next_line or re.match(r"^(config:|status:|action:|see:|pool:|state:)", next_line):
                        break
                    extra.append(next_line)
                    cursor += 1
                errors = " ".join(extra)
        if stripped.startswith("status:"):
            status = stripped[7:].strip()
        if stripped.startswith("action:"):
            action = stripped[7:].strip()
        if stripped in ("logs", "cache", "spares", "special", "dedup"):
            section = stripped

        match = re.match(
            r"^(/dev/\S+)\s+(ONLINE|DEGRADED|FAULTED|OFFLINE|UNAVAIL|REMOVED)\s+",
            stripped,
        )
        if match:
            device_path = match.group(1)
            try:
                device_path = os.path.realpath(device_path)
            except OSError:
                pass
            device = normalize_device(device_path)
            role = {
                "data": "存储池成员",
                "logs": "SLOG · 写日志",
                "cache": "L2ARC · 读缓存",
                "spares": "热备盘",
                "special": "Special VDEV",
                "dedup": "Dedup VDEV",
            }.get(section, "存储池成员")
            members[device] = {"pool": pool_name, "role": role}

    return scan, errors, members, status, action


def _zfs_raid_vdev_label(token: str) -> str | None:
    """Return a display label for a top-level ZFS data vdev name."""
    name = str(token or "").strip().lower()
    if name == "mirror" or name.startswith("mirror-"):
        return "镜像"
    match = re.match(r"^(raidz[123]?|draid[123]?)(?:[-:]|$)", name)
    if not match:
        return None
    kind = match.group(1)
    digits = kind[5:] or "1"
    if kind.startswith("draid"):
        return "dRAID" + digits
    return "RAIDZ" + digits


def _zfs_raid_is_leaf_device(token: str) -> bool:
    value = str(token or "").strip()
    if value.startswith("/"):
        return True
    return bool(re.match(
        r"^(?:sd[a-z]+|hd[a-z]+|vd[a-z]+|xvd[a-z]+|nvme\d+n\d+|mmcblk\d+|md\d+|dm-\d+)",
        value.lower(),
    ))


def zpool_raid_level(output: str, pool_name: str) -> str:
    """Describe the data-vdev layout from ``zpool status -P`` output.

    The pool is a stripe when its top-level data vdevs are plain devices.
    Named top-level mirror/RAIDZ/dRAID vdevs are reported by type and count.
    Special, log, cache, spare and dedup sections are not part of the data
    RAID level.
    """
    in_config = False
    section = "data"
    root_indent = None
    vdev_indent = None
    has_stripe = False
    named: list[str] = []
    unknown = False

    for raw in (output or "").splitlines():
        stripped = raw.strip()
        if not stripped:
            continue
        if stripped == "config:":
            in_config = True
            continue
        if not in_config:
            continue
        if stripped.startswith("errors:"):
            break
        if stripped.startswith("NAME"):
            continue
        tokens = stripped.split()
        if not tokens:
            continue
        if root_indent is None:
            if tokens[0] == pool_name:
                root_indent = len(raw) - len(raw.lstrip())
            continue
        if tokens[0] in ("logs", "cache", "spares", "special", "dedup") and len(tokens) == 1:
            section = tokens[0]
            continue
        if section != "data":
            continue
        indent = len(raw) - len(raw.lstrip())
        if indent <= root_indent:
            continue
        if vdev_indent is None:
            vdev_indent = indent
        if indent != vdev_indent:
            continue
        token = tokens[0]
        label = _zfs_raid_vdev_label(token)
        if label:
            named.append(label)
        elif _zfs_raid_is_leaf_device(token):
            has_stripe = True
        else:
            unknown = True

    if unknown:
        return "未知"
    parts: list[str] = []
    if has_stripe:
        parts.append("条带")
    counts = Counter(named)
    for label, count in counts.items():
        parts.append(label if count == 1 else str(count) + "×" + label)
    return " + ".join(parts) if parts else "未知"


def collect_datasets(pool_name: str) -> list[dict]:
    zfs = command_path("zfs")
    if not zfs:
        return []
    code, output, _ = run(
        [zfs, "list", "-Hp", "-o", "name,used,avail,refer,mountpoint,compression", "-r", pool_name],
        timeout=7,
    )
    if code != 0:
        return []
    datasets = []
    for line in output.splitlines():
        parts = line.split("\t")
        if len(parts) < 6:
            continue
        datasets.append({
            "name": parts[0],
            "usedBytes": as_int(parts[1]),
            "availBytes": as_int(parts[2]),
            "referBytes": as_int(parts[3]),
            "mountpoint": parts[4],
            "compression": parts[5],
        })
        if len(datasets) >= 300:
            break
    return datasets


def enrich_pools(
    pools: list[dict],
    member_sink: dict[str, list[str]] | None = None,
) -> tuple[list[dict], dict[str, dict]]:
    zpool = command_path("zpool")
    members: dict[str, dict] = {}
    if not zpool:
        return pools, members
    for pool in pools:
        code, output, _ = run([zpool, "status", "-P", pool["name"]], timeout=6)
        if code != 0:
            continue
        scan, errors, pool_members, status, action = parse_zpool_status(output, pool["name"])
        pool["raidLevel"] = zpool_raid_level(output, pool["name"])
        if scan:
            pool["scan"] = scan
        pool["errors"] = errors or ""
        if status:
            pool["status"] = status
        if action:
            pool["action"] = action
        pool["datasets"] = collect_datasets(pool["name"])
        members.update(pool_members)
        if member_sink is not None:
            parsed_members = storage_scan.parse_zpool_status_members(output)
            pool_members_raw = parsed_members.get(pool["name"])
            if pool_members_raw:
                member_sink[pool["name"]] = pool_members_raw
    return pools, members


# ---------------------------------------------------------------------------
# hwmon / GPU / network
# ---------------------------------------------------------------------------


def pretty_sensor_label(kind: str, hwmon_name: str, label: str, index: int) -> str:
    if kind == "cpu":
        return "CPU 封装" if re.search(r"package|tctl|tdie", label, re.I) else "CPU 温度"
    if kind == "gpu":
        return "显卡核心"
    if kind == "dimm":
        return "内存 " + str(index) if index else "内存温度"
    if kind == "nvme":
        return "NVMe " + str(index) if index else "NVMe 温度"
    if kind == "hdd":
        return "硬盘温度"
    if kind == "board":
        return "主板"
    return label or hwmon_name or "传感器"


def normalize_voltage_label(label: str) -> str | None:
    """Return a stable Chinese-friendly label for the key motherboard rails."""
    text = (label or "").strip()
    compact = text.lower().replace(" ", "")
    if not compact:
        return None
    if "vcore" in compact or "corevoltage" in compact:
        return "Vcore"
    if re.search(r"(^|[^0-9.])12(?:\.0)?v", compact):
        return "+12V"
    if re.search(r"(^|[^0-9.])5(?:\.0)?v", compact):
        return "+5V"
    if "3.3v" in compact or "3v3" in compact:
        return "+3.3V"
    return None


def collect_hwmon() -> tuple[list[dict], list[dict], list[dict], dict]:
    sensors: list[dict] = []
    fans: list[dict] = []
    voltages: list[dict] = []
    by_kind: dict[str, list[float]] = {}
    nvme_index = 0
    dimm_index = 0
    voltage_labels: set[str] = set()

    try:
        hwmon_paths = sorted(Path("/sys/class/hwmon").glob("hwmon*"))
    except OSError:
        hwmon_paths = []
    for hwmon in hwmon_paths:
        name = read_text(hwmon / "name").lower()
        if not name or name.startswith(IGNORED_HWMON_PREFIXES):
            continue
        if name in CPU_HWMON_NAMES:
            kind = "cpu"
        elif name in GPU_HWMON_NAMES:
            kind = "gpu"
        elif name in DIMM_HWMON_NAMES or name.startswith("jc42"):
            kind = "dimm"
            dimm_index += 1
        elif name.startswith("nvme"):
            kind = "nvme"
            nvme_index += 1
        elif name in ("drivetemp", "hdd"):
            kind = "hdd"
        else:
            kind = "board"

        candidates = []
        for input_path in sorted(hwmon.glob("temp*_input")):
            match = re.match(r"temp(\d+)_input", input_path.name)
            if not match:
                continue
            raw = read_int(input_path)
            if raw is None or raw <= 0 or raw > 200_000:
                continue
            number = match.group(1)
            label = read_text(hwmon / ("temp" + number + "_label")) or ""
            maximum = read_int(hwmon / ("temp" + number + "_max"))
            candidates.append({
                "value": raw / 1000.0,
                "label": label,
                "max": maximum / 1000.0 if maximum else None,
            })
        if candidates:
            if kind == "cpu":
                preferred = next((item for item in candidates if re.search(r"package|tctl|tdie", item["label"], re.I)), None)
                chosen = preferred or max(candidates, key=lambda item: item["value"])
            elif kind == "gpu":
                preferred = next((item for item in candidates if re.search(r"edge|gpu", item["label"], re.I)), None)
                chosen = preferred or max(candidates, key=lambda item: item["value"])
            elif kind == "nvme":
                preferred = next((item for item in candidates if re.search(r"composite", item["label"], re.I)), None)
                chosen = preferred or max(candidates, key=lambda item: item["value"])
            else:
                chosen = max(candidates, key=lambda item: item["value"])

            default_max = {"cpu": 90, "gpu": 90, "dimm": 85, "nvme": 80, "hdd": 60, "board": 80}.get(kind, 100)
            value = round(chosen["value"], 1)
            sensors.append({
                "label": pretty_sensor_label(kind, name, chosen["label"], dimm_index if kind == "dimm" else nvme_index if kind == "nvme" else 0),
                "value": value,
                "kind": kind,
                "max": round(chosen["max"], 1) if chosen["max"] else default_max,
                "source": name,
            })
            by_kind.setdefault(kind, []).append(value)

        # Super I/O voltage rails. Labels are supplied by the board driver
        # (nct6775, it87, asus_wmi_sensors, ...).
        for input_path in sorted(hwmon.glob("in*_input")):
            match = re.match(r"in(\d+)_input", input_path.name)
            if not match:
                continue
            raw = read_int(input_path)
            if raw is None or raw <= 0 or raw > 30_000:
                continue
            number = match.group(1)
            label = normalize_voltage_label(read_text(hwmon / ("in" + number + "_label")))
            if not label or label in voltage_labels:
                continue
            minimum = read_int(hwmon / ("in" + number + "_min"))
            maximum = read_int(hwmon / ("in" + number + "_max"))
            voltage_labels.add(label)
            nominal = {"+12V": 12.0, "+5V": 5.0, "+3.3V": 3.3, "Vcore": None}.get(label)
            voltages.append({
                "label": label,
                "value": round(raw / 1000.0, 2),
                "min": round(minimum / 1000.0, 2) if minimum else None,
                "max": round(maximum / 1000.0, 2) if maximum else None,
                "nominal": nominal,
                "source": name,
            })

        for fan_path in sorted(hwmon.glob("fan*_input")):
            rpm = read_int(fan_path)
            if rpm and rpm > 0:
                match = re.match(r"fan(\d+)_input", fan_path.name)
                label = read_text(hwmon / ("fan" + (match.group(1) if match else "1") + "_label")) or "风扇"
                fans.append({"label": label, "rpm": rpm, "source": name})
            if len(fans) >= 8:
                break

    priority = {"cpu": 0, "gpu": 1, "dimm": 2, "nvme": 4, "board": 5}
    sensors.sort(key=lambda item: (priority.get(item["kind"], 9), item["label"]))
    fans = fans[:8]
    voltages.sort(key=lambda item: {"+12V": 0, "+5V": 1, "+3.3V": 2, "Vcore": 3}.get(item["label"], 9))
    return sensors[:12], fans[:8], voltages[:6], by_kind


def collect_gpu() -> dict | None:
    """Prefer nvidia-smi, then AMD/Intel DRM sysfs. Supports discrete cards."""
    nvidia_smi = command_path("nvidia-smi")
    if nvidia_smi:
        queries = [
            "name,temperature.gpu,utilization.gpu,memory.used,memory.total,power.draw,driver_version,utilization.encoder,utilization.decoder",
            "name,temperature.gpu,utilization.gpu,memory.used,memory.total,power.draw,driver_version",
        ]
        for query in queries:
            code, output, _ = run(
                [nvidia_smi, "--query-gpu=" + query, "--format=csv,noheader,nounits"],
                timeout=4,
            )
            if code != 0 or not output.strip():
                continue
            parts = [part.strip() for part in output.splitlines()[0].split(",")]
            if len(parts) >= 7:
                return {
                    "name": parts[0] or "NVIDIA 显卡",
                    "vendor": "NVIDIA",
                    "discrete": True,
                    "driver": parts[6] or None,
                    "temperature": as_int(parts[1]),
                    "usage": as_int(parts[2]),
                    "memoryUsedBytes": int(as_float(parts[3]) * 1024 * 1024) if as_float(parts[3]) is not None else None,
                    "memoryTotalBytes": int(as_float(parts[4]) * 1024 * 1024) if as_float(parts[4]) is not None else None,
                    "powerWatts": round(as_float(parts[5]), 1) if as_float(parts[5]) is not None else None,
                    "encoderUsage": as_int(parts[7]) if len(parts) >= 9 else None,
                    "decoderUsage": as_int(parts[8]) if len(parts) >= 9 else None,
                }

    try:
        drm_cards = sorted(Path("/sys/class/drm").glob("card[0-9]*"))
    except OSError:
        drm_cards = []

    candidates = []
    for card in drm_cards:
        if not re.fullmatch(r"card\d+", card.name):
            continue
        device = card / "device"
        vendor_id = read_text(device / "vendor").lower()
        # 只支持 AMD / Intel / NVIDIA；Aspeed BMC VGA（0x1a03）等管理显卡直接跳过。
        if vendor_id not in ("0x1002", "0x8086", "0x10de"):
            continue
        driver = ""
        try:
            driver = os.path.basename(os.readlink(device / "driver"))
        except OSError:
            driver = ""

        temperature = None
        temps = []
        for temp_path in sorted(device.glob("hwmon/hwmon*/temp*_input")):
            raw = read_int(temp_path)
            if raw and 0 < raw < 200_000:
                temps.append(raw / 1000.0)
        if temps:
            temperature = round(max(temps), 1)

        power_watts = None
        for power_name in ("power1_average", "power1_input"):
            for power_path in sorted(device.glob("hwmon/hwmon*/" + power_name)):
                raw = read_int(power_path)
                if raw and raw > 0:
                    power_watts = round(raw / 1_000_000.0, 1)
                    break
            if power_watts is not None:
                break

        usage = read_int(device / "gpu_busy_percent")
        used = read_int(device / "mem_info_vram_used")
        total = read_int(device / "mem_info_vram_total")
        if total is None:
            total = read_int(device / "lmem_total_bytes")
        if used is None:
            used = read_int(device / "lmem_used_bytes")

        product_name = read_text(device / "product_name")
        if not product_name:
            product_name = read_text(card / "product_name")
        if vendor_id == "0x1002":
            vendor = "AMD"
            fallback_name = "AMD 独立显卡"
            is_discrete = total is not None and total >= 1_500_000_000
            score = 3 + (1 if total and total > 0 else 0)
        elif vendor_id == "0x8086":
            vendor = "Intel"
            is_discrete = driver in ("xe", "i915") and (total is not None and total > 512 * 1024 * 1024)
            if driver == "xe" or is_discrete:
                fallback_name = "Intel Arc 独立显卡"
                score = 4 + (1 if total and total > 0 else 0)
            else:
                fallback_name = "Intel 核显"
                score = 1
        else:
            vendor = "NVIDIA"
            fallback_name = "NVIDIA 显卡"
            is_discrete = True
            score = 2 + (1 if total and total > 0 else 0)

        candidates.append({
            "name": product_name or fallback_name,
            "vendor": vendor,
            "discrete": is_discrete,
            "driver": driver or None,
            "temperature": temperature,
            "usage": usage,
            "memoryUsedBytes": used,
            "memoryTotalBytes": total,
            "powerWatts": power_watts,
            "encoderUsage": None,
            "decoderUsage": None,
            "_score": score,
        })

    if not candidates:
        return None
    candidates.sort(key=lambda item: item.pop("_score"), reverse=True)
    return candidates[0]


def default_interface() -> str | None:
    for line in read_text("/proc/net/route").splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 3 and parts[1] == "00000000":
            try:
                flags = int(parts[3], 16)
            except ValueError:
                flags = 0
            if flags & 0x2:
                return parts[0]
    interfaces = []
    try:
        net_paths = sorted(Path("/sys/class/net").iterdir())
    except OSError:
        net_paths = []
    for path in net_paths:
        name = path.name
        if name == "lo" or re.match(r"^(docker|veth|br-|virbr|tun|tap|wg|ztr)", name):
            continue
        if read_text(path / "operstate") == "up":
            interfaces.append(name)
    return interfaces[0] if interfaces else None


class NetworkTracker:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._previous = None
        self._optical_cache: tuple[float, dict | None] = (0.0, None)

    def _optical(self, iface: str) -> dict | None:
        now = time.monotonic()
        if now - self._optical_cache[0] < 30:
            return self._optical_cache[1]
        ethtool = command_path("ethtool")
        result = None
        if ethtool:
            code, output, _ = run([ethtool, "-m", iface], timeout=4)
            if code != 0:
                slaves = read_text(Path("/sys/class/net") / iface / "bonding" / "slaves").split()
                for slave in slaves[:4]:
                    code, output, _ = run([ethtool, "-m", slave], timeout=4)
                    if code == 0 and output:
                        break
            if code == 0 and output:
                def number(pattern):
                    match = re.search(pattern, output, re.I)
                    return as_float(match.group(1)) if match else None
                result = {
                    "temperature": number(r"Temperature\s*:\s*(-?[\d.]+)\s*C"),
                    "voltage": number(r"Voltage\s*:\s*([\d.]+)\s*V"),
                    "txPowerDbm": number(r"(?:TX|Tx|Laser output)\s*(?:power)?\s*:\s*(-?[\d.]+)\s*dBm"),
                    "rxPowerDbm": number(r"(?:RX|Rx)\s*(?:power)?\s*:\s*(-?[\d.]+)\s*dBm"),
                    "vendor": (re.search(r"Vendor name\s*:\s*(.+)", output, re.I) or [None, None])[1],
                    "partNumber": (re.search(r"Vendor PN\s*:\s*(.+)", output, re.I) or [None, None])[1],
                }
                result = {key: (value.strip() if isinstance(value, str) else value) for key, value in result.items()}
                if not any(result.get(key) is not None for key in ("temperature", "voltage", "txPowerDbm", "rxPowerDbm")):
                    result = None
        self._optical_cache = (now, result)
        return result

    def sample(self) -> dict:
        iface = default_interface()
        if not iface:
            return {
                "iface": None,
                "ip": None,
                "speedMbps": None,
                "rxBps": 0,
                "txBps": 0,
                "operstate": "down",
            }
        base = Path("/sys/class/net") / iface
        rx = read_int(base / "statistics" / "rx_bytes") or 0
        tx = read_int(base / "statistics" / "tx_bytes") or 0
        now = time.monotonic()
        with self._lock:
            rx_bps = tx_bps = 0.0
            if self._previous and self._previous[0] == iface:
                elapsed = max(0.05, now - self._previous[3])
                rx_bps = max(0.0, (rx - self._previous[1]) / elapsed)
                tx_bps = max(0.0, (tx - self._previous[2]) / elapsed)
            self._previous = (iface, rx, tx, now)

        ip_address = None
        ip_tool = command_path("ip")
        if ip_tool:
            code, output, _ = run([ip_tool, "-j", "addr", "show", "dev", iface], timeout=3)
            if code == 0:
                try:
                    data = json.loads(output)
                    for item in data:
                        for address in item.get("addr_info", []):
                            if address.get("family") == "inet" and address.get("local"):
                                ip_address = address["local"]
                                break
                        if ip_address:
                            break
                except (ValueError, TypeError):
                    pass
        if not ip_address:
            try:
                ip_address = socket.gethostbyname(socket.gethostname())
            except OSError:
                ip_address = None

        speed = read_int(base / "speed")
        return {
            "iface": iface,
            "ip": ip_address,
            "speedMbps": speed if speed and speed > 0 else None,
            "rxBps": round(rx_bps, 0),
            "txBps": round(tx_bps, 0),
            "operstate": read_text(base / "operstate") or "unknown",
            "optical": self._optical(iface),
        }


# ---------------------------------------------------------------------------
# disks and SMART
# ---------------------------------------------------------------------------


def _disk_identity_counts(disks: list[dict]) -> tuple[Counter, Counter]:
    """Count serial / wwn occurrences across the current physical disks."""
    serial_counts: Counter = Counter()
    wwn_counts: Counter = Counter()
    for disk in disks:
        serial = str(disk.get("serial") or "").strip()
        wwn = str(disk.get("wwn") or "").strip()
        if serial:
            serial_counts[serial] += 1
        if wwn:
            wwn_counts[wwn] += 1
    return serial_counts, wwn_counts


def compute_display_names(disks: list[dict]) -> dict[str, str]:
    """Map each disk id to its stable display name: SN -> WWN -> device.

    A value used by more than one physical disk is never unique, so the
    whole group falls back to the next level; device names are the last
    resort and never merge two disks into one identity.
    """
    serial_counts, wwn_counts = _disk_identity_counts(disks)
    names: dict[str, str] = {}
    for disk in disks:
        name = str(disk.get("id") or "")
        if not name:
            continue
        serial = str(disk.get("serial") or "").strip()
        wwn = str(disk.get("wwn") or "").strip()
        if serial and serial_counts.get(serial) == 1:
            names[name] = "SN" + serial
        elif wwn and wwn_counts.get(wwn) == 1:
            names[name] = "WWN " + wwn
        else:
            names[name] = name
    return names


def compute_disk_ids(
    disks: list[dict],
    known: dict,
    *,
    now: float | None = None,
) -> dict[str, dict]:
    """Assign a persistent internal ID to every physical disk present now.

    Matching order is WWN first, then a unique serial; a disk whose strong
    identifiers are unreadable or duplicated is a brand-new disk (or an
    unidentifiable one) and gets a fresh random ID.  ``known`` maps
    disk-id -> stored record from the StateStore.  Returns
    disk-id -> {"id", "matched", "unstable"} records ready to commit.
    """
    now = now if now is not None else time.time()
    serial_counts, wwn_counts = _disk_identity_counts(disks)
    by_wwn: dict[str, str] = {}
    by_serial: dict[str, str] = {}
    for stored_id, record in (known or {}).items():
        if not isinstance(record, dict):
            continue
        wwn = str(record.get("wwn") or "").strip()
        serial = str(record.get("serial") or "").strip()
        if wwn and wwn not in by_wwn:
            by_wwn[wwn] = stored_id
        if serial and serial not in by_serial:
            by_serial[serial] = stored_id

    result: dict[str, dict] = {}
    for disk in disks:
        name = str(disk.get("id") or "")
        if not name:
            continue
        serial = str(disk.get("serial") or "").strip()
        wwn = str(disk.get("wwn") or "").strip()
        matched_id = None
        matched = False
        # WWN is the strongest identity; only trust a unique occurrence.
        if wwn and wwn_counts.get(wwn) == 1:
            candidate = by_wwn.get(wwn)
            if candidate:
                record = (known or {}).get(candidate) or {}
                # Never bind two different WWNs through a shared serial.
                if str(record.get("wwn") or "").strip() == wwn:
                    matched_id = candidate
                    matched = True
        # A unique serial may only bind when neither side has a WWN.
        if matched_id is None and serial and serial_counts.get(serial) == 1:
            candidate = by_serial.get(serial)
            if candidate:
                record = (known or {}).get(candidate) or {}
                record_wwn = str(record.get("wwn") or "").strip()
                if not record_wwn or record_wwn == wwn:
                    matched_id = candidate
                    matched = True
        if matched_id is None:
            matched_id = "disk-" + uuid.uuid4().hex[:12]
        # A disk is stable only when it has at least one *unique* strong
        # identifier (serial or WWN).  Duplicated or missing identifiers
        # must not receive a long-term identity: they block removal
        # confirmations and are never persisted.
        stable_identity = (
            (bool(serial) and serial_counts.get(serial) == 1)
            or (bool(wwn) and wwn_counts.get(wwn) == 1)
        )
        unstable = not stable_identity
        result[name] = {
            "id": matched_id,
            "matched": matched,
            "unstable": unstable,
        }
    return result


def collect_disks(
    pool_members: dict[str, dict],
    previous_disks: list[dict] | None = None,
    budget_seconds: float = 20.0,
) -> tuple[list[dict], bool, str]:
    """Collect the physical disk list plus SMART data.

    Returns ``(disks, list_ok, error)``.  ``list_ok`` is only true when the
    disk list itself was read successfully (lsblk exit code 0, parseable
    JSON, ``blockdevices`` a list); SMART failures never affect it.  A
    failed list must never be mistaken for "all disks removed".
    """
    lsblk = command_path("lsblk")
    if not lsblk:
        return [], False, "lsblk 未安装"
    code, output, error = run(
        [lsblk, "-J", "-b", "-o", "NAME,MODEL,SERIAL,SIZE,TYPE,ROTA,TRAN,WWN"],
        timeout=5,
    )
    if code != 0 or not output:
        return [], False, (error or "lsblk 退出码 " + str(code)).strip()[:200]
    try:
        payload = json.loads(output)
    except ValueError:
        return [], False, "lsblk 输出不是合法 JSON"
    if not isinstance(payload, dict) or not isinstance(payload.get("blockdevices"), list):
        return [], False, "lsblk 输出缺少 blockdevices 列表"

    disks = []
    for item in payload.get("blockdevices", []):
        if item.get("type") != "disk":
            continue
        name = item.get("name") or ""
        if not name or name.startswith(("loop", "zram", "ram", "sr")):
            continue
        size = as_int(item.get("size"))
        rota = item.get("rota")
        rotational = rota in (True, 1, "1", "true")
        if name.startswith("nvme"):
            disk_type = "NVMe"
        elif rotational:
            disk_type = "HDD"
        else:
            disk_type = "SSD"
        member = pool_members.get(name, {})
        disks.append({
            "id": name,
            "device": "/dev/" + name,
            "model": (item.get("model") or "").strip() or "Unknown",
            "serial": (item.get("serial") or "").strip(),
            "wwn": (item.get("wwn") or "").strip(),
            "diskId": None,
            "displayName": name,
            "identityStable": False,
            "firmware": "",
            "interface": (item.get("tran") or disk_type).upper(),
            "type": disk_type,
            "sizeBytes": size,
            "temperature": None,
            "rotationRpm": None,
            "role": member.get("role", "未加入存储池"),
            "pool": member.get("pool", ""),
            "health": "UNKNOWN",
            "smartPassed": None,
            "smartAvailable": False,
            "smartError": "",
            "standby": False,
            "powerOnHours": None,
            "lastSelfTest": None,
            "errorCount": None,
            "attributes": [],
            "issues": [],
            "history": [],
            "sparePercent": None,
            "spareThresholdPercent": None,
            "spareDelta": None,
            "wearPercent": None,
            "wearDelta": None,
            "criticalWarning": None,
        })

    previous_map = {item.get("id"): item for item in (previous_disks or []) if isinstance(item, dict)}
    present_devices = {str(disk.get("device")) for disk in disks}
    smart_type_cache_prune(present_devices)
    # A different serial behind the same sdX name means the old pass-through
    # hint no longer applies.
    for disk in disks:
        previous = previous_map.get(disk.get("id"))
        if not previous:
            continue
        current_serial = str(disk.get("serial") or "").strip()
        previous_serial = str(previous.get("serial") or "").strip()
        if (current_serial or previous_serial) and current_serial != previous_serial:
            smart_type_cache_discard(str(disk.get("device")))

    previous_by_serial: dict[str, dict] = {}
    previous_serial_counts: Counter = Counter()
    for item in previous_disks or []:
        if not isinstance(item, dict):
            continue
        serial = str(item.get("serial") or "").strip()
        if not serial:
            continue
        previous_serial_counts[serial] += 1
        previous_by_serial[serial] = item

    smartctl = command_path("smartctl")
    if not smartctl:
        for disk in disks:
            disk["smartError"] = "smartctl 未安装"
        return disks, True, ""

    deadline = time.monotonic() + max(2.0, budget_seconds)
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(6, len(disks))) as executor:
        results = list(executor.map(lambda disk: read_smart(disk["device"], smartctl, deadline), disks))
    smart_copy_keys = (
        "model", "serial", "firmware", "sizeBytes", "temperature", "rotationRpm",
        "health", "smartPassed", "smartAvailable", "smartError", "powerOnHours",
        "lastSelfTest", "errorCount", "attributes", "issues", "history",
        "sparePercent", "spareThresholdPercent", "spareDelta", "wearPercent",
        "wearDelta", "criticalWarning",
    )
    current_serial_counts: Counter = Counter()
    for disk in disks:
        serial = str(disk.get("serial") or "").strip()
        if serial:
            current_serial_counts[serial] += 1

    def previous_for_serial(disk: dict) -> dict | None:
        """Return the previous sample only when serial is unique on both sides."""
        serial = str(disk.get("serial") or "").strip()
        if (
            not serial
            or current_serial_counts.get(serial) != 1
            or previous_serial_counts.get(serial) != 1
        ):
            return None
        candidate = previous_by_serial.get(serial)
        if candidate and str(candidate.get("serial") or "").strip() == serial:
            return candidate
        return None

    for disk, result in zip(disks, results):
        if result.get("standby"):
            disk["standby"] = True
            # Never inherit SMART data by sdX name alone: the device name can
            # be reused by a different disk after hot-swap/reboot.
            previous = previous_for_serial(disk)
            if previous:
                for key in smart_copy_keys:
                    if key in previous:
                        disk[key] = previous[key]
            else:
                disk["smartAvailable"] = False
                disk["smartError"] = "硬盘处于待机，未唤醒；下一次采样再试"
                disk["health"] = "UNKNOWN"
            continue
        for key, value in result.items():
            if value is not None and value != "":
                disk[key] = value
            elif key in ("smartAvailable", "smartError", "health", "attributes", "issues", "history"):
                disk[key] = value

    # Compare with the previous SMART sample. A falling spare percentage is a
    # genuine early-warning signal, while CRC/error-log counters stay historical.
    for disk in disks:
        previous = previous_for_serial(disk)
        if not previous:
            continue
        spare_now = as_int(disk.get("sparePercent"))
        spare_before = as_int(previous.get("sparePercent"))
        if spare_now is not None and spare_before is not None:
            disk["spareDelta"] = spare_now - spare_before
            if spare_now - spare_before <= -5 and not any(issue.get("id") == "available_spare_drop" for issue in disk.get("issues", [])):
                disk.setdefault("issues", []).append({
                    "id": "available_spare_drop",
                    "code": "03" if disk.get("type") == "NVMe" else "E8",
                    "name": "可用备用空间下降",
                    "raw": str(spare_now) + "%（下降 " + str(abs(spare_now - spare_before)) + "%）",
                    "threshold": None,
                    "severity": "warning",
                    "message": "可用备用空间较上次下降 " + str(abs(spare_now - spare_before)) + "%",
                })
                if disk.get("health") == "PASSED":
                    disk["health"] = "WARNING"
        wear_now = as_int(disk.get("wearPercent"))
        wear_before = as_int(previous.get("wearPercent"))
        if wear_now is not None and wear_before is not None and wear_now != wear_before:
            disk["wearDelta"] = wear_now - wear_before
    return disks, True, ""


def smart_messages(payload: dict | None) -> str:
    if not isinstance(payload, dict):
        return ""
    messages = (payload.get("smartctl") or {}).get("messages") or []
    texts = []
    for item in messages:
        if isinstance(item, dict) and item.get("string"):
            texts.append(str(item["string"]))
    return "；".join(texts[:3])


def smart_payload_has_data(payload: dict | None) -> bool:
    if not isinstance(payload, dict):
        return False
    return bool(
        payload.get("smart_status")
        or (payload.get("ata_smart_attributes") or {}).get("table")
        or payload.get("nvme_smart_health_information_log")
        or payload.get("scsi_smart_health_information_log")
    )


def smart_error_text(message: str) -> str:
    text = (message or "").strip()
    lower = text.lower()
    if "operation not permitted" in lower or "permission denied" in lower:
        return "SMART 读取被拒绝：请检查服务能力 CAP_SYS_RAWIO / CAP_SYS_ADMIN，或设备权限。"
    if "no such device" in lower or "not found" in lower:
        return "SMART 读取失败：设备不存在或已被移除。"
    if "unsupported" in lower or "not supported" in lower:
        return "SMART 读取失败：设备或控制器不支持 SMART 透传。"
    if text:
        return "SMART 读取失败：" + text[:300]
    return "未读取到 SMART 数据：可能被 USB / RAID 控制器拦截，或设备未启用 SMART。"


def parse_self_test_status(status_text: str) -> str | None:
    """Translate smartctl's self-test status text without trusting 'completed'."""
    text = str(status_text or "").strip()
    if not text:
        return None
    lowered = text.lower()
    if "without error" in lowered:
        return "最近自检通过"
    if "in progress" in lowered:
        return "自检进行中"
    if any(word in lowered for word in ("fail", "error", "abort", "interrupt", "damage")):
        return "最近自检失败"
    if "unknown" in lowered or lowered == "completed":
        return "最近自检状态未知"
    return text


def read_smart(device: str, smartctl: str, deadline: float | None = None) -> dict:
    if not re.fullmatch(r"/dev/[A-Za-z0-9._-]+", device):
        return {
            "smartAvailable": False,
            "smartError": "无效的设备路径",
            "health": "UNKNOWN",
            "smartPassed": None,
            "issues": [],
            "history": [],
            "attributes": [],
        }
    attempts: list[str | None] = [None]
    if device.startswith("/dev/sd"):
        # Some USB bridges answer the default probe with JSON but no SMART
        # payload, so retry explicit pass-through types whenever data is absent.
        attempts.extend(["sat", "usbjmicron", "usbsunplus"])
    cached_type = smart_type_cache_get(device)
    if cached_type:
        attempts = [cached_type] + [item for item in attempts if item != cached_type]

    payload = None
    last_message = ""
    is_sata = device.startswith("/dev/sd")
    for device_type in attempts:
        if deadline is not None and time.monotonic() >= deadline:
            last_message = last_message or "本轮 SMART 时间预算已用尽，下一轮再试"
            break
        timeout = 6.0
        if deadline is not None:
            timeout = max(0.5, min(6.0, deadline - time.monotonic()))
        args = [smartctl]
        if is_sata:
            # Do not spin up a standby disk just to read SMART.
            args.extend(["-n", "standby"])
        args.extend(["-a", "-j"])
        if device_type:
            args.extend(["-d", device_type])
        args.append(device)
        code, output, error = run(args, timeout=timeout)
        parsed = None
        try:
            parsed = json.loads(output) if output.strip() else None
        except ValueError:
            parsed = None
        combined = ((output or "") + "\n" + (error or "")).lower()
        if (
            code in (0, 2)
            and not smart_payload_has_data(parsed)
            and ("in standby" in combined or "standby mode" in combined or "sleep mode" in combined)
        ):
            # smartctl -n standby exits with status 2 without waking the disk.
            # Some versions still return 0, but only trust an explicit standby
            # message so permission/transport failures are not mistaken for it.
            return {"standby": True}
        if parsed:
            payload = parsed
            message = smart_messages(parsed)
            if message:
                last_message = message
            if smart_payload_has_data(parsed):
                if device_type:
                    smart_type_cache_set(device, device_type)
                break
        elif error:
            last_message = error.strip()

    if not smart_payload_has_data(payload):
        message = smart_error_text(last_message)
        return {
            "smartAvailable": False,
            "smartError": message,
            "health": "UNKNOWN",
            "smartPassed": None,
            "issues": [],
            "history": [],
            "attributes": [],
        }

    smart_status = payload.get("smart_status") or {}
    passed = smart_status.get("passed")
    model = payload.get("model_name") or payload.get("device", {}).get("name")
    serial = payload.get("serial_number")
    firmware = payload.get("firmware_version")
    capacity = (payload.get("user_capacity") or {}).get("bytes")
    rotation = payload.get("rotation_rate")

    temperature = None
    if isinstance(payload.get("temperature"), dict):
        temperature = as_int(payload["temperature"].get("current"))
    nvme_log = payload.get("nvme_smart_health_information_log") or {}
    if temperature is None:
        temperature = as_int(nvme_log.get("temperature"))
    power_hours = (payload.get("power_on_time") or {}).get("hours")
    if power_hours is None:
        power_hours = nvme_log.get("power_on_hours")

    issues: list[dict] = []
    history: list[dict] = []
    attributes: list[dict] = []
    spare_percent = None
    spare_threshold = None
    wear_percent = None
    critical_warning = None

    def add_issue(attr_id, name: str, raw, threshold, severity: str, message: str) -> None:
        key = (str(attr_id), name)
        if any((str(item.get("id")), item.get("name")) == key for item in issues):
            return
        issues.append({
            "id": attr_id,
            "code": smart_code(attr_id),
            "name": name,
            "raw": raw,
            "threshold": threshold,
            "severity": severity,
            "message": message,
        })

    def add_history(attr_id, name: str, raw, note: str = "") -> None:
        if raw is None or raw == "":
            return
        if any(item.get("name") == name for item in history):
            return
        history.append({
            "id": attr_id,
            "code": smart_code(attr_id),
            "name": name,
            "raw": raw,
            "note": note,
        })

    def add_attribute(attr_id, name: str, value, worst, threshold, raw, status: str, display=None) -> None:
        attributes.append({
            "id": attr_id,
            "code": smart_code(attr_id),
            "name": name,
            "value": value,
            "worst": worst,
            "threshold": threshold,
            "raw": raw,
            "status": status,
            "display": display,
        })

    issue_messages = {
        5: "检测到重分配扇区（坏道）",
        160: "检测到不可纠正错误",
        184: "检测到端到端数据错误",
        187: "检测到已报告不可纠正错误",
        197: "检测到待映射扇区（疑似坏道）",
        198: "检测到离线不可纠正扇区（坏道）",
    }

    ata_table = ((payload.get("ata_smart_attributes") or {}).get("table") or [])
    for attr in ata_table:
        attr_id = as_int(attr.get("id"))
        if attr_id not in SMART_KEY_ATTRS:
            continue
        raw_value = (attr.get("raw") or {}).get("value")
        raw_int = smart_raw_int(raw_value)
        raw = raw_int if raw_int is not None else raw_value
        value = as_int(attr.get("value"))
        threshold = as_int(attr.get("thresh"))
        failed = str(attr.get("when_failed") or "").strip()
        name = SMART_ATTR_NAMES.get(attr_id, attr.get("name") or ("属性 " + str(attr_id)))
        status = "ok"
        display = None
        if attr_id in (190, 194) and temperature is not None:
            display = str(temperature) + "°C"

        if attr_id in (231, 232, 233):
            display = str(value) + "%" if value is not None else None
            if attr_id == 232:
                spare_percent = value
                spare_threshold = threshold
                if value is not None and threshold is not None and threshold > 0 and value <= threshold:
                    status = "critical"
                    add_issue(attr_id, name, value, threshold, "critical", "可用备用空间已低于阈值")
                elif value is not None and value <= 10:
                    status = "warning"
                    add_issue(attr_id, name, value, threshold, "warning", "可用备用空间偏低")
            else:
                if value is not None:
                    estimated_wear = max(0, 100 - value)
                    wear_percent = estimated_wear if wear_percent is None else max(wear_percent, estimated_wear)
                if value is not None and value <= 10:
                    status = "critical"
                    add_issue(attr_id, name, value, threshold, "critical", "SSD 剩余寿命低于 10%")
                elif value is not None and value <= 20:
                    status = "warning"
                    add_issue(attr_id, name, value, threshold, "warning", "SSD 剩余寿命偏低")
            if failed and failed != "-":
                status = "critical"
                add_issue(attr_id, name, value if value is not None else raw, threshold, "critical", "SMART 属性已触发阈值")
        elif attr_id in SMART_CRITICAL_ATTRS:
            if failed and failed != "-":
                status = "critical"
                add_issue(attr_id, name, raw, threshold, "critical", "SMART 属性已触发阈值")
            elif raw_int is not None and raw_int > 0:
                status = "warning"
                add_issue(attr_id, name, raw_int, threshold, "warning", issue_messages.get(attr_id, "关键 SMART 属性异常"))
        elif attr_id in SMART_HISTORY_ATTRS:
            if raw_int is not None and raw_int > 0:
                status = "info"
                add_history(attr_id, name, raw_int, SMART_HISTORY_NOTES.get(attr_id, "历史记录，不参与健康判定"))
            elif failed and failed != "-":
                add_history(attr_id, name, raw_int if raw_int is not None else raw, "SMART 阈值曾经触发（历史记录）")
        else:
            if failed and failed != "-":
                add_history(attr_id, name, raw_int if raw_int is not None else raw, "SMART 阈值曾经触发（历史记录）")

        add_attribute(attr_id, name, value, as_int(attr.get("worst")), threshold, raw, status, display)

    if nvme_log:
        critical_warning = as_int(nvme_log.get("critical_warning"), 0) or 0
        available_spare = as_int(nvme_log.get("available_spare"))
        available_threshold = as_int(nvme_log.get("available_spare_threshold"))
        percentage_used = as_int(nvme_log.get("percentage_used"))
        media_errors = as_int(nvme_log.get("media_errors"))
        error_entries = as_int(nvme_log.get("num_err_log_entries"))
        unsafe_shutdowns = as_int(nvme_log.get("unsafe_shutdowns"))

        if available_spare is not None:
            spare_percent = available_spare
            spare_threshold = available_threshold
        if percentage_used is not None:
            wear_percent = percentage_used

        media_status = "ok"
        if media_errors is not None and media_errors > 0:
            media_status = "critical"
            add_issue("media_errors", "介质与数据完整性错误", media_errors, 0, "critical", "NVMe 0E：检测到介质或数据完整性错误，存在坏块或数据损坏风险")

        spare_status = "ok"
        if available_spare is not None and available_threshold is not None and available_spare <= available_threshold:
            spare_status = "critical"
            add_issue("available_spare", "可用备用空间", available_spare, available_threshold, "critical", "可用备用空间已低于阈值")

        wear_status = "ok"
        if percentage_used is not None:
            if percentage_used >= 100:
                wear_status = "critical"
                add_issue("percentage_used", "寿命消耗", percentage_used, 100, "critical", "SSD 寿命已耗尽")
            elif percentage_used >= 90:
                wear_status = "warning"
                add_issue("percentage_used", "寿命消耗", percentage_used, 90, "warning", "SSD 寿命消耗已超过 90%")

        warning_status = "ok"
        if critical_warning:
            labels = []
            for bit, label in NVME_CRITICAL_LABELS.items():
                if critical_warning & (1 << bit):
                    if bit == 0 and any(issue.get("id") == "available_spare" for issue in issues):
                        continue
                    labels.append(label)
            if labels:
                serious_bits = {0, 2, 3, 4, 5}
                is_serious = any(critical_warning & (1 << bit) for bit in serious_bits)
                warning_status = "critical" if is_serious else "warning"
                add_issue("critical_warning", "NVMe 严重警告", critical_warning, None, warning_status, "；".join(labels))

        add_attribute("media_errors", "介质与数据完整性错误", None, None, 0, media_errors, media_status)
        add_attribute(
            "available_spare",
            "可用备用空间",
            None,
            None,
            available_threshold,
            available_spare,
            spare_status,
            (str(available_spare) + "%") if available_spare is not None else None,
        )
        add_attribute(
            "percentage_used",
            "寿命消耗",
            None,
            None,
            90,
            percentage_used,
            wear_status,
            (str(percentage_used) + "%") if percentage_used is not None else None,
        )
        add_attribute("critical_warning", "NVMe 严重警告", None, None, None, critical_warning, warning_status)
        add_attribute("num_err_log_entries", "错误日志条目", None, None, 0, error_entries, "info" if error_entries else "ok")
        add_attribute("unsafe_shutdowns", "异常断电次数", None, None, None, unsafe_shutdowns, "ok")
        add_attribute("power_on_hours", "通电时间", None, None, None, power_hours, "ok")
        add_attribute("temperature", "温度", None, None, None, temperature, "ok")

        if error_entries:
            add_history("num_err_log_entries", "错误日志条目", error_entries, "历史错误日志，不等同于当前坏块")
        if unsafe_shutdowns:
            add_history("unsafe_shutdowns", "异常断电次数", unsafe_shutdowns, "非关键历史记录")

    smart_error_count = None
    ata_error_log = payload.get("ata_smart_error_log") or {}
    if ata_error_log:
        smart_error_count = as_int((ata_error_log.get("summary") or {}).get("count"))
    if smart_error_count is None and nvme_log:
        smart_error_count = as_int(nvme_log.get("num_err_log_entries"))
    if smart_error_count is not None and smart_error_count > 0:
        error_name = "错误日志条目" if nvme_log else "ATA 错误日志"
        add_history("num_err_log_entries" if nvme_log else "error_log", error_name, smart_error_count, "历史错误条目，不等同于当前坏块")

    if passed is False:
        add_issue("overall", "SMART 整体健康", "失败", None, "critical", "SMART 整体健康检查失败")

    if passed is False:
        health = "FAILED"
    elif any(issue.get("severity") == "critical" for issue in issues):
        health = "FAILED"
    elif issues:
        health = "WARNING"
    elif passed is True:
        health = "PASSED"
    else:
        health = "UNKNOWN"

    last_test = None
    test_log = ((payload.get("ata_smart_self_test_log") or {}).get("standard") or {}).get("table") or []
    if test_log:
        status_text = str((test_log[0].get("status") or {}).get("string") or "")
        last_test = parse_self_test_status(status_text)

    return {
        "model": (model or "").strip() or None,
        "serial": (serial or "").strip() or None,
        "firmware": (firmware or "").strip() or None,
        "sizeBytes": as_int(capacity),
        "temperature": temperature,
        "rotationRpm": as_int(rotation),
        "smartAvailable": True,
        "smartError": "",
        "smartPassed": passed if isinstance(passed, bool) else None,
        "health": health,
        "powerOnHours": as_int(power_hours),
        "lastSelfTest": last_test,
        "errorCount": smart_error_count,
        "attributes": attributes,
        "issues": issues,
        "history": history,
        "sparePercent": spare_percent,
        "spareThresholdPercent": spare_threshold,
        "wearPercent": wear_percent,
        "criticalWarning": critical_warning,
    }


def collect_mdraid() -> list[dict]:
    """Read mdadm array status without requiring mdadm or root privileges."""
    text = read_text("/proc/mdstat")
    if not text:
        return []
    lines = text.splitlines()
    arrays = []
    index = 0
    while index < len(lines):
        line = lines[index]
        match = re.match(r"^(md\d+)\s*:\s*(active|inactive)\s+(\S+)\s+(.*)$", line)
        if not match:
            index += 1
            continue
        name, state_text, level, members_text = match.groups()
        block_lines = []
        cursor = index + 1
        while cursor < len(lines) and lines[cursor].strip() and not re.match(r"^(md\d+)\s*:", lines[cursor]):
            block_lines.append(lines[cursor].strip())
            cursor += 1
        block = " ".join(block_lines)
        total = active = None
        count_match = re.search(r"\[(\d+)/(\d+)\]", block)
        if count_match:
            total = as_int(count_match.group(1))
            active = as_int(count_match.group(2))
        state_match = re.search(r"\[([U_]+)\]", block)
        member_state = state_match.group(1) if state_match else ""
        sync_match = re.search(r"\[[=>.]+\]\s+(?:resync|recovery|check)\s*=\s*([\d.]+)%", block, re.I)
        members = []
        for token in members_text.split():
            token = re.sub(r"\[\d+\]$", "", token)
            if token:
                members.append(normalize_device(token))
        if state_text != "active" or (active is not None and active <= 0):
            health = "FAILED"
        elif (total is not None and active is not None and active < total) or "_" in member_state:
            health = "DEGRADED"
        else:
            health = "ONLINE"
        sync_action = read_text(Path("/sys/block") / name / "md" / "sync_action")
        md_uuid = read_text(Path("/sys/block") / name / "md" / "uuid")
        arrays.append({
            "name": name,
            "uuid": md_uuid or None,
            "level": level,
            "state": state_text,
            "total": total,
            "active": active,
            "memberState": member_state,
            "health": health,
            "syncProgress": as_float(sync_match.group(1)) if sync_match else None,
            "syncAction": sync_action or None,
            "members": members,
        })
        index = cursor if cursor > index else index + 1
    return arrays


# ---------------------------------------------------------------------------
# services, system identity, UPS
# ---------------------------------------------------------------------------


def configured_services() -> list[tuple[str, str]]:
    raw = os.environ.get("NAS_MONITOR_SERVICES", "").strip()
    if not raw:
        return DEFAULT_SERVICES
    pairs = []
    for item in re.split(r"[,;]", raw):
        if not item.strip():
            continue
        if "=" in item:
            label, unit = item.split("=", 1)
        elif ":" in item:
            label, unit = item.split(":", 1)
        else:
            label = unit = item
        if label.strip() and unit.strip():
            pairs.append((label.strip(), unit.strip()))
    return pairs or DEFAULT_SERVICES


def collect_services() -> list[dict]:
    systemctl = command_path("systemctl")
    if not systemctl:
        return []
    services = []
    for label, unit in configured_services():
        code, output, _ = run(
            [systemctl, "show", "-p", "LoadState", "-p", "ActiveState", "-p", "SubState", "--", unit],
            timeout=3,
        )
        if code != 0:
            continue
        values = {}
        for line in output.splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                values[key.strip()] = value.strip()
        if values.get("LoadState") == "not-found":
            continue
        active = values.get("ActiveState", "unknown")
        substate = values.get("SubState", "")
        state = "running" if active == "active" else "paused" if active in ("activating", "reloading") else "stopped"
        detail = {
            "running": "运行中",
            "exited": "已退出",
            "dead": "已停止",
            "failed": "启动失败",
        }.get(substate, substate or active)
        services.append({"name": label, "state": state, "detail": detail})
    return services


def valid_docker_api_url(value: str) -> bool:
    """Only plain HTTP(S) URLs with a host are accepted for the Docker proxy."""
    try:
        parsed = urlparse(str(value or ""))
        port = parsed.port
    except ValueError:
        return False
    return (
        parsed.scheme in ("http", "https")
        and bool(parsed.hostname)
        and not parsed.username
        and not parsed.password
        and not parsed.fragment
        and (port is None or 0 < port <= 65535)
    )


def parse_docker_containers(payload) -> list[dict]:
    """Extract minimal container rows from the Docker API without trusting items."""
    containers = []
    if not isinstance(payload, list):
        return containers
    for item in payload:
        if not isinstance(item, dict):
            continue
        names = item.get("Names")
        if not isinstance(names, list):
            names = []
        name = next(
            (str(value).lstrip("/") for value in names if isinstance(value, str) and value),
            "",
        )
        if not name:
            fallback = item.get("Name")
            if isinstance(fallback, str) and fallback:
                name = fallback.lstrip("/")
            else:
                raw_id = item.get("Id")
                name = str(raw_id)[:12] if isinstance(raw_id, str) else ""
        containers.append({
            "name": name,
            "state": item.get("State") if isinstance(item.get("State"), str) else "unknown",
            "status": item.get("Status") if isinstance(item.get("Status"), str) else "",
            "image": item.get("Image") if isinstance(item.get("Image"), str) else "",
        })
    containers.sort(key=lambda entry: (0 if entry.get("state") == "running" else 1, entry.get("name", "").lower()))
    return containers


def collect_docker() -> dict:
    """Read the container list through the optional read-only proxy."""
    api = os.environ.get("NAS_MONITOR_DOCKER_API", "").strip().rstrip("/")
    if not api:
        return {
            "available": False,
            "error": "未配置 Docker 只读接口",
            "containers": [],
        }
    if not valid_docker_api_url(api):
        return {
            "available": False,
            "error": "Docker 只读接口 URL 无效（仅支持 http/https 且需包含主机名）",
            "containers": [],
        }
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(api + "/containers/json?all=1", timeout=4) as response:
            raw = response.read(DOCKER_MAX_RESPONSE + 1)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return {
            "available": False,
            "error": "Docker 只读接口不可用：" + str(exc),
            "containers": [],
        }
    if len(raw) > DOCKER_MAX_RESPONSE:
        return {
            "available": False,
            "error": "Docker 只读接口响应过大（超过 " + str(DOCKER_MAX_RESPONSE) + " 字节）",
            "containers": [],
        }
    try:
        payload = json.loads(raw)
    except ValueError as exc:
        return {
            "available": False,
            "error": "Docker 只读接口返回无效 JSON：" + str(exc),
            "containers": [],
        }
    containers = parse_docker_containers(payload)
    return {"available": True, "error": None, "containers": containers}


def collect_system_identity() -> dict:
    os_name = "Linux"
    os_release = read_text("/etc/os-release")
    for line in os_release.splitlines():
        if line.startswith("PRETTY_NAME="):
            os_name = line.split("=", 1)[1].strip().strip('"')
            break
    board = read_text("/sys/class/dmi/id/board_name") or read_text("/sys/class/dmi/id/product_name")
    vendor = read_text("/sys/class/dmi/id/board_vendor") or read_text("/sys/class/dmi/id/sys_vendor")
    bios_version = read_text("/sys/class/dmi/id/bios_version")
    bios_date = read_text("/sys/class/dmi/id/bios_date")
    bios = " · ".join(part for part in (bios_version, bios_date) if part) or None
    zfs_version = None
    zfs = command_path("zfs")
    if zfs:
        code, output, _ = run([zfs, "--version"], timeout=3)
        if code == 0 and output.strip():
            zfs_version = output.strip().splitlines()[0]
    return {
        "os": os_name,
        "kernel": platform.release(),
        "arch": platform.machine(),
        "board": board or None,
        "boardVendor": vendor or None,
        "bios": bios,
        "zfsVersion": zfs_version,
    }


def collect_ups() -> dict | None:
    apcaccess = command_path("apcaccess")
    if not apcaccess:
        return None
    code, output, _ = run([apcaccess, "status"], timeout=3)
    if code != 0 or not output:
        return None
    values = {}
    for line in output.splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            values[key.strip()] = value.strip()
    status = values.get("STATUS", "")
    return {
        "model": values.get("MODEL") or "APC UPS",
        "status": "online" if "ONLINE" in status.upper() else "onBattery",
        "batteryPercent": as_float(values.get("BCHARGE")),
        "loadPercent": as_float(values.get("LOADPCT")),
        "runtimeMinutes": as_float(values.get("TIMELEFT")),
    }


# ---------------------------------------------------------------------------
# snapshot assembly
# ---------------------------------------------------------------------------


def pool_alert_detail(pool: dict) -> str:
    """Explain a non-ONLINE pool without repeating 'No known data errors'."""
    for key in ("status", "action"):
        text = str(pool.get(key) or "").strip()
        if text and "no known data errors" not in text.lower():
            return text[:300]
    errors = str(pool.get("errors") or "").strip()
    if errors and "no known data errors" not in errors.lower():
        return errors[:300]
    return "请运行 zpool status -v 检查设备状态。"


def zfs_data_error_state(pool: dict) -> tuple[str, str]:
    """Return (state, text): errors, none, or unknown for zpool status errors."""
    raw = str(pool.get("errors") or "").strip()
    if not raw:
        return "unknown", ""
    if "no known data errors" in raw.lower():
        return "none", ""
    return "errors", raw


def _disk_display_from_record(record: dict) -> str:
    """Stable display name for a stored disk record (SN -> WWN -> id)."""
    serial = str(record.get("serial") or "").strip()
    wwn = str(record.get("wwn") or "").strip()
    if serial:
        return "SN" + serial
    if wwn:
        return "WWN " + wwn
    return str(record.get("id") or "")


def _disk_alert_identity(disk: dict) -> tuple[str, str]:
    """Return (alert key id, display name) for a disk.

    The key uses the persistent internal disk ID so display-name switches
    never create a new alert or a false recovery; disks without an ID fall
    back to the device name, which is the last-resort identity.
    """
    disk_id = str(disk.get("diskId") or "").strip()
    if not DISK_ID_RE.fullmatch(disk_id):
        disk_id = str(disk.get("id") or "").strip()
    display = str(disk.get("displayName") or disk.get("id") or "").strip()
    return disk_id, display


def _find_disk_by_key(disks: list[dict], disk_key: str) -> dict | None:
    """Find a disk by its alert key identity (internal ID or device name)."""
    for disk in disks:
        if not isinstance(disk, dict):
            continue
        if str(disk.get("diskId") or "").strip() == disk_key:
            return disk
        if str(disk.get("id") or "").strip() == disk_key:
            return disk
    return None


def derive_alerts(snapshot: dict) -> list[dict]:
    alerts = []
    storage = snapshot.get("storage", {})
    system = snapshot.get("system", {})
    # The first fast snapshot intentionally has no slow SMART/ZFS data yet.
    # Do not report "not detected" until the slow pass has completed at least once.
    warming = not snapshot.get("meta", {}).get("smartReady", True)

    for pool in storage.get("pools", []):
        health = str(pool.get("health") or "").upper()
        if health and health != "ONLINE":
            health_label = {
                "DEGRADED": "降级",
                "FAULTED": "故障",
                "OFFLINE": "离线",
                "UNAVAIL": "不可用",
                "REMOVED": "已移除",
            }.get(health, health)
            alerts.append({
                "severity": "critical" if health in ("FAULTED", "UNAVAIL") else "warning",
                "title": "存储池 " + str(pool.get("name")) + " 状态 " + health_label,
                "detail": pool_alert_detail(pool),
                "source": "ZFS",
                "key": "zfs:pool:" + str(pool.get("name")) + ":health",
            })
        capacity = as_float(pool.get("capacity"), 0) or 0
        if capacity >= 95:
            alerts.append({
                "severity": "critical",
                "title": "存储池 " + str(pool.get("name")) + " 容量告急",
                "detail": "已使用 " + str(pool.get("capacity")) + "%，ZFS 写入性能可能下降。",
                "source": "ZFS",
                "key": "zfs:pool:" + str(pool.get("name")) + ":capacity",
            })
        elif capacity >= 85:
            alerts.append({
                "severity": "warning",
                "title": "存储池 " + str(pool.get("name")) + " 容量超过 85%",
                "detail": "已使用 " + str(pool.get("capacity")) + "%，建议清理或扩容。",
                "source": "ZFS",
                "key": "zfs:pool:" + str(pool.get("name")) + ":capacity",
            })
        scan = pool.get("scan") or {}
        scan_errors = as_int(scan.get("errors"), 0) or 0
        if scan_errors > 0:
            scan_label = "重建" if str(scan.get("type") or "").lower() == "resilver" else "数据校验"
            alerts.append({
                "severity": "critical",
                "title": "存储池 " + str(pool.get("name")) + " " + scan_label + "发现错误",
                "detail": "上次" + scan_label + "报告 " + str(scan_errors) + " 个错误。",
                "source": "ZFS",
                "key": "zfs:pool:" + str(pool.get("name")) + ":scan",
            })
        if not warming:
            error_state, error_text = zfs_data_error_state(pool)
            if error_state == "errors":
                alerts.append({
                    "severity": "critical",
                    "title": "存储池 " + str(pool.get("name")) + " 存在 ZFS 数据错误",
                    "detail": _shorten(_plain_text(error_text), 300),
                    "source": "ZFS",
                    "key": "zfs:pool:" + str(pool.get("name")) + ":errors",
                })
            elif error_state == "unknown":
                alerts.append({
                    "severity": "warning",
                    "title": "存储池 " + str(pool.get("name")) + " 数据错误状态未知",
                    "detail": "未能读取 zpool status 的 errors 字段，无法确认数据完整性；请运行 zpool status -v 检查。",
                    "source": "ZFS",
                    "key": "zfs:pool:" + str(pool.get("name")) + ":errors",
                })

    for disk in storage.get("disks", []):
        issues = disk.get("issues") or []
        disk_key_id, disk_label = _disk_alert_identity(disk)
        if disk.get("health") == "FAILED":
            issue_text = "，".join(
                (str(issue.get("code")) + " " if issue.get("code") else "")
                + str(issue.get("name")) + " = " + str(issue.get("raw"))
                for issue in issues[:3]
            )
            detail = ("关键指标：" + issue_text + "。" if issue_text else "")
            detail += "请立即备份数据，检查 0E、坏道等关键指标，必要时更换硬盘。"
            alerts.append({
                "severity": "critical",
                "title": "硬盘 " + disk_label + " 出现严重 SMART 异常",
                "detail": detail,
                "source": "SMART",
                "key": "smart:disk:" + disk_key_id,
            })
        elif issues:
            alerts.append({
                "severity": "warning",
                "title": "硬盘 " + disk_label + " 出现 SMART 异常",
                "detail": "，".join(
                    (str(issue.get("code")) + " " if issue.get("code") else "")
                    + str(issue.get("name")) + " = " + str(issue.get("raw"))
                    for issue in issues[:3]
                ),
                "source": "SMART",
                "key": "smart:disk:" + disk_key_id,
            })

    disks = storage.get("disks") or []
    if warming and (not storage.get("pools") or not disks):
        alerts.append({
            "severity": "info",
            "title": "正在读取 SMART / ZFS 数据",
            "detail": "CPU、内存和温度已可用，慢速指标会在首次采集完成后补齐。",
            "source": "SYSTEM",
            "key": "system:warming",
        })
    elif not storage.get("pools"):
        alerts.append({
            "severity": "info",
            "title": "未检测到 ZFS 存储池",
            "detail": "请确认 zpool 可用，并且采集器有权读取 ZFS 状态。",
            "source": "ZFS",
            "key": "zfs:no-pools",
        })
    if not disks and not warming:
        alerts.append({
            "severity": "info",
            "title": "未获取到硬盘 SMART 数据",
            "detail": "请确认 lsblk 与 smartctl 已安装，并检查执行权限。",
            "source": "SMART",
            "key": "smart:no-data",
        })
    elif disks:
        unavailable = [disk for disk in disks if disk.get("smartAvailable") is False and not disk.get("standby")]
        if unavailable:
            alerts.append({
                "severity": "info",
                "title": "部分硬盘 SMART 数据不可用",
                "detail": "，".join(str(disk.get("id")) for disk in unavailable[:4]) + "：请检查 smartctl 权限、USB/RAID 透传或设备是否启用 SMART。",
                "source": "SMART",
                "key": "smart:unavailable",
            })
    sensors = snapshot.get("thermal", {}).get("sensors") or []
    if not sensors and not warming:
        alerts.append({
            "severity": "info",
            "title": "未检测到温度传感器",
            "detail": "请加载 coretemp / k10temp / nct6775 等 hwmon 驱动。",
            "source": "THERMAL",
            "key": "thermal:no-sensors",
        })

    cpu_temp = system.get("cpu", {}).get("temperature")
    if cpu_temp is not None:
        if cpu_temp >= 90:
            alerts.append({"severity": "critical", "title": "CPU 温度过高", "detail": "当前 " + str(round(cpu_temp)) + "°C，请检查散热。", "source": "THERMAL", "key": "thermal:cpu"})
        elif cpu_temp >= 80:
            alerts.append({"severity": "warning", "title": "CPU 温度偏高", "detail": "当前 " + str(round(cpu_temp)) + "°C。", "source": "THERMAL", "key": "thermal:cpu"})

    gpu = system.get("gpu") or {}
    gpu_temp = as_float(gpu.get("temperature"))
    if gpu_temp is not None:
        if gpu_temp >= 88:
            alerts.append({"severity": "critical", "title": "GPU 温度过高", "detail": "当前 " + str(round(gpu_temp)) + "°C，请检查散热。", "source": "THERMAL", "key": "thermal:gpu"})
        elif gpu_temp >= 80:
            alerts.append({"severity": "warning", "title": "GPU 温度偏高", "detail": "当前 " + str(round(gpu_temp)) + "°C。", "source": "THERMAL", "key": "thermal:gpu"})

    for disk in storage.get("disks", []):
        temp = as_float(disk.get("temperature"))
        if temp is None:
            continue
        disk_type = str(disk.get("type") or "")
        disk_kind = {"HDD": "hdd", "NVMe": "nvme", "SSD": "ssd"}.get(disk_type)
        severity = temperature_severity(disk_kind, temp)
        if severity in ("warning", "critical"):
            label = {"HDD": "硬盘", "NVMe": "NVMe", "SSD": "SSD"}.get(disk_type, "硬盘")
            verdict = "过高" if severity == "critical" else "偏高"
            detail = "当前 " + str(round(temp)) + "°C"
            if disk_type == "HDD" and severity == "critical":
                detail += "，请检查风道和硬盘散热。"
            else:
                detail += "。"
            disk_key_id, disk_label = _disk_alert_identity(disk)
            alerts.append({
                "severity": severity,
                "title": label + " " + disk_label + " 温度" + verdict,
                "detail": detail,
                "source": "THERMAL",
                "key": "thermal:disk:" + disk_key_id,
            })

    for array in storage.get("mdArrays", []):
        name = str(array.get("name"))
        role = str(array.get("role") or "unknown")
        role_prefix = {"system": "系统盘", "storage": "存储空间"}.get(role, "磁盘阵列")
        health = str(array.get("health") or "").upper()
        if health and health != "ONLINE":
            alerts.append({
                "severity": "critical" if health == "FAILED" else "warning",
                "title": role_prefix + " " + name + " " + ("故障" if health == "FAILED" else "降级"),
                "detail": "RAID 状态 " + str(array.get("active")) + "/" + str(array.get("total")) + "，请检查 mdadm。",
                "source": "STORAGE",
                "key": "storage:md:" + name,
            })
        elif array.get("noRedundancy"):
            expected = array.get("expectedMembers")
            alerts.append({
                "severity": "warning",
                "title": role_prefix + " " + name + " 无冗余",
                "detail": "RAID 状态 " + str(array.get("active")) + "/" + str(array.get("total")) + "，低于期望成员数 " + str(expected) + "；请恢复冗余或确认接受缩容。",
                "source": "STORAGE",
                "key": "storage:md:" + name,
            })

    for sensor in snapshot.get("thermal", {}).get("sensors", []):
        if sensor.get("kind") != "dimm":
            continue
        value = as_float(sensor.get("value"))
        if value is None:
            continue
        if value >= 85:
            alerts.append({"severity": "critical", "title": str(sensor.get("label")) + " 温度过高", "detail": "当前 " + str(round(value)) + "°C，请检查内存散热。", "source": "THERMAL", "key": "thermal:dimm:" + str(sensor.get("label"))})
        elif value >= 80:
            alerts.append({"severity": "warning", "title": str(sensor.get("label")) + " 温度偏高", "detail": "当前 " + str(round(value)) + "°C。", "source": "THERMAL", "key": "thermal:dimm:" + str(sensor.get("label"))})

    for voltage in snapshot.get("thermal", {}).get("voltages", []):
        label = str(voltage.get("label") or "")
        value = as_float(voltage.get("value"))
        nominal = as_float(voltage.get("nominal"))
        if value is None or nominal is None or nominal <= 0:
            continue
        deviation = abs(value - nominal) / nominal
        if deviation >= 0.10:
            alerts.append({"severity": "critical", "title": "主板 " + label + " 电压异常", "detail": "当前 " + str(value) + " V，标称 " + str(nominal) + " V。", "source": "VOLTAGE", "key": "voltage:" + label})
        elif deviation >= 0.05:
            alerts.append({"severity": "warning", "title": "主板 " + label + " 电压偏离", "detail": "当前 " + str(value) + " V，标称 " + str(nominal) + " V。", "source": "VOLTAGE", "key": "voltage:" + label})

    optical = (system.get("network") or {}).get("optical") or {}
    optical_temp = as_float(optical.get("temperature"))
    if optical_temp is not None:
        if optical_temp >= 75:
            alerts.append({"severity": "critical", "title": "光模块温度过高", "detail": "当前 " + str(round(optical_temp)) + "°C。", "source": "OPTICAL", "key": "optical:temperature"})
        elif optical_temp >= 65:
            alerts.append({"severity": "warning", "title": "光模块温度偏高", "detail": "当前 " + str(round(optical_temp)) + "°C。", "source": "OPTICAL", "key": "optical:temperature"})
    rx_power = as_float(optical.get("rxPowerDbm"))
    if rx_power is not None and rx_power < -18:
        alerts.append({"severity": "critical", "title": "光模块接收光功率过低", "detail": "RX " + str(rx_power) + " dBm，请检查光纤和模块。", "source": "OPTICAL", "key": "optical:rx"})
    elif rx_power is not None and rx_power < -14:
        alerts.append({"severity": "warning", "title": "光模块接收光功率偏低", "detail": "RX " + str(rx_power) + " dBm。", "source": "OPTICAL", "key": "optical:rx"})

    memory_percent = as_float(system.get("memory", {}).get("percent"), 0) or 0
    if memory_percent >= 95:
        alerts.append({"severity": "critical", "title": "内存占用超过 95%", "detail": "当前 " + str(round(memory_percent, 1)) + "%，可能出现 OOM。", "source": "MEMORY", "key": "system:memory"})
    elif memory_percent >= 90:
        alerts.append({"severity": "warning", "title": "内存占用超过 90%", "detail": "当前 " + str(round(memory_percent, 1)) + "%。", "source": "MEMORY", "key": "system:memory"})

    ups = snapshot.get("power", {}).get("ups")
    if ups and ups.get("status") != "online":
        alerts.append({"severity": "warning", "title": "UPS 已切换到电池供电", "detail": "剩余续航 " + str(ups.get("runtimeMinutes") or "—") + " 分钟。", "source": "UPS", "key": "ups:battery"})

    return alerts


def _notifiable_alerts(snapshot: dict) -> dict[str, dict]:
    """Return warning/critical alerts keyed by a stable alert identity."""
    active: dict[str, dict] = {}
    for alert in snapshot.get("alerts") or []:
        if not isinstance(alert, dict):
            continue
        severity = str(alert.get("severity") or "").lower()
        if severity not in NOTIFY_SEVERITIES:
            continue
        title = str(alert.get("title") or "异常").strip()
        source = str(alert.get("source") or "").strip()
        key = str(alert.get("key") or (source + ":" + title))
        active[key] = {
            "key": key,
            "severity": severity,
            "title": title,
            "detail": str(alert.get("detail") or "").strip(),
            "source": source,
        }
    return active


def _is_slow_alert_key(key: str) -> bool:
    """Slow-channel alerts must not be judged before SMART/ZFS are ready."""
    return str(key or "").startswith(SLOW_ALERT_PREFIXES)


def _alert_signature_title(key: str, item: dict) -> str:
    """Ignore role label changes when deciding if an md alert content changed."""
    title = str(item.get("title") or "")
    if str(key or "").startswith("storage:md:"):
        for prefix in ("系统盘 ", "存储空间 ", "磁盘阵列 "):
            if title.startswith(prefix):
                return title[len(prefix):]
    return title


def _recovery_confirmed(key: str, snapshot: dict) -> bool:
    """Require a fresh, positive normal observation before clearing an alert."""
    meta = snapshot.get("meta") or {}
    freshness = _freshness_state(meta.get("freshness"))
    if freshness.get("fastStale"):
        return False
    slow_ok = (
        not freshness.get("slowStale")
        and bool(freshness.get("smartReady", True))
        and bool(meta.get("smartReady", True))
        and not str((meta.get("freshness") or {}).get("slowError") or "").strip()
    )
    storage = snapshot.get("storage") or {}

    if key.startswith("smart:disk:"):
        if not slow_ok or not meta.get("smartReady", True):
            return False
        disk_id = key[len("smart:disk:"):]
        disk = _find_disk_by_key(storage.get("disks") or [], disk_id)
        return bool(
            disk
            and not disk.get("standby")
            and disk.get("smartAvailable") is not False
            and disk.get("health") == "PASSED"
            and not (disk.get("issues") or [])
        )

    if key.startswith("zfs:pool:"):
        if not slow_ok:
            return False
        remainder = key[len("zfs:pool:"):]
        pool_name, separator, field = remainder.rpartition(":")
        if not separator:
            return False
        pool = next((item for item in (storage.get("pools") or []) if item.get("name") == pool_name), None)
        if not pool or str(pool.get("health") or "").upper() != "ONLINE":
            return False
        if field == "errors":
            return zfs_data_error_state(pool)[0] == "none"
        if field == "scan":
            scan = pool.get("scan") or {}
            errors = as_int(scan.get("errors"))
            return errors is not None and errors == 0
        if field == "capacity":
            capacity = as_float(pool.get("capacity"))
            return capacity is not None and capacity < 85
        return True

    system = snapshot.get("system") or {}
    thermal = snapshot.get("thermal") or {}
    if key == "thermal:cpu":
        return ((system.get("cpu") or {}).get("temperature")) is not None
    if key == "thermal:gpu":
        return ((system.get("gpu") or {}).get("temperature")) is not None
    if key.startswith("thermal:disk:"):
        if not slow_ok:
            return False
        disk_id = key[len("thermal:disk:"):]
        disk = _find_disk_by_key(storage.get("disks") or [], disk_id)
        return bool(disk and disk.get("temperature") is not None)
    if key.startswith("thermal:dimm:"):
        label = key[len("thermal:dimm:"):]
        return any(
            sensor.get("label") == label and sensor.get("value") is not None
            for sensor in (thermal.get("sensors") or [])
        )
    if key.startswith("voltage:"):
        label = key[len("voltage:"):]
        return any(
            item.get("label") == label and item.get("value") is not None
            for item in (thermal.get("voltages") or [])
        )
    optical = ((system.get("network") or {}).get("optical") or {})
    if key == "optical:temperature":
        return optical.get("temperature") is not None
    if key == "optical:rx":
        return optical.get("rxPowerDbm") is not None
    if key == "system:memory":
        return ((system.get("memory") or {}).get("percent")) is not None
    if key == "ups:battery":
        if not slow_ok:
            return False
        ups = (snapshot.get("power") or {}).get("ups")
        return bool(ups and ups.get("status") == "online")
    if key.startswith("storage:md:"):
        if not slow_ok:
            return False
        name = key[len("storage:md:"):]
        array = next((item for item in (storage.get("mdArrays") or []) if item.get("name") == name), None)
        return bool(array and str(array.get("health") or "").upper() == "ONLINE")

    # Unknown keys can still recover when the fast observation is fresh, but
    # never while the whole snapshot is stale.
    return freshness.get("level") != "stale"


def _plain_text(value) -> str:
    return " ".join(str(value or "").split())


def _shorten(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[: max(1, limit - 1)] + "…"


def _number_text(value, digits: int = 1) -> str | None:
    number = as_float(value)
    if number is None:
        return None
    text = ("%." + str(digits) + "f") % number
    return text.rstrip("0").rstrip(".") or "0"


def _format_bytes(value) -> str:
    number = as_float(value)
    if number is None:
        return "—"
    units = ("B", "KiB", "MiB", "GiB", "TiB", "PiB")
    index = 0
    while abs(number) >= 1024 and index < len(units) - 1:
        number /= 1024
        index += 1
    if index == 0:
        return str(int(number)) + " " + units[index]
    return _number_text(number) + " " + units[index]


def _format_time(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp).astimezone().strftime("%Y-%m-%d %H:%M:%S")


def _byte_length(text: str) -> int:
    return len(text.encode("utf-8"))


def _split_long_line(line: str, limit: int) -> list[str]:
    if _byte_length(line) <= limit:
        return [line]
    parts = []
    current = []
    used = 0
    for char in line:
        size = _byte_length(char)
        if used + size > limit and current:
            parts.append("".join(current))
            current = []
            used = 0
        current.append(char)
        used += size
    if current:
        parts.append("".join(current))
    return parts or [""]


def _split_message(content: str, limit: int = NOTIFY_TEXT_LIMIT) -> list[str]:
    """Split a text message on line boundaries without splitting UTF-8 bytes."""
    chunks = []
    current = ""
    for line in content.splitlines():
        for piece in _split_long_line(line, limit):
            candidate = piece if not current else current + "\n" + piece
            if _byte_length(candidate) <= limit:
                current = candidate
            else:
                if current:
                    chunks.append(current)
                current = piece
    if current:
        chunks.append(current)
    return chunks or [""]


def _format_alert_message(
    hostname: str,
    active: dict[str, dict],
    recovered: list[dict],
    mode: str,
    timestamp: float,
    repeat_seconds: int = NOTIFY_REPEAT_SECONDS,
    removed_lines: list[str] | None = None,
    identity_lines: list[str] | None = None,
) -> str:
    headings = {
        "alert": "【HOMEPORT 异常告警】",
        "update": "【HOMEPORT 告警更新】",
        "reminder": "【HOMEPORT 异常提醒】",
        "recovery": "【HOMEPORT 恢复通知】",
        "removal": "【HOMEPORT 硬盘移除通知】",
    }
    lines = [headings.get(mode, "【HOMEPORT 异常告警】") + hostname,
             "时间：" + _format_time(timestamp)]

    def ordered(items):
        return sorted(items, key=lambda item: (
            0 if item.get("severity") == "critical" else 1,
            str(item.get("key") or ""),
        ))

    if active:
        lines.append("当前异常 %d 项：" % len(active))
        for item in ordered(active.values()):
            label = "严重" if item.get("severity") == "critical" else "警告"
            lines.append("[%s] %s" % (label, _plain_text(item.get("title"))))
            detail = _plain_text(item.get("detail"))
            if detail:
                lines.append(detail)
    if recovered:
        lines.append("以下异常已恢复：" if not active else "已恢复：")
        for item in ordered(recovered):
            label = "严重" if item.get("severity") == "critical" else "警告"
            lines.append("- [%s] %s" % (label, _plain_text(item.get("title"))))
    if removed_lines:
        lines.append("以下硬盘已移除/更换，相关告警已关闭：" if not active else "硬盘已移除/更换：")
        lines.extend(removed_lines)
    if identity_lines:
        lines.append("硬盘标识更新（内部告警不变）：")
        lines.extend(identity_lines)
    if mode == "reminder":
        hours = repeat_seconds / 3600
        lines.append("异常状态持续，每 %s 小时提醒一次。" % ("%g" % hours))
    return "\n".join(lines)


def _format_daily_status(snapshot: dict, timestamp: float, active_alerts: dict | None = None) -> str:
    meta = snapshot.get("meta") or {}
    system = snapshot.get("system") or {}
    storage = snapshot.get("storage") or {}
    hostname = str(meta.get("hostname") or socket.gethostname())
    lines = ["【HOMEPORT 每日状态】" + hostname, "时间：" + _format_time(timestamp)]

    alerts = _notifiable_alerts(snapshot) if active_alerts is None else active_alerts
    if alerts:
        titles = [_plain_text(item.get("title")) for item in alerts.values()]
        preview = "、".join(titles[:3]) + (" 等" if len(titles) > 3 else "")
        lines.append("告警：%d 项（%s）" % (len(alerts), preview))
    else:
        lines.append("告警：无")

    uptime = as_int(meta.get("uptimeSeconds"))
    if uptime is not None:
        days, remainder = divmod(max(0, uptime), 86400)
        hours = remainder // 3600
        if days:
            lines.append("运行：%d 天 %d 小时" % (days, hours))
        elif hours:
            lines.append("运行：%d 小时" % hours)

    cpu = system.get("cpu") or {}
    cpu_parts = []
    usage = _number_text(cpu.get("usage"))
    if usage is not None:
        cpu_parts.append("占用 " + usage + "%")
    temperature = _number_text(cpu.get("temperature"))
    if temperature is not None:
        cpu_parts.append("温度 " + temperature + "°C")
    if cpu_parts:
        lines.append("CPU：" + "，".join(cpu_parts))

    memory = system.get("memory") or {}
    memory_text = _number_text(memory.get("percent"))
    if memory_text is not None:
        memory_line = "内存：" + memory_text + "%"
        used = as_int(memory.get("usedBytes"))
        total = as_int(memory.get("totalBytes"))
        if used is not None and total:
            memory_line += "（%s / %s）" % (_format_bytes(used), _format_bytes(total))
        lines.append(memory_line)

    gpu = system.get("gpu") or {}
    if gpu:
        gpu_line = "GPU：" + _plain_text(gpu.get("name") or "GPU")
        gpu_temp = _number_text(gpu.get("temperature"))
        if gpu_temp is not None:
            gpu_line += " " + gpu_temp + "°C"
        lines.append(gpu_line)

    pools = storage.get("pools") or []
    if pools:
        pool_parts = []
        for pool in pools[:4]:
            name = _shorten(_plain_text(pool.get("name") or "存储池"), 28)
            health = str(pool.get("health") or "?").upper()
            capacity = _number_text(pool.get("capacity"))
            pool_parts.append(name + " " + health + ((" " + capacity + "%") if capacity else ""))
        if len(pools) > 4:
            pool_parts.append("…")
        lines.append("存储池：" + "；".join(pool_parts))
    else:
        lines.append("存储池：未检测到")

    disks = storage.get("disks") or []
    if disks:
        summary = storage.get("smartSummary") or {}
        smart_parts = []
        for key, label in (("checked", "已检测"), ("standby", "待机"), ("passed", "正常"), ("warnings", "警告"),
                           ("failed", "失败"), ("unavailable", "不可用")):
            value = as_int(summary.get(key))
            if value is not None:
                smart_parts.append(label + " " + str(value))
        if smart_parts:
            lines.append("磁盘 SMART：" + "，".join(smart_parts))
        temps = []
        for disk in disks[:8]:
            temp = _number_text(disk.get("temperature"))
            if temp is not None:
                temps.append(str(disk.get("id")) + " " + temp + "°C")
        if temps:
            lines.append("盘温：" + "，".join(temps) + (" 等" if len(disks) > 8 else ""))

    arrays = storage.get("mdArrays") or []
    if arrays:
        array_parts = []
        for array in arrays[:4]:
            health = str(array.get("health") or "").upper()
            label = {"ONLINE": "正常", "DEGRADED": "降级", "FAILED": "故障"}.get(health, health or "未知")
            detail = " ".join(str(part) for part in (
                array.get("name"), str(array.get("level") or "").upper()
            ) if part)
            active = as_int(array.get("active"))
            total = as_int(array.get("total"))
            if active is not None and total is not None:
                detail += " %d/%d" % (active, total)
            array_parts.append(detail + " " + label)
        if len(arrays) > 4:
            array_parts.append("…")
        lines.append("磁盘阵列：" + "；".join(array_parts))

    services = snapshot.get("services") or []
    if services:
        running = [item for item in services if item.get("state") == "running"]
        service_line = "服务：%d/%d 运行" % (len(running), len(services))
        stopped = [str(item.get("name") or "?") for item in services
                   if item.get("state") != "running"]
        if stopped:
            service_line += "（已停止：" + "、".join(stopped[:4])
            service_line += "…" if len(stopped) > 4 else ""
            service_line += "）"
        lines.append(service_line)

    docker = storage.get("docker") or {}
    if docker.get("available"):
        containers = docker.get("containers") or []
        running = sum(1 for item in containers if item.get("state") == "running")
        lines.append("Docker：%d/%d 运行" % (running, len(containers)))

    ups = (snapshot.get("power") or {}).get("ups")
    if ups:
        ups_parts = ["在线" if ups.get("status") == "online" else "电池供电"]
        battery = _number_text(ups.get("batteryPercent"))
        if battery is not None:
            ups_parts.append("电量 " + battery + "%")
        load = _number_text(ups.get("loadPercent"))
        if load is not None:
            ups_parts.append("负载 " + load + "%")
        runtime = _number_text(ups.get("runtimeMinutes"))
        if runtime is not None:
            ups_parts.append("续航 " + runtime + " 分钟")
        lines.append("UPS：" + "，".join(ups_parts))
    else:
        lines.append("UPS：未检测到")

    if not meta.get("smartReady", True):
        lines.append("注意：SMART/ZFS 尚未就绪，磁盘、存储池与阵列信息可能不完整。")

    return "\n".join(lines)


def _state_dir_path() -> Path:
    base = os.environ.get("HOMEPORT_STATE_DIR") or os.environ.get("STATE_DIRECTORY") or "/var/lib/nas-monitor"
    first = str(base).split(":")[0].strip() or "/var/lib/nas-monitor"
    return Path(first)


def _default_state_path() -> Path:
    return _state_dir_path() / "notify-state.json"


def _md_expected_state_path() -> Path:
    return _state_dir_path() / "md-expected.json"


def _parse_md_expected_env(raw: str | None = None) -> dict[str, int]:
    """Parse ``NAS_MONITOR_MD_EXPECTED=md0=1,md1=2`` operator overrides."""
    if raw is None:
        raw = os.environ.get("NAS_MONITOR_MD_EXPECTED", "")
    expected: dict[str, int] = {}
    for token in re.split(r"[,;\s]+", str(raw or "").strip()):
        if not token:
            continue
        name, separator, count_text = token.partition("=")
        name = name.strip()
        count = as_int(count_text.strip())
        if not separator or not re.fullmatch(r"md\d+", name) or count is None or count <= 0:
            print("[md] ignored invalid expected member entry:", token, flush=True)
            continue
        expected[name] = count
    return expected


def _update_md_expected(
    expected: dict[str, int],
    arrays: list[dict],
    roles: dict[str, str],
) -> bool:
    """Raise the auto baseline for system arrays when their member count grows."""
    changed = False
    for array in arrays:
        if not isinstance(array, dict):
            continue
        name = str(array.get("name") or "")
        if roles.get(name) != "system":
            continue
        identity = str(array.get("uuid") or name)
        total = as_int(array.get("total"))
        if total is None or total <= 0:
            continue
        previous = as_int(expected.get(identity))
        if previous is None or total > previous:
            expected[identity] = total
            changed = True
    return changed


def _decorate_md_arrays(
    arrays: list[dict],
    roles: dict[str, str],
    expected: dict[str, int],
    overrides: dict[str, int],
) -> list[dict]:
    decorated = []
    for array in arrays or []:
        if not isinstance(array, dict):
            continue
        item = dict(array)
        name = str(item.get("name") or "")
        identity = str(item.get("uuid") or name)
        role = str(roles.get(name) or "unknown")
        total = as_int(item.get("total"))
        auto_expected = as_int(expected.get(identity))
        override = as_int(overrides.get(name))
        effective_expected = override if override is not None else auto_expected
        item["role"] = role
        item["expectedMembers"] = effective_expected
        item["noRedundancy"] = bool(
            role == "system"
            and total is not None
            and effective_expected is not None
            and total < effective_expected
        )
        item["shrinkAccepted"] = bool(
            override is not None
            and auto_expected is not None
            and total is not None
            and total == override
            and total < auto_expected
        )
        decorated.append(item)
    return decorated


def _read_wecom_url(path: str) -> str:
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError:
        return ""
    for line in text.splitlines():
        line = line.strip()
        if line:
            return line
    return ""


def _resolve_wecom_webhook() -> str:
    """Prefer systemd's credential, then the plain URL file, then env."""
    credential_dir = os.environ.get("CREDENTIALS_DIRECTORY", "").strip()
    if credential_dir:
        url = _read_wecom_url(str(Path(credential_dir) / "wecom-webhook"))
        if url:
            return url
    url = os.environ.get("HOMEPORT_WECOM_WEBHOOK", "").strip()
    if url:
        return url
    return _read_wecom_url("/etc/nas-monitor/wecom-webhook")


def _post_wecom_text(webhook_url: str, content: str) -> bool:
    if not _valid_wecom_webhook(webhook_url):
        print("[notify] WeCom webhook rejected: invalid URL", flush=True)
        return False
    payload = json.dumps(
        {"msgtype": "text", "text": {"content": content}},
        ensure_ascii=False,
    ).encode("utf-8")
    request = urllib.request.Request(
        webhook_url,
        data=payload,
        headers={"Content-Type": "application/json; charset=utf-8"},
        method="POST",
    )
    try:
        with _WECOM_OPENER.open(request, timeout=8) as response:
            raw = response.read(4096)
        data = json.loads(raw.decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        print("[notify] WeCom HTTP error:", exc.code, flush=True)
        return False
    except Exception as exc:
        print("[notify] WeCom request failed:", type(exc).__name__, flush=True)
        return False
    if not isinstance(data, dict) or data.get("errcode", -1) != 0:
        errcode = data.get("errcode") if isinstance(data, dict) else None
        print("[notify] WeCom rejected message, errcode:", errcode, flush=True)
        return False
    return True


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Never follow redirects from the fixed WeCom endpoint."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_WECOM_OPENER = urllib.request.build_opener(_NoRedirectHandler())


def _valid_wecom_webhook(webhook_url: str) -> bool:
    """Accept only the official WeCom robot endpoint, including its key."""
    try:
        parsed = urlparse(webhook_url or "")
        port = parsed.port
    except ValueError:
        return False
    if parsed.scheme != "https" or parsed.hostname != "qyapi.weixin.qq.com":
        return False
    if port not in (None, 443) or parsed.username or parsed.password:
        return False
    if parsed.path != "/cgi-bin/webhook/send" or parsed.fragment:
        return False
    return bool(re.fullmatch(r"key=[A-Za-z0-9_-]+", parsed.query))



_SHARED_STATE_LOCK = threading.Lock()
_SHARED_STATE: StateStore | None = None
_SHARED_STATE_DIR: Path | None = None


def shared_state_store() -> StateStore:
    """The process-wide StateStore; collector and notifier share one lock."""
    global _SHARED_STATE, _SHARED_STATE_DIR
    with _SHARED_STATE_LOCK:
        state_dir = _state_dir_path()
        if _SHARED_STATE is None or _SHARED_STATE_DIR != state_dir:
            _SHARED_STATE = StateStore(state_dir, clock=time.time)
            _SHARED_STATE_DIR = state_dir
        return _SHARED_STATE


class Notifier:
    """Send warning/critical alert changes and a daily summary to WeCom.

    Alert bookkeeping (since, lastAlertSent, lastDaily) lives in the shared
    StateStore; sending happens without holding the store lock, and a
    successful send commits only the fields it touched.
    """

    def __init__(
        self,
        webhook_url: str,
        state_path: Path | str | None = None,
        repeat_seconds: int = NOTIFY_REPEAT_SECONDS,
        daily_hour: int = NOTIFY_DAILY_HOUR,
        retry_seconds: int = NOTIFY_RETRY_SECONDS,
        clock=time.time,
    ) -> None:
        self._webhook = str(webhook_url or "").strip()
        if not _valid_wecom_webhook(self._webhook):
            raise ValueError("invalid WeCom webhook URL")
        self._repeat_seconds = max(1, int(repeat_seconds))
        self._daily_hour = max(0, min(23, int(daily_hour)))
        self._retry_seconds = max(1, int(retry_seconds))
        self._clock = clock or time.time
        if state_path is not None:
            # Back-compat for tests/tools: a dedicated directory gets its
            # own StateStore instead of the process-wide one.  Migration is
            # disabled here so a test/tool directory can never archive the
            # global state files.
            self._store = StateStore(
                Path(state_path).parent,
                clock=self._clock,
                migration_source={},
            )
        else:
            self._store = shared_state_store()
        self._lock = threading.Lock()
        self._event = threading.Event()
        self._stop_event = threading.Event()
        self._pending_snapshot: dict | None = None
        self._pending_removed: list[dict] = []
        self._alert_retry_after = 0.0
        self._daily_retry_after = 0.0
        self._chunk_lock = threading.Lock()
        self._chunk_progress: dict[str, int] = {}
        self._pending_alert: tuple[str, dict] | None = None
        self._pending_daily: tuple[str, str] | None = None
        self._thread = threading.Thread(target=self._run, name="homeport-notify", daemon=True)

    def start(self) -> None:
        print("[notify] WeCom enabled (repeat 6h, daily 08:00)", flush=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        self._event.set()
        if self._thread.is_alive():
            self._thread.join(timeout=2.0)

    def update(self, snapshot: dict, removed_disks: list[dict] | None = None) -> None:
        with self._lock:
            self._pending_snapshot = snapshot
            # Removal events must survive fast snapshots published between
            # two notifications: append (deduplicated) instead of overwriting.
            seen = {str(item.get("id")) for item in self._pending_removed if isinstance(item, dict)}
            for item in removed_disks or []:
                if not isinstance(item, dict):
                    continue
                disk_id = str(item.get("id") or "")
                if disk_id and disk_id not in seen:
                    seen.add(disk_id)
                    self._pending_removed.append(item)
        self._event.set()

    def _run(self) -> None:
        while not self._stop_event.is_set():
            self._event.wait()
            self._event.clear()
            if self._stop_event.is_set():
                break
            with self._lock:
                snapshot = self._pending_snapshot
                self._pending_snapshot = None
                removed_disks = self._pending_removed
                self._pending_removed = []
            if snapshot is None:
                # A removal event without a snapshot must not be lost.
                if removed_disks:
                    with self._lock:
                        seen = {str(item.get("id")) for item in self._pending_removed if isinstance(item, dict)}
                        for item in removed_disks:
                            if isinstance(item, dict):
                                disk_id = str(item.get("id") or "")
                                if disk_id and disk_id not in seen:
                                    seen.add(disk_id)
                                    self._pending_removed.append(item)
                    self._event.set()
                continue
            try:
                self._process(snapshot, removed_disks=removed_disks)
            except Exception as exc:
                print("[notify] error:", type(exc).__name__, flush=True)

    def _process(self, snapshot: dict, removed_disks: list[dict] | None = None) -> None:
        now = float(self._clock())
        meta = snapshot.get("meta") or {}
        smart_ready = bool(meta.get("smartReady"))
        hostname = str(meta.get("hostname") or socket.gethostname())
        current_all = _notifiable_alerts(snapshot)
        previous = self._store.alerts()
        current_with_since: dict[str, dict] = {}
        storage = snapshot.get("storage") or {}
        # D-002: a confirmed disk removal closes its alerts as "removed",
        # never as a recovery; the notification says so explicitly.
        removed_ids = {
            str(item.get("id"))
            for item in (removed_disks or [])
            if isinstance(item, dict) and item.get("id")
        }
        removed_labels = {
            str(item.get("id")): str(item.get("displayName") or item.get("id"))
            for item in (removed_disks or [])
            if isinstance(item, dict) and item.get("id")
        }
        removed_alert_keys: dict[str, dict] = {}
        if removed_ids:
            for key, item in previous.items():
                if not isinstance(item, dict):
                    continue
                for prefix in ("smart:disk:", "thermal:disk:"):
                    if key.startswith(prefix) and key[len(prefix):] in removed_ids:
                        removed_alert_keys[key] = {
                            **dict(item),
                            "title": (item.get("baseTitle") or item.get("title") or "异常")
                            + "（硬盘已移除/更换，告警关闭）",
                            "detail": "硬盘 "
                            + removed_labels.get(key[len(prefix):], key[len(prefix):])
                            + " 已从物理盘清单中确认移除，相关告警已关闭；这不是恢复通知。",
                        }
        if not smart_ready:
            # Keep slow-channel alerts exactly as previously seen while the
            # slow collector is still warming; fast alerts keep flowing.
            for key, item in previous.items():
                if _is_slow_alert_key(key):
                    current_with_since[key] = dict(item)
            current = {
                key: item for key, item in current_all.items()
                if not _is_slow_alert_key(key)
            }
        else:
            current = current_all
        for key, item in current.items():
            entry = dict(item)
            since = as_float((previous.get(key) or {}).get("since"))
            entry["since"] = since if since and since > 0 else now
            current_with_since[key] = entry

        # A missing alert is not automatically a recovery: if the source is
        # unreadable or the device disappeared, keep the alert and mark it
        # unknown until a fresh normal sample confirms the change.
        for key, item in previous.items():
            if key in current_with_since:
                continue
            if _recovery_confirmed(key, snapshot):
                continue
            if key in removed_alert_keys:
                # Confirmed removal: close the alert as removed, not recovered.
                continue
            held = dict(item)
            if not held.get("unknown"):
                held["baseTitle"] = str(held.get("title") or "异常").strip()
                held["unknown"] = True
                held["title"] = held["baseTitle"] + "（当前状态未知）"
                held["detail"] = "未取得新的正常观测，保留上次告警；请检查采集状态或设备连接。"
            current_with_since[key] = held

        # Confirmed removals close their alerts explicitly; the message says
        # "removed/replaced", never "recovered".
        removed_lines: list[str] = []
        for key in sorted(removed_alert_keys):
            item = removed_alert_keys[key]
            label = "严重" if item.get("severity") == "critical" else "警告"
            removed_lines.append(
                "- [%s] %s" % (label, _plain_text(item.get("title")))
            )

        # D-002: a disk with an active alert whose display name switched
        # (SN -> WWN -> device) gets one "identity updated" notice per
        # switch.  The switch is only persisted AFTER the notification is
        # delivered successfully, so a failed send retries instead of
        # silently losing the notice.  Disks without active alerts only
        # update their display, no message.
        identity_switch_lines: list[str] = []
        pending_identity_updates: dict[str, dict] = {}
        with self._store.lock:
            identity_state = self._store.state.get("identitySwitches") or {}
            for key, item in previous.items():
                if not isinstance(item, dict) or key not in current_with_since:
                    continue
                if not key.startswith(("smart:disk:", "thermal:disk:")):
                    continue
                disk_key = key.split(":", 2)[2]
                disk = _find_disk_by_key(storage.get("disks") or [], disk_key)
                if disk is None:
                    continue
                display = str(disk.get("displayName") or "")
                if not display:
                    continue
                last_display = str((identity_state.get(disk_key) or {}).get("display") or "")
                if last_display and last_display != display:
                    identity_switch_lines.append(
                        "- 硬盘标识已更新：%s → %s（内部告警不变）" % (last_display, display)
                    )
                if last_display != display:
                    pending_identity_updates[disk_key] = {"display": display, "notifiedAt": now}

        def signature(mapping):
            return {
                key: (item.get("severity"), _alert_signature_title(key, item))
                for key, item in mapping.items()
            }

        changed = (
            signature(previous) != signature(current_with_since)
            or bool(removed_lines)
            or bool(identity_switch_lines)
        )
        last_sent = as_float(self._store.last_alert_sent())
        mode = None
        if current_with_since:
            if changed or last_sent is None:
                mode = "update" if previous and changed else "alert"
            elif now - last_sent >= self._repeat_seconds:
                mode = "reminder"
        elif previous and not removed_lines:
            mode = "recovery"
        elif removed_lines:
            mode = "removal"

        if mode is not None:
            if now >= self._alert_retry_after:
                if self._pending_alert is not None:
                    content, delivered_alerts = self._pending_alert
                else:
                    recovered = [
                        {
                            **dict(item),
                            "title": item.get("baseTitle") or item.get("title"),
                        }
                        for key, item in previous.items()
                        if key not in current_with_since and key not in removed_alert_keys
                    ]
                    content = _format_alert_message(
                        hostname, current_with_since, recovered, mode, now, self._repeat_seconds,
                        removed_lines=removed_lines,
                        identity_lines=identity_switch_lines,
                    )
                    delivered_alerts = current_with_since
                if self._send_notification(content):
                    self._pending_alert = None
                    self._store.replace_alerts(delivered_alerts, last_alert_sent=now)
                    self._alert_retry_after = 0.0
                    if pending_identity_updates:
                        with self._store.lock:
                            identity_state = self._store.state.setdefault("identitySwitches", {})
                            identity_state.update(pending_identity_updates)
                            self._store.commit_locked()
                else:
                    self._pending_alert = (content, delivered_alerts)
                    self._alert_retry_after = now + self._retry_seconds
        else:
            # Keep the latest alert text for the next reminder or recovery.
            self._pending_alert = None
            # Only persist when something actually changed; an unchanged
            # alert set must not trigger a write + fsync every cycle.
            with self._store.lock:
                changed_state = self._store.state.get("alerts") != current_with_since
                if pending_identity_updates:
                    identity_state = self._store.state.setdefault("identitySwitches", {})
                    identity_state.update(pending_identity_updates)
                    changed_state = True
                if changed_state:
                    self._store.state["alerts"] = current_with_since
                    self._store.commit_locked()

        local = time.localtime(now)
        today = time.strftime("%Y-%m-%d", local)
        if (
            local.tm_hour >= self._daily_hour
            and self._store.last_daily() != today
            and now >= self._daily_retry_after
        ):
            if self._pending_daily is not None and self._pending_daily[1] == today:
                content = self._pending_daily[0]
            else:
                content = _format_daily_status(snapshot, now, current_with_since)
            if self._send_notification(content):
                self._pending_daily = None
                with self._store.lock:
                    self._store.state["lastDaily"] = today
                    self._store.commit_locked()
                self._daily_retry_after = 0.0
            else:
                self._pending_daily = (content, today)
                self._daily_retry_after = now + self._retry_seconds

    def _send_notification(self, content: str) -> bool:
        chunks = _split_message(content)
        digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
        with self._chunk_lock:
            start = self._chunk_progress.get(digest, 0)
        start = max(0, min(int(start), len(chunks)))
        for index in range(start, len(chunks)):
            if not self._post_text(chunks[index]):
                self._remember_chunk_progress(digest, index)
                return False
            self._remember_chunk_progress(digest, index + 1)
        with self._chunk_lock:
            self._chunk_progress.pop(digest, None)
        return True

    def _remember_chunk_progress(self, digest: str, index: int) -> None:
        with self._chunk_lock:
            # Re-insert so the active message stays newest when trimming.
            self._chunk_progress.pop(digest, None)
            self._chunk_progress[digest] = index
            while len(self._chunk_progress) > 8:
                oldest = next(iter(self._chunk_progress))
                self._chunk_progress.pop(oldest, None)

    def _post_text(self, content: str) -> bool:
        return _post_wecom_text(self._webhook, content)


def summarize_smart(disks: list[dict]) -> dict:
    summary = {
        "checked": 0, "passed": 0, "warnings": 0, "failed": 0,
        "unknown": 0, "unavailable": 0, "standby": 0,
    }
    for disk in disks:
        if disk.get("standby"):
            summary["standby"] += 1
            continue
        if disk.get("smartAvailable") is False:
            summary["unavailable"] += 1
            continue
        summary["checked"] += 1
        health = disk.get("health")
        if health == "PASSED":
            summary["passed"] += 1
        elif health == "WARNING":
            summary["warnings"] += 1
        elif health == "FAILED":
            summary["failed"] += 1
        else:
            summary["unknown"] += 1
    return summary


def build_history_series(items: list[dict]) -> dict:
    """Build aligned history series for the dashboard charts."""
    arc_points = [
        item for item in items
        if item.get("arc") is not None
        and item.get("arcSize") is not None
        and item.get("arcMax") is not None
    ]
    return {
        "cpu": [item.get("cpu") for item in items],
        "memory": [item.get("memory") for item in items],
        "arc": [item.get("arc") for item in arc_points],
        "arcSize": [item.get("arcSize") for item in arc_points],
        "arcMax": [item.get("arcMax") for item in arc_points],
        "rx": [item.get("rx") for item in items],
        "tx": [item.get("tx") for item in items],
    }


def build_snapshot(
    fast: dict,
    slow: dict,
    history: dict,
    collector_ms: int,
    slow_ms: int | None = None,
    freshness: dict | None = None,
    md_expected: dict[str, int] | None = None,
    md_expected_overrides: dict[str, int] | None = None,
) -> dict:
    sensors = [dict(item) for item in (fast.get("sensors") or [])]
    fans = [dict(item) for item in (fast.get("fans") or [])]
    disks = [dict(item) for item in (slow.get("disks") or [])]
    pools = [dict(item) for item in (slow.get("pools") or fast.get("pools") or [])]
    system = dict(fast.get("system", {}))
    slow_system = slow.get("system") or {}
    for key, value in slow_system.items():
        if key == "memory":
            continue
        system[key] = value

    cpu = dict(system.get("cpu", {}))
    memory = dict(fast.get("system", {}).get("memory", {}))
    slow_memory = slow_system.get("memory") or {}
    for key in ("type", "modules"):
        if key in slow_memory:
            memory[key] = slow_memory[key]
    gpu = dict(system.get("gpu") or {}) if system.get("gpu") else None
    network = system.get("network") or fast.get("network")
    arc = fast.get("arc", {})

    cpu_temps = [item["value"] for item in sensors if item.get("kind") == "cpu" and item.get("value") is not None]
    if cpu_temps:
        cpu["temperature"] = round(max(cpu_temps), 1)
    if gpu and gpu.get("temperature") is None:
        gpu_temps = [item["value"] for item in sensors if item.get("kind") == "gpu" and item.get("value") is not None]
        if gpu_temps:
            gpu["temperature"] = round(max(gpu_temps), 1)
    system["cpu"] = cpu
    system["memory"] = memory
    system["gpu"] = gpu
    system["network"] = network
    cpu["tempSeverity"] = temperature_severity("cpu", cpu.get("temperature"))
    if gpu:
        gpu["tempSeverity"] = temperature_severity("gpu", gpu.get("temperature"))

    if arc.get("sizeBytes"):
        memory["arcBytes"] = arc.get("sizeBytes")

    # Disk temperatures are shown per disk in the storage section. Keep the
    # thermal card focused on CPU / discrete GPU / DIMM / NVMe / board.
    sensors = [item for item in sensors if item.get("kind") not in ("hdd", "gpu")]
    if gpu and gpu.get("discrete") and gpu.get("temperature") is not None:
        sensors.append({
            "label": "独立显卡",
            "value": round(float(gpu["temperature"]), 1),
            "kind": "gpu",
            "max": 88,
            "source": "GPU",
        })
    nvme_temps = [disk.get("temperature") for disk in disks if disk.get("type") == "NVMe" and disk.get("temperature") is not None]
    if nvme_temps:
        existing = next((item for item in sensors if item.get("kind") == "nvme"), None)
        if existing:
            existing["value"] = round(max(nvme_temps), 1)
        else:
            sensors.append({"label": "NVMe 最高", "value": round(max(nvme_temps), 1), "kind": "nvme", "max": 80, "source": "smartctl"})
    priority = {"cpu": 0, "gpu": 1, "dimm": 2, "nvme": 4, "board": 5}
    sensors.sort(key=lambda item: (priority.get(item.get("kind"), 9), str(item.get("label"))))
    for sensor in sensors:
        sensor["severity"] = temperature_severity(sensor.get("kind"), sensor.get("value"))
    for disk in disks:
        disk_kind = {
            "NVMe": "nvme",
            "HDD": "hdd",
            "SSD": "ssd",
        }.get(str(disk.get("type") or ""))
        disk["tempSeverity"] = temperature_severity(disk_kind, disk.get("temperature"))

    all_temps = [item.get("value") for item in sensors if item.get("value") is not None]
    thermal = {
        "max": round(max(all_temps), 1) if all_temps else None,
        "sensors": sensors,
        "fans": fans,
        "voltages": [dict(item) for item in (fast.get("voltages") or [])],
    }

    smart_summary = summarize_smart(disks)

    uptime, boot_time = fast.get("uptime", (0, iso_now()))
    smart_ready = bool(slow.get("disks") is not None and slow.get("completed"))
    refresh_seconds = as_int(fast.get("interval"), DEFAULT_INTERVAL) or DEFAULT_INTERVAL
    smart_interval = as_int(fast.get("smartInterval"), DEFAULT_SMART_INTERVAL) or DEFAULT_SMART_INTERVAL
    if isinstance(freshness, dict):
        freshness = dict(freshness)
    else:
        now_text = iso_now()
        freshness = {
            "fastAt": now_text,
            "slowAt": now_text if smart_ready else None,
            "slowAttemptAt": now_text if smart_ready else None,
            "slowError": None,
        }
    freshness["smartReady"] = smart_ready
    freshness.setdefault("fastMaxAgeSeconds", max(15, int(refresh_seconds) * 3))
    freshness.setdefault("slowMaxAgeSeconds", max(90, int(smart_interval) * 3))
    freshness.update(_freshness_state(freshness))
    meta = {
        "hostname": fast.get("hostname") or socket.gethostname(),
        "displayName": (fast.get("hostname") or socket.gethostname()).split(".")[0].upper(),
        "generatedAt": iso_now(),
        "bootTime": boot_time,
        "uptimeSeconds": uptime,
        "source": "live",
        "collectorMs": collector_ms,
        "slowMs": slow_ms,
        "refreshSeconds": refresh_seconds,
        "ip": (network or {}).get("ip"),
        "version": VERSION,
        "smartReady": smart_ready,
        "smartIntervalSeconds": smart_interval,
        "storageIntervalSeconds": as_int(fast.get("storageInterval"), DEFAULT_STORAGE_INTERVAL) or DEFAULT_STORAGE_INTERVAL,
        "freshness": freshness,
    }

    storage_usage = fast.get("storageUsage") or {}
    md_roles = storage_usage.get("mdRoles") if isinstance(storage_usage, dict) else {}
    md_arrays = _decorate_md_arrays(
        slow.get("mdArrays", []),
        md_roles if isinstance(md_roles, dict) else {},
        md_expected if isinstance(md_expected, dict) else {},
        md_expected_overrides if isinstance(md_expected_overrides, dict) else {},
    )

    snapshot = {
        "meta": meta,
        "system": system,
        "storage": {
            "available": bool(pools) or bool(arc.get("available")),
            "pools": pools,
            "arc": arc,
            "disks": disks,
            "smartSummary": smart_summary,
            "mdArrays": md_arrays,
            "mdRoles": md_roles if isinstance(md_roles, dict) else {},
            "systemDisk": storage_usage.get("systemDisk") if isinstance(storage_usage, dict) else None,
            "docker": slow.get("docker", {}),
            "usage": storage_usage,
            "usageStatus": fast.get("storageStatus") or {},
        },
        "thermal": thermal,
        "power": {
            "cpuPackageWatts": fast.get("cpuPowerWatts") if fast.get("cpuPowerWatts") is not None else cpu.get("packagePowerWatts"),
            "ups": slow.get("ups"),
        },
        "services": slow.get("services", []),
        "alerts": [],
        "history": history,
    }
    snapshot["alerts"] = derive_alerts(snapshot)
    return snapshot


# ---------------------------------------------------------------------------
# collector thread
# ---------------------------------------------------------------------------


def storage_scan_command() -> list[str]:
    """Command used to run the storage scan in an isolated child process."""
    return [sys.executable, str(Path(__file__).resolve().with_name("storage_scan.py"))]


_STORAGE_CHILD_LOCK = threading.Lock()
_STORAGE_CHILDREN_ACTIVE = 0


def _storage_child_started() -> None:
    global _STORAGE_CHILDREN_ACTIVE
    with _STORAGE_CHILD_LOCK:
        _STORAGE_CHILDREN_ACTIVE += 1


def _storage_child_reaped() -> None:
    global _STORAGE_CHILDREN_ACTIVE
    with _STORAGE_CHILD_LOCK:
        _STORAGE_CHILDREN_ACTIVE = max(0, _STORAGE_CHILDREN_ACTIVE - 1)


def storage_scan_children_active() -> int:
    """Number of scan children that have not been waited for yet."""
    with _STORAGE_CHILD_LOCK:
        return _STORAGE_CHILDREN_ACTIVE


def _reap_storage_child(proc) -> None:
    try:
        proc.wait()
    finally:
        _storage_child_reaped()


def _close_process_streams(proc) -> None:
    for stream in (proc.stdin, proc.stdout, proc.stderr):
        try:
            if stream is not None:
                stream.close()
        except (OSError, ValueError):
            pass


def run_storage_scan(
    payload: dict,
    timeout: float = STORAGE_SCAN_TIMEOUT,
) -> tuple[dict | None, str | None]:
    """Run the local storage scan in a child process with a hard timeout.

    A hung ``statvfs()`` (faulty disk, FUSE, sleeping USB device) cannot be
    interrupted inside the collector process, so the scan is confined to a
    killable child.  After a timeout the child is killed and waited on in a
    daemon thread so this call never blocks the collector, even if the child
    is stuck in an uninterruptible kernel wait.
    """
    try:
        data = json.dumps(payload or {}, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    except (TypeError, ValueError) as exc:
        return None, "存储扫描输入无法序列化：" + type(exc).__name__
    try:
        proc = subprocess.Popen(
            storage_scan_command(),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=COMMAND_ENV,
        )
    except OSError as exc:
        return None, "无法启动存储扫描进程：" + str(exc)[:200]
    _storage_child_started()
    try:
        out, err = proc.communicate(input=data, timeout=max(0.5, float(timeout)))
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except OSError:
            pass
        _close_process_streams(proc)
        # Keep the "child still alive" counter until wait() actually returns:
        # a process stuck in an uninterruptible kernel wait must block the
        # next scan, otherwise one bad mount would accumulate a child every
        # interval.
        threading.Thread(
            target=_reap_storage_child,
            args=(proc,),
            name="homeport-storage-reap",
            daemon=True,
        ).start()
        return None, "存储扫描超时（%.0f 秒），已终止子进程" % float(timeout)
    except Exception as exc:
        try:
            proc.kill()
        except OSError:
            pass
        _close_process_streams(proc)
        threading.Thread(
            target=_reap_storage_child,
            args=(proc,),
            name="homeport-storage-reap",
            daemon=True,
        ).start()
        return None, "存储扫描执行失败：" + type(exc).__name__ + ": " + str(exc)[:200]
    _storage_child_reaped()
    if proc.returncode != 0:
        detail = (err or b"").decode("utf-8", "replace").strip().replace("\n", " ")[:300]
        return None, "存储扫描失败" + (("：" + detail) if detail else "（退出码 " + str(proc.returncode) + "）")
    try:
        result = json.loads((out or b"").decode("utf-8", "replace"))
    except ValueError as exc:
        return None, "存储扫描输出无效 JSON：" + str(exc)[:120]
    if not isinstance(result, dict):
        return None, "存储扫描输出格式无效"
    return result, None


class StorageScanState:
    """Keep the last valid storage usage and an explicit scan status."""

    def __init__(
        self,
        interval: int = DEFAULT_STORAGE_INTERVAL,
        timeout: float = STORAGE_SCAN_TIMEOUT,
    ) -> None:
        self.interval = max(10, int(interval))
        self.timeout = max(1.0, float(timeout))
        self._lock = threading.Lock()
        self._usage: dict = {}
        self._status = "warming"
        self._error: str | None = None
        self._last_success_at: float | None = None
        self._last_attempt_at: float | None = None
        self._inflight = False

    def due(self, now: float) -> bool:
        with self._lock:
            if self._inflight:
                return False
            if storage_scan_children_active() > 0:
                # A previously killed child has still not exited; do not
                # launch another one and let stuck processes accumulate.
                return False
            if self._last_attempt_at is None:
                return True
            return now - self._last_attempt_at >= self.interval

    def begin(self, now: float) -> None:
        with self._lock:
            self._inflight = True
            self._last_attempt_at = now

    def finish(self, usage: dict | None, error: str | None, now: float) -> None:
        with self._lock:
            self._inflight = False
            self._last_attempt_at = now
            if error is None and isinstance(usage, dict):
                self._usage = usage
                self._status = "ok"
                self._error = None
                self._last_success_at = now
            else:
                # Keep the last valid usage; only update the status.
                self._status = "error"
                self._error = str(error or "未知错误")[:300]

    def snapshot(self, now: float | None = None) -> tuple[dict, dict]:
        now = time.time() if now is None else float(now)
        with self._lock:
            last_success = self._last_success_at
            max_age = self.interval * 3
            stale = (
                self._status != "ok"
                or last_success is None
                or now - last_success > max_age
            )
            status = {
                "status": self._status,
                "stale": stale,
                "error": self._error,
                "lastSuccessAt": iso_at(last_success) if last_success else None,
                "lastAttemptAt": iso_at(self._last_attempt_at) if self._last_attempt_at else None,
                "refreshSeconds": self.interval,
                "maxAgeSeconds": max_age,
                "ageSeconds": round(max(0.0, now - last_success), 1) if last_success else None,
            }
            return dict(self._usage), status


class Collector:
    def __init__(
        self,
        interval: int = DEFAULT_INTERVAL,
        smart_interval: int = DEFAULT_SMART_INTERVAL,
        storage_interval: int = DEFAULT_STORAGE_INTERVAL,
    ) -> None:
        self.interval = max(2, int(interval))
        self.smart_interval = max(10, int(smart_interval))
        self._storage = StorageScanState(storage_interval)
        self._lock = threading.Lock()
        self._history_lock = threading.Lock()
        self._slow_lock = threading.Lock()
        self._publish_lock = threading.Lock()
        self._snapshot = None
        self._fast_ready = threading.Event()
        self._stop = threading.Event()
        self._history: deque[dict] = deque(maxlen=60)
        self._thread = threading.Thread(target=self._run, name="homeport-collector", daemon=True)
        self._cpu_tracker = CpuTracker()
        self._rapl_tracker = RaplTracker()
        self._network_tracker = NetworkTracker()
        self._pool_io_tracker = PoolIoTracker()
        self._arc_hit_tracker = ArcHitRateTracker()
        self._slow: dict = {"disks": None, "pools": [], "services": [], "mdArrays": [], "docker": {}, "system": {}, "ups": None, "completed": False}
        self._slow_attempt_at = 0.0
        self._slow_success_at = 0.0
        self._slow_error = ""
        self._fast_at = 0.0
        self._slow_inflight = False
        self._slow_thread: threading.Thread | None = None
        self._storage_thread: threading.Thread | None = None
        self._slow_ms: int | None = None
        self._fast: dict | None = None
        self._fast_ms = 0
        self.slow_budget = max(6.0, min(25.0, self.smart_interval * 0.6))
        # D-002: the shared StateStore owns disk identities, alert
        # bookkeeping and the automatic md member baseline in one file.
        self._state = shared_state_store()
        self._md_expected = self._state.md_expected()
        self._md_expected_overrides = _parse_md_expected_env()
        self._notifier: Notifier | None = None
        webhook_url = _resolve_wecom_webhook()
        if webhook_url:
            try:
                self._notifier = Notifier(webhook_url)
            except Exception as exc:
                print("[notify] disabled:", type(exc).__name__, flush=True)

    def start(self) -> None:
        if self._notifier is not None:
            self._notifier.start()
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._notifier is not None:
            self._notifier.stop()
        for thread in (self._slow_thread, self._storage_thread):
            if thread is not None and thread.is_alive():
                thread.join(timeout=3.0)

    def get_snapshot(self, timeout: float = 3.5) -> dict | None:
        # The first fast snapshot is enough to render CPU/memory/network. Do
        # not block the request for the slow SMART/ZFS pass just because it
        # has not finished yet; meta.smartReady tells the UI to show progress.
        self._fast_ready.wait(timeout)
        with self._lock:
            return self._snapshot

    def _publish(
        self,
        fast: dict,
        slow: dict,
        collector_ms: int,
        slow_ms: int | None = None,
        fast_at: float | None = None,
        removed_disks: list[dict] | None = None,
    ) -> None:
        with self._publish_lock:
            with self._history_lock:
                history_items = list(self._history)
            history = build_history_series(history_items)
            with self._slow_lock:
                freshness = {
                    "fastAt": iso_at(fast_at or time.time()),
                    "slowAt": iso_at(self._slow_success_at),
                    "slowAttemptAt": iso_at(self._slow_attempt_at),
                    "slowError": self._slow_error or None,
                }
            storage_usage = fast.get("storageUsage") or {}
            md_roles = storage_usage.get("mdRoles") if isinstance(storage_usage, dict) else {}
            if _update_md_expected(
                self._md_expected,
                slow.get("mdArrays") or [],
                md_roles if isinstance(md_roles, dict) else {},
            ):
                with self._state.lock:
                    self._state.state["mdExpected"] = dict(self._md_expected)
                    self._state.commit_locked()
            snapshot = build_snapshot(
                fast,
                slow,
                history,
                collector_ms,
                slow_ms,
                freshness,
                md_expected=self._md_expected,
                md_expected_overrides=self._md_expected_overrides,
            )
            with self._lock:
                self._snapshot = snapshot
            self._fast_ready.set()
            # Cache the latest disk list for legacy-alert migration on the
            # next start; migration only reads it, never writes.
            self._cache_last_scan(snapshot)
            if self._notifier is not None:
                self._notifier.update(snapshot, removed_disks=removed_disks)

    def _cache_last_scan(self, snapshot: dict) -> None:
        temp_name = None
        try:
            disks = (snapshot.get("storage") or {}).get("disks") or []
            if not disks:
                return
            payload = {"storage": {"disks": disks}}
            path = self._state.dir / "last-scan.json"
            fd, temp_name = tempfile.mkstemp(prefix=".last-scan-", dir=str(self._state.dir))
            with os.fdopen(fd, "wb") as handle:
                handle.write(json.dumps(payload, ensure_ascii=False).encode("utf-8"))
            os.chmod(temp_name, 0o600)
            os.replace(temp_name, path)
            temp_name = None
        except OSError as exc:
            print("[state] last-scan cache failed:", type(exc).__name__, flush=True)
        finally:
            if temp_name:
                try:
                    os.unlink(temp_name)
                except OSError:
                    pass

    @staticmethod
    def _merge_slow(slow: dict, fast: dict) -> dict:
        """Keep cached SMART/ZFS data but refresh CPU/GPU/network/memory identity."""
        merged = dict(slow)
        system = dict(merged.get("system") or {})
        system["cpu"] = fast["system"].get("cpu")
        system["gpu"] = fast["system"].get("gpu")
        system["network"] = fast["system"].get("network")
        memory = dict(fast["system"].get("memory") or {})
        memory.update({key: value for key, value in (system.get("memory") or {}).items() if key in ("type", "modules")})
        system["memory"] = memory
        merged["system"] = system
        merged["pools"] = merge_pools(fast.get("pools") or [], merged.get("pools") or [])
        return merged

    def _collect_fast(self) -> dict:
        hostname = socket.gethostname()
        cpu = collect_cpu(self._cpu_tracker)
        cpu_power = self._rapl_tracker.sample()
        if cpu_power is not None:
            cpu["packagePowerWatts"] = cpu_power
        memory = collect_memory()
        sensors, fans, voltages, _ = collect_hwmon()
        gpu = collect_gpu()
        network = self._network_tracker.sample()
        arc = self._arc_hit_tracker.sample(collect_arc())
        pools = collect_pools_fast()
        io_rates = self._pool_io_tracker.sample([pool.get("name") for pool in pools])
        for pool in pools:
            rate = io_rates.get(pool.get("name")) or {}
            pool["readBps"] = rate.get("readBps")
            pool["writeBps"] = rate.get("writeBps")
        uptime, boot_time = collect_uptime()
        for sensor in sensors:
            if sensor.get("kind") == "cpu" and cpu.get("temperature") is None:
                cpu["temperature"] = sensor.get("value")
        if gpu and gpu.get("temperature") is None:
            gpu_temps = [sensor["value"] for sensor in sensors if sensor.get("kind") == "gpu" and sensor.get("value") is not None]
            if gpu_temps:
                gpu["temperature"] = round(max(gpu_temps), 1)
        return {
            "hostname": hostname,
            "uptime": (uptime, boot_time),
            "system": {
                "cpu": cpu,
                "memory": memory,
                "gpu": gpu,
                "network": network,
            },
            "sensors": sensors,
            "fans": fans,
            "voltages": voltages,
            "cpuPowerWatts": cpu_power,
            "network": network,
            "arc": arc,
            "pools": pools,
            "interval": self.interval,
            "smartInterval": self.smart_interval,
            "storageInterval": self._storage.interval,
        }

    def _attach_storage(self, fast: dict) -> dict:
        data = dict(fast)
        usage, status = self._storage.snapshot()
        data["storageUsage"] = usage
        data["storageStatus"] = status
        return data

    @staticmethod
    def _storage_payload(fast: dict, slow: dict) -> dict:
        pools = []
        for pool in fast.get("pools") or []:
            if not isinstance(pool, dict):
                continue
            pools.append({
                "name": pool.get("name"),
                "sizeBytes": pool.get("sizeBytes"),
                "allocBytes": pool.get("allocBytes"),
                "freeBytes": pool.get("freeBytes"),
                "health": pool.get("health"),
            })
        return {
            "zfsPools": pools,
            "zfsMembers": slow.get("zfsMembers") or {},
            "zfsDatasetUsage": slow.get("zfsDatasetUsage") or {},
        }

    def _republish_with_storage(self) -> None:
        with self._slow_lock:
            latest = self._fast
            if latest is None:
                return
            fast_at = self._fast_at
            fast_ms = self._fast_ms
            slow = dict(self._slow)
            slow_ms = self._slow_ms
        try:
            fast = self._attach_storage(latest)
            self._publish(
                fast,
                self._merge_slow(slow, fast),
                fast_ms,
                slow_ms=slow_ms,
                fast_at=fast_at,
            )
        except Exception as exc:
            print("[collector] storage publish error:", exc, flush=True)

    def _storage_worker(self, payload: dict) -> None:
        try:
            usage, error = run_storage_scan(payload, self._storage.timeout)
        except Exception as exc:
            usage, error = None, type(exc).__name__ + ": " + str(exc)
        self._storage.finish(usage, error, time.time())
        self._republish_with_storage()

    def _collect_slow(self, fast: dict, previous_disks: list[dict]) -> dict:
        # Copy the fast pool dicts: enrich_pools() mutates its input and the
        # fast snapshot may still be read by the publishing thread.
        zfs_members: dict[str, list[str]] = {}
        pools, members = enrich_pools(
            [dict(item) for item in (fast.get("pools") or []) if isinstance(item, dict)],
            member_sink=zfs_members,
        )
        zfs_dataset_usage: dict[str, dict] = {}
        for pool in pools:
            root = None
            for dataset in pool.get("datasets") or []:
                if not isinstance(dataset, dict):
                    continue
                name = str(dataset.get("name") or "")
                depth = name.count("/")
                if root is None or depth < root[0]:
                    root = (depth, dataset)
            if root is not None:
                dataset = root[1]
                zfs_dataset_usage[str(pool.get("name"))] = {
                    "rootDataset": dataset.get("name"),
                    "usedBytes": dataset.get("usedBytes"),
                    "availableBytes": dataset.get("availBytes"),
                    "depth": root[0],
                }
        disks, list_ok, list_error = collect_disks(members, previous_disks, self.slow_budget)
        services = collect_services()
        md_arrays = collect_mdraid()
        docker = collect_docker()
        identity = collect_system_identity()
        memory = dict(fast["system"].get("memory") or {})
        collect_memory_hardware(memory)
        identity["memory"] = memory
        ups = collect_ups()
        # D-002: identity assignment and the removal state machine commit in
        # ONE state transaction (see _track_disk_presence); the scan result
        # is computed here but only the in-memory view is attached.
        display_names = compute_display_names(disks)
        for disk in disks:
            disk["displayName"] = display_names.get(str(disk.get("id") or "")) or str(disk.get("id") or "")
        smart_sweep_ok = any(
            disk.get("smartAvailable") is not False or disk.get("standby")
            for disk in disks
        ) if disks else False
        disk_scan = {
            "scanId": None,
            "completedAt": iso_now(),
            "listOk": list_ok,
            "smartSweepOk": smart_sweep_ok,
            "error": list_error or None,
            "diskCount": len(disks),
            "unidentified": [],
        }
        return {
            "pools": pools,
            "disks": disks,
            "services": services,
            "mdArrays": md_arrays,
            "docker": docker,
            "system": identity,
            "ups": ups,
            "zfsMembers": zfs_members,
            "zfsDatasetUsage": zfs_dataset_usage,
            "completed": True,
            "diskScan": disk_scan,
        }

    def _apply_disk_scan(
        self,
        disks: list[dict],
        scan: dict,
    ) -> tuple[list[dict], bool]:
        """One state transaction: identities + scanId + removal counting.

        Only a successfully read disk list (``scan["listOk"]``) advances the
        removal counter; a failed list must never be mistaken for "all disks
        removed".  Identities, the scan counter and the removal counts are
        committed together, so a crash can never leave the disk table and
        the counters out of sync.  When the commit fails the new IDs are
        NOT reported as confirmed: disks fall back to device-name display.
        """
        removed: list[dict] = []
        with self._state.lock:
            list_ok = bool(scan.get("listOk"))
            stored = self._state.state.get("disks") or {}
            assignments: dict[str, dict] = {}
            if list_ok:
                assignments = compute_disk_ids(disks, stored, now=time.time())
                for name, info in assignments.items():
                    if info.get("unstable"):
                        # Never persist a long-term identity for a disk whose
                        # strong identifiers are missing or duplicated.
                        continue
                    disk = next((item for item in disks if str(item.get("id")) == name), None)
                    if disk is None:
                        continue
                    record = dict(stored.get(info["id"]) or {})
                    record.update({
                        "id": info["id"],
                        "serial": str(disk.get("serial") or "").strip(),
                        "wwn": str(disk.get("wwn") or "").strip(),
                        "model": str(disk.get("model") or "").strip(),
                        "sizeBytes": as_int(disk.get("sizeBytes")),
                        "lastSeenAt": scan.get("completedAt"),
                        "firstSeenAt": record.get("firstSeenAt") or scan.get("completedAt"),
                    })
                    stored[info["id"]] = record
                # Attach the confirmed IDs to the in-memory disks.
                for disk in disks:
                    info = assignments.get(str(disk.get("id") or "")) or {}
                    disk_id = info.get("id") if not info.get("unstable") else None
                    disk["diskId"] = disk_id
                    disk["identityStable"] = bool(disk_id)
                scan["scanId"] = (as_int(self._state.state.get("lastScanId")) or 0) + 1
                self._state.state["lastScanId"] = scan["scanId"]
                scan["unidentified"] = [
                    str(disk.get("id"))
                    for disk in disks
                    if not disk.get("diskId")
                ]
            else:
                # Failed list: keep previous identities in the snapshot but
                # do not advance anything.
                for disk in disks:
                    disk["diskId"] = None
                    disk["identityStable"] = False
                scan["unidentified"] = [str(disk.get("id")) for disk in disks]
            present_ids = {
                str(disk.get("diskId"))
                for disk in disks
                if disk.get("diskId")
            }
            # Any disk that is physically present but cannot be identified
            # (no unique SN/WWN, or identifiers unreadable) blocks removal
            # counting for everyone: the missing disk could still be there
            # with unreadable identifiers.  A failed list also blocks.
            unidentified = bool(scan.get("unidentified")) or not list_ok
            if list_ok:
                for disk_id, record in list(stored.items()):
                    if not isinstance(record, dict):
                        continue
                    if disk_id in present_ids:
                        record["missingSuccessfulScans"] = 0
                        record["present"] = True
                        record["lastSeenAt"] = scan.get("completedAt")
                        continue
                    if unidentified:
                        # Cannot confirm removal while any disk is unidentifiable.
                        continue
                    count = as_int(record.get("missingSuccessfulScans")) or 0
                    count += 1
                    record["missingSuccessfulScans"] = count
                    record["present"] = False
                    if count >= MISSING_SCAN_CONFIRMATIONS and not record.get("removed"):
                        record["removed"] = True
                        record["removedAt"] = scan.get("completedAt")
                        removed.append({
                            "id": disk_id,
                            "serial": str(record.get("serial") or "").strip(),
                            "wwn": str(record.get("wwn") or "").strip(),
                            "model": str(record.get("model") or "").strip(),
                            "displayName": _disk_display_from_record(record),
                        })
            self._state.state["disks"] = stored
            committed = self._state.commit_locked()
            if not committed:
                # A failed commit means the new IDs are not confirmed; do
                # not hand them to the snapshot or the alert layer.
                for disk in disks:
                    disk["diskId"] = None
                    disk["identityStable"] = False
                scan["unidentified"] = [str(disk.get("id")) for disk in disks]
                removed = []
        return removed, committed

    def _slow_worker(self, fast: dict) -> None:
        """Collect SMART/ZFS/services in the background so fast snapshots keep flowing."""
        started = time.monotonic()
        slow = None
        removed_disks: list[dict] = []
        try:
            with self._slow_lock:
                previous_disks = list(self._slow.get("disks") or [])
            slow = self._collect_slow(fast, previous_disks)
            duration = int((time.monotonic() - started) * 1000)
            scan = slow.get("diskScan") or {}
            # One transaction per slow pass; also handles failed lists (the
            # counter simply does not advance).
            removed_disks, _committed = self._apply_disk_scan(slow.get("disks") or [], scan)
            slow["diskScan"] = scan
            with self._slow_lock:
                self._slow = slow
                self._slow_attempt_at = time.time()
                self._slow_success_at = self._slow_attempt_at
                self._slow_error = ""
                self._slow_ms = duration
                latest = self._fast
                latest_fast_at = self._fast_at
                latest_ms = self._fast_ms
        except Exception as exc:
            print("[collector] slow error:", exc, flush=True)
            with self._slow_lock:
                self._slow_attempt_at = time.time()
                self._slow_error = (type(exc).__name__ + ": " + str(exc))[:300]
                latest = None
                latest_fast_at = None
                duration = None
        finally:
            with self._slow_lock:
                self._slow_inflight = False
        if slow is not None and latest is not None:
            try:
                fast = self._attach_storage(latest)
                self._publish(
                    fast,
                    self._merge_slow(slow, fast),
                    latest_ms,
                    slow_ms=duration,
                    fast_at=latest_fast_at,
                    removed_disks=removed_disks,
                )
            except Exception as exc:
                print("[collector] publish error:", exc, flush=True)

    def _run(self) -> None:
        while not self._stop.is_set():
            started = time.monotonic()
            try:
                fast = self._collect_fast()
                now = time.time()
                arc = fast.get("arc", {})
                with self._history_lock:
                    self._history.append({
                        "t": now,
                        "cpu": fast["system"]["cpu"].get("usage"),
                        "memory": fast["system"]["memory"].get("percent"),
                        "arc": arc.get("intervalHitRate"),
                        "arcSize": arc.get("sizeBytes"),
                        "arcMax": arc.get("maxBytes"),
                        "rx": fast.get("network", {}).get("rxBps"),
                        "tx": fast.get("network", {}).get("txBps"),
                    })
                fast_ms = int((time.monotonic() - started) * 1000)
                with self._slow_lock:
                    slow = dict(self._slow)
                    self._fast = fast
                    self._fast_at = now
                    self._fast_ms = fast_ms
                    due = slow.get("disks") is None or (now - self._slow_attempt_at) >= self.smart_interval
                    start_slow = due and not self._slow_inflight
                    if start_slow:
                        self._slow_inflight = True
                    slow_ms = self._slow_ms
                    slow_attempted = self._slow_attempt_at > 0
                # Storage scanning runs in its own killable child process on a
                # ~30s cycle; never in the 5s fast path.
                fast = self._attach_storage(fast)
                start_storage = slow_attempted and self._storage.due(now)
                if start_storage:
                    self._storage.begin(now)
                # Publish fast data immediately; cached SMART/ZFS is merged in.
                slow = self._merge_slow(slow, fast)
                self._publish(fast, slow, fast_ms, slow_ms=slow_ms, fast_at=now)
                if start_slow:
                    thread = threading.Thread(target=self._slow_worker, args=(fast,), name="homeport-slow", daemon=True)
                    self._slow_thread = thread
                    thread.start()
                if start_storage:
                    try:
                        payload = self._storage_payload(fast, slow)
                        thread = threading.Thread(target=self._storage_worker, args=(payload,), name="homeport-storage", daemon=True)
                        self._storage_thread = thread
                        thread.start()
                    except Exception as exc:
                        self._storage.finish(None, type(exc).__name__ + ": " + str(exc), time.time())
            except Exception as exc:  # keep the collector alive no matter what
                print("[collector] error:", exc, flush=True)
            elapsed = time.monotonic() - started
            self._stop.wait(max(1.0, self.interval - elapsed))


# ---------------------------------------------------------------------------
# HTTP server
# ---------------------------------------------------------------------------


class MonitorHandler(BaseHTTPRequestHandler):
    server_version = "HOMEPORT/" + VERSION
    protocol_version = "HTTP/1.1"
    # Per-socket idle/read/write timeout.  The absolute total budget for a
    # request line plus headers is enforced by MonitorHTTPServer.
    timeout = 15

    def log_message(self, fmt: str, *args) -> None:
        # Keep the journal compact.
        print("%s - %s" % (self.address_string(), fmt % args), flush=True)

    def log_error(self, fmt: str, *args) -> None:
        # An HTTP/1.1 keep-alive connection idling past our 15s timeout is
        # expected; BaseHTTPRequestHandler logs it as an error and would flood
        # the journal. Suppress only this well-known case.
        if fmt == "Request timed out: %r" and args and isinstance(args[0], TimeoutError):
            return
        super().log_error(fmt, *args)

    def handle_one_request(self) -> None:
        token = self.server._begin_header_read(self.connection)
        self._header_read_token = token
        self._header_read_expired = False
        try:
            super().handle_one_request()
        except OSError:
            expired = self._header_read_expired
            if not expired and self._header_read_token is token:
                expired = self.server._finish_header_read(token)
                self._header_read_token = None
                self._header_read_expired = expired
            if not expired:
                raise
            self.close_connection = True
        finally:
            if self._header_read_token is token:
                expired = self.server._finish_header_read(token)
                self._header_read_token = None
                self._header_read_expired = expired
                if expired:
                    self.close_connection = True

    def parse_request(self) -> bool:
        token = self._header_read_token
        try:
            ok = super().parse_request()
        finally:
            if self._header_read_token is token:
                expired = self.server._finish_header_read(token)
                self._header_read_token = None
                self._header_read_expired = expired
        if self._header_read_expired:
            self.close_connection = True
            return False
        return ok

    def _send(self, status: int, body: bytes, content_type: str, extra: dict | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        if extra:
            for key, value in extra.items():
                self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self._send(status, body, "application/json; charset=utf-8", {"Cache-Control": "no-store"})

    def _host_allowed(self) -> bool:
        allowed = getattr(self.server, "allowed_hosts", None) or set()
        return host_header_allowed(self.headers.get("Host", ""), allowed)

    def _static(self, path: str) -> None:
        if path in ("", "/"):
            path = "/index.html"
        if path == "/favicon.ico":
            self._send(204, b"", "image/x-icon")
            return
        if path.startswith("/assets/"):
            target = (BASE_DIR / path.lstrip("/")).resolve()
            try:
                target.relative_to(ASSETS_DIR.resolve())
            except ValueError:
                self._send(404, b"Not found", "text/plain; charset=utf-8")
                return
        elif path in ("/index.html", "/manifest.webmanifest"):
            target = (BASE_DIR / path.lstrip("/")).resolve()
            try:
                target.relative_to(BASE_DIR)
            except ValueError:
                self._send(404, b"Not found", "text/plain; charset=utf-8")
                return
        else:
            self._send(404, b"Not found", "text/plain; charset=utf-8")
            return
        if not target.is_file():
            self._send(404, b"Not found", "text/plain; charset=utf-8")
            return
        try:
            body = target.read_bytes()
        except OSError:
            self._send(500, b"Unable to read file", "text/plain; charset=utf-8")
            return
        mime, _ = mimetypes.guess_type(str(target))
        content_type = (mime or "application/octet-stream") + ("; charset=utf-8" if mime and mime.startswith("text/") else "")
        cache = "no-cache" if target.suffix in (".html", ".webmanifest") else "public, max-age=300"
        csp = (
            "default-src 'self'; "
            "img-src 'self' data:; "
            "style-src 'self' 'unsafe-inline'; "
            "script-src 'self'; "
            "connect-src 'self'; "
            "font-src 'self'; "
            "base-uri 'none'; "
            "form-action 'self'; "
            "frame-ancestors 'self'"
        )
        self._send(200, body, content_type, {"Cache-Control": cache, "Content-Security-Policy": csp})

    def do_GET(self) -> None:
        if not self._host_allowed():
            self._json(403, {"error": "Host header not allowed"})
            return
        parsed = urlparse(self.path)
        path = unquote(parsed.path)
        if "\x00" in path:
            self._send(400, b"Bad request", "text/plain; charset=utf-8")
            return
        if path == "/api/status":
            snapshot = self.server.collector.get_snapshot(3.5)
            if snapshot is None:
                self._json(503, {"error": "collector warming up", "retryAfter": 3})
                return
            self._json(200, decorate_snapshot_freshness(snapshot))
            return
        if path == "/api/health":
            snapshot = self.server.collector.get_snapshot(0.1)
            if snapshot is None:
                self._json(503, {"status": "warming", "version": VERSION, "generatedAt": None})
                return
            snapshot = decorate_snapshot_freshness(snapshot)
            freshness = (snapshot.get("meta") or {}).get("freshness") or {}
            level = str(freshness.get("level") or "ok")
            self._json(503 if level in ("stale", "warming") else 200, {
                "status": level,
                "version": VERSION,
                "generatedAt": (snapshot.get("meta") or {}).get("generatedAt"),
                "freshness": freshness,
            })
            return
        self._static(path)

    def do_HEAD(self) -> None:
        self.do_GET()


class MonitorHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        address,
        handler,
        collector: Collector,
        max_clients: int = MAX_CLIENTS,
        allowed_hosts=None,
    ):
        self.collector = collector
        self._client_slots = threading.BoundedSemaphore(max(1, int(max_clients)))
        self.allowed_hosts = parse_allowed_hosts(allowed_hosts)
        self._header_reads = {}
        self._header_reads_cond = threading.Condition()
        self._header_watch_stop = False
        self._header_watch_thread = None
        super().__init__(address, handler)
        self._header_watch_thread = threading.Thread(
            target=self._watch_header_reads,
            name="homeport-header-watchdog",
            daemon=True,
        )
        self._header_watch_thread.start()

    def _begin_header_read(self, connection) -> object:
        token = object()
        with self._header_reads_cond:
            self._header_reads[token] = {
                "connection": connection,
                "deadline": time.monotonic() + HTTP_HEADER_TIMEOUT,
                "expired": False,
            }
            self._header_reads_cond.notify_all()
        return token

    def _finish_header_read(self, token) -> bool:
        with self._header_reads_cond:
            record = self._header_reads.pop(token, None)
            if record is None:
                return True
            expired = bool(record["expired"])
            if not expired and time.monotonic() >= record["deadline"]:
                expired = True
                record["expired"] = True
            self._header_reads_cond.notify_all()
        return expired

    def _watch_header_reads(self) -> None:
        while True:
            expired = []
            with self._header_reads_cond:
                if self._header_watch_stop:
                    return
                if not self._header_reads:
                    self._header_reads_cond.wait()
                    continue
                now = time.monotonic()
                next_deadline = None
                for record in self._header_reads.values():
                    if record["expired"]:
                        continue
                    deadline = record["deadline"]
                    if deadline <= now:
                        record["expired"] = True
                        expired.append(record["connection"])
                    elif next_deadline is None or deadline < next_deadline:
                        next_deadline = deadline
                if not expired:
                    if next_deadline is None:
                        self._header_reads_cond.wait()
                    else:
                        self._header_reads_cond.wait(max(0.0, next_deadline - time.monotonic()))
                    continue
            for connection in expired:
                try:
                    connection.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def server_close(self) -> None:
        with self._header_reads_cond:
            self._header_watch_stop = True
            self._header_reads_cond.notify_all()
        thread = self._header_watch_thread
        if thread is not None and thread is not threading.current_thread():
            thread.join()
        super().server_close()

    def process_request(self, request, client_address) -> None:
        if not self._client_slots.acquire(blocking=False):
            try:
                request.settimeout(2.0)
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Content-Length: 0\r\nConnection: close\r\n\r\n"
                )
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._client_slots.release()
            raise

    def process_request_thread(self, request, client_address) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._client_slots.release()


# ---------------------------------------------------------------------------
# entrypoint
# ---------------------------------------------------------------------------


def _legacy_state_dir() -> Path:
    return _state_dir_path() / LEGACY_STATE_DIRNAME


def _load_legacy_alert_state() -> dict:
    """Read the pre-v2 notify-state.json used for migration only."""
    path = _default_state_path()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    alerts = data.get("alerts")
    if not isinstance(alerts, dict):
        return {}
    return {
        str(key): dict(item)
        for key, item in alerts.items()
        if isinstance(item, dict)
    }


def _load_legacy_md_expected() -> dict:
    """Read the pre-v2 md-expected.json baseline for migration only."""
    path = _md_expected_state_path()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    values = data.get("expectedMembers")
    if not isinstance(values, dict):
        return {}
    expected: dict[str, int] = {}
    for name, count in values.items():
        count = as_int(count)
        if re.fullmatch(r"[A-Za-z0-9:_.-]{1,128}", str(name)) and count is not None and count > 0:
            expected[str(name)] = count
    return expected


def _archive_legacy_state_files() -> None:
    """Move migrated v1 state files into legacy-v1/ (never read again)."""
    legacy = _legacy_state_dir()
    try:
        legacy.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        print("[state] legacy archive dir failed:", type(exc).__name__, flush=True)
        return
    for name in ("notify-state.json", "md-expected.json"):
        source = _state_dir_path() / name
        try:
            os.replace(source, legacy / name)
        except FileNotFoundError:
            continue
        except OSError as exc:
            print("[state] legacy archive failed for", name, ":", type(exc).__name__, flush=True)


def _migrate_legacy_state(
    state: dict,
    snapshots: list[dict],
) -> dict:
    """Migrate old alerts and md baseline into the v2 state.

    When a first-scan snapshot is supplied, legacy ``smart:disk:<dev>`` /
    ``thermal:disk:<dev>`` keys are mapped onto the stable disk ID of the
    disk that currently carries that device name and unique serial/WWN;
    ambiguous or missing mappings stay unresolved (unknown) and are listed
    in ``pendingMigrations`` for manual review.
    """
    result = {"alerts": {}, "migrated": False, "unresolved": []}
    legacy_alerts = state.get("legacyAlerts") or {}
    alerts = state.get("alerts") or {}
    migrated_any = False
    # Map legacy device-name keys onto stable disk IDs when possible.
    disk_by_name: dict[str, dict] = {}
    serial_counts: Counter = Counter()
    wwn_counts: Counter = Counter()
    for snapshot in snapshots or []:
        for disk in (snapshot.get("storage", {}) or {}).get("disks", []) or []:
            if not isinstance(disk, dict):
                continue
            name = str(disk.get("id") or "")
            if name:
                disk_by_name[name] = disk
            serial = str(disk.get("serial") or "").strip()
            wwn = str(disk.get("wwn") or "").strip()
            if serial:
                serial_counts[serial] += 1
            if wwn:
                wwn_counts[wwn] += 1

    def _stable_disk_id(name: str) -> str | None:
        disk = disk_by_name.get(name)
        if not disk:
            return None
        disk_id = str(disk.get("diskId") or "").strip()
        if not DISK_ID_RE.fullmatch(disk_id):
            return None
        serial = str(disk.get("serial") or "").strip()
        wwn = str(disk.get("wwn") or "").strip()
        if (serial and serial_counts.get(serial) == 1) or (wwn and wwn_counts.get(wwn) == 1):
            return disk_id
        return None

    for key, item in legacy_alerts.items():
        if not isinstance(item, dict):
            continue
        key = str(key)
        if key in alerts:
            continue
        if not key.startswith(SLOW_ALERT_PREFIXES) or key in GENERIC_ALERT_KEYS:
            continue
        target_key = key
        for prefix in ("smart:disk:", "thermal:disk:"):
            if key.startswith(prefix):
                stable_id = _stable_disk_id(key[len(prefix):])
                if stable_id:
                    target_key = prefix + stable_id
                break
        if target_key in alerts:
            continue
        entry = {
            "key": target_key,
            "severity": str(item.get("severity") or "warning").lower(),
            "title": str(item.get("title") or "异常"),
            "detail": str(item.get("detail") or ""),
            "source": str(item.get("source") or ""),
            "since": as_float(item.get("since")) or None,
            "baseTitle": str(item.get("baseTitle") or item.get("title") or "异常"),
            "unknown": target_key == key,
            "legacy": True,
        }
        alerts[target_key] = entry
        migrated_any = True
    state["alerts"] = alerts
    state["migrated"] = migrated_any
    legacy_md = state.get("legacyMdExpected") or {}
    md = state.get("mdExpected") or {}
    for name, count in legacy_md.items():
        count = as_int(count)
        if MD_ID_RE.fullmatch(str(name)) is None or count is None or count <= 0:
            continue
        if str(name) not in md:
            md[str(name)] = count
    state["mdExpected"] = md
    result["alerts"] = dict(alerts)
    result["mdExpected"] = dict(md)
    result["unresolved"] = sorted(alerts.keys())
    return result


def _list_legacy_alerts() -> list[dict]:
    """Read-only view of old-format alerts still awaiting resolution.

    After migration the unresolved keys live in ``pendingMigrations`` and
    their entries in ``alerts`` carry ``legacy: true``; the pre-migration
    ``notify-state.json`` is only consulted while it still exists.
    """
    entries = []
    seen = set()
    for path in (_state_dir_path() / "state.json", _default_state_path()):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(data, dict):
            continue
        alerts = data.get("alerts") if isinstance(data.get("alerts"), dict) else {}
        pending = data.get("pendingMigrations") if isinstance(data.get("pendingMigrations"), list) else []
        legacy = data.get("legacyAlerts") if isinstance(data.get("legacyAlerts"), dict) else {}
        keys = set(pending) | {key for key, item in legacy.items() if isinstance(item, dict)}
        for key in sorted(keys):
            if key in seen:
                continue
            seen.add(key)
            item = alerts.get(key) if isinstance(alerts.get(key), dict) else legacy.get(key)
            if not isinstance(item, dict):
                item = {}
            entries.append({
                "key": str(key),
                "severity": str(item.get("severity") or ""),
                "title": str(item.get("title") or ""),
                "unknown": bool(item.get("unknown")),
                "source": "v2-unresolved" if key in alerts else "legacy",
            })
        if entries:
            break
    return entries


def _drop_legacy_alert(key: str, state_dir: str | Path | None = None) -> bool:
    """Remove one unresolved legacy alert; never touches disk identities.

    Only keys listed in ``pendingMigrations`` (or legacy-format entries
    still present) may be dropped; normal ``smart:disk:<uuid>`` alerts are
    rejected.  ``pendingMigrations`` is cleaned up in the same commit.
    """
    directory = Path(state_dir) if state_dir else _state_dir_path()
    path = directory / "state.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        print("[state] cannot read", path, flush=True)
        return False
    if not isinstance(data, dict) or not isinstance(data.get("alerts"), dict):
        return False
    pending = data.get("pendingMigrations") if isinstance(data.get("pendingMigrations"), list) else []
    legacy = data.get("legacyAlerts") if isinstance(data.get("legacyAlerts"), dict) else {}
    if key not in pending and key not in legacy:
        return False
    removed = data["alerts"].pop(key, None)
    if removed is None and key not in legacy:
        return False
    if isinstance(data.get("pendingMigrations"), list):
        data["pendingMigrations"] = [item for item in pending if item != key]
    store = StateStore(directory, clock=time.time)
    store.replace_snapshot(data)
    return store.commit()


class StateStore:
    """D-002 single state file: versioned snapshot with backup rotation.

    Layout: ``state.json`` (primary) + ``state.json.bak`` (previous
    generation).  Every write follows the same order: render the new
    snapshot, fsync it, validate the current primary, promote it to the
    backup, fsync, then atomically replace the primary.  A failed backup
    rotation aborts the commit; a corrupt primary never overwrites a
    healthy backup.  Both files invalid means the state is lost (the
    process starts fresh, it never invents identities).
    """

    def __init__(
        self,
        state_dir: str | Path,
        *,
        clock=time.time,
        migration_source: Path | None = None,
    ) -> None:
        self.dir = Path(state_dir)
        self.primary = self.dir / "state.json"
        self.backup = self.dir / "state.json.bak"
        self._clock = clock or time.time
        self.lock = threading.Lock()
        self._save_failed = False
        self._migration_source = migration_source
        self.state = self._empty_state()
        self._load()

    def _empty_state(self) -> dict:
        return {
            "version": STATE_SCHEMA_VERSION,
            "generation": 0,
            "disks": {},
            "alerts": {},
            "mdExpected": {},
            "lastScanId": None,
            "lastDaily": None,
            "lastAlertSent": None,
            "pendingMigrations": [],
            "identitySwitches": {},
        }

    # -- validation -------------------------------------------------------

    @staticmethod
    def _snapshot_checksum(payload: bytes) -> str:
        return hashlib.sha256(payload).hexdigest()

    @classmethod
    def _valid_snapshot(cls, payload) -> bool:
        """Structural validation plus checksum; a bad snapshot is ignored."""
        if not isinstance(payload, dict):
            return False
        if payload.get("version") != STATE_SCHEMA_VERSION:
            return False
        if not isinstance(payload.get("disks"), dict):
            return False
        if not isinstance(payload.get("alerts"), dict):
            return False
        if not isinstance(payload.get("mdExpected"), dict):
            return False
        if not isinstance(payload.get("identitySwitches", {}), dict):
            return False
        if not isinstance(payload.get("pendingMigrations", []), list):
            return False
        generation = payload.get("generation")
        if not isinstance(generation, int) or generation < 0:
            return False
        last_scan = payload.get("lastScanId")
        if last_scan is not None and (not isinstance(last_scan, int) or last_scan < 0):
            return False
        checksum = payload.get("checksum")
        if not isinstance(checksum, str) or not re.fullmatch(r"[0-9a-f]{64}", checksum):
            return False
        body = {key: value for key, value in payload.items() if key != "checksum"}
        try:
            canonical = json.dumps(
                body, ensure_ascii=False, indent=2, sort_keys=True
            ).encode("utf-8")
        except (TypeError, ValueError):
            return False
        return cls._snapshot_checksum(canonical) == checksum

    def _read_snapshot(self, path: Path):
        try:
            raw = path.read_bytes()
            data = json.loads(raw.decode("utf-8"))
        except (OSError, ValueError):
            return None
        return data if self._valid_snapshot(data) else None

    def _load(self) -> None:
        primary = self._read_snapshot(self.primary)
        backup = self._read_snapshot(self.backup)
        chosen = None
        if primary and backup:
            p_gen = as_int(primary.get("generation")) or 0
            b_gen = as_int(backup.get("generation")) or 0
            chosen = primary if p_gen >= b_gen else backup
        elif primary:
            chosen = primary
        elif backup:
            chosen = backup
        if chosen is None:
            # State lost (or first run): start empty, never inherit by name.
            self.state = self._empty_state()
            self._ensure_migration()
            return
        self.state = self._empty_state()
        self.state.update({key: chosen.get(key) for key in self.state if key in chosen})
        self.state["generation"] = max(
            as_int(chosen.get("generation")) or 0,
            as_int(backup.get("generation")) or 0 if backup else 0,
        )
        self._ensure_migration()

    def _ensure_migration(self) -> None:
        """Migrate v1 files on the first successful run; archive afterwards.

        The migration source is read before this store touches anything:
        the old ``notify-state.json`` and ``md-expected.json`` are loaded,
        converted into the v2 shape and archived into ``legacy-v1/`` so
        they are never read again.
        """
        if self._migration_source is not None and not self._migration_source:
            # Explicitly disabled (tests/tools): never touch global files.
            return
        if self._migration_source is None and self.primary.exists():
            return
        legacy_md = _load_legacy_md_expected()
        if self._migration_source is not None:
            legacy_alerts = self._migration_source or {}
        else:
            legacy_alerts = _load_legacy_alert_state()
        if not legacy_alerts and not legacy_md:
            # Nothing to migrate; the v1 files are gone or absent.
            if (self._migration_source is not None) or _default_state_path().exists():
                _archive_legacy_state_files()
            return
        # Pass the first successful scan (if available) so legacy device-name
        # alert keys can be mapped onto stable disk IDs immediately.
        first_scan = self._first_scan_snapshot()
        result = _migrate_legacy_state(
            {"legacyAlerts": legacy_alerts, "legacyMdExpected": legacy_md},
            [first_scan] if first_scan else [],
        )
        alerts = result["alerts"]
        state = self._empty_state()
        state["alerts"] = alerts
        state["mdExpected"] = result.get("mdExpected") or {}
        state["pendingMigrations"] = [
            key for key in result["unresolved"]
            if isinstance(alerts.get(key), dict) and alerts[key].get("unknown")
        ]
        self.state = state
        if not self.primary.exists():
            self.commit()
        _archive_legacy_state_files()

    def _first_scan_snapshot(self) -> dict | None:
        """Best-effort read of the last published snapshot for migration.

        The collector publishes to memory only; the migration helper uses
        whatever disk list is most recent in the state store or a cached
        snapshot file.  Returns None when unavailable (migration then keeps
        legacy keys unresolved, which is safe).
        """
        path = self.dir / "last-scan.json"
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        return data if isinstance(data, dict) else None

    # -- access -----------------------------------------------------------

    def get(self) -> dict:
        with self.lock:
            return json.loads(json.dumps(self.state))

    def alerts(self) -> dict:
        with self.lock:
            return {
                key: dict(item)
                for key, item in (self.state.get("alerts") or {}).items()
                if isinstance(item, dict)
            }

    def md_expected(self) -> dict:
        with self.lock:
            return dict(self.state.get("mdExpected") or {})

    def disk(self, disk_id: str) -> dict | None:
        with self.lock:
            item = (self.state.get("disks") or {}).get(disk_id)
            return dict(item) if isinstance(item, dict) else None

    def last_scan_id(self):
        with self.lock:
            return self.state.get("lastScanId")

    def replace_snapshot(self, snapshot: dict) -> None:
        """Replace the in-memory state (admin tooling path)."""
        with self.lock:
            self.state = snapshot

    def last_alert_sent(self):
        with self.lock:
            return self.state.get("lastAlertSent")

    def set_last_alert_sent(self, value) -> None:
        with self.lock:
            self.state["lastAlertSent"] = value

    def last_daily(self) -> str | None:
        with self.lock:
            return self.state.get("lastDaily")

    def set_last_daily(self, value: str | None) -> None:
        with self.lock:
            self.state["lastDaily"] = value

    def pending_migrations(self) -> list:
        with self.lock:
            return list(self.state.get("pendingMigrations") or [])

    def set_pending_migrations(self, keys: list) -> None:
        with self.lock:
            self.state["pendingMigrations"] = list(keys)

    # -- commit -----------------------------------------------------------

    def commit(self) -> bool:
        with self.lock:
            return self.commit_locked()

    def commit_locked(self) -> bool:
        """Commit while the lock is already held."""
        generation = as_int(self.state.get("generation")) or 0
        self.state["generation"] = generation + 1
        self.state["updatedAt"] = iso_at(self._clock())
        self.state.pop("checksum", None)
        body = json.dumps(
            self.state,
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
        ).encode("utf-8")
        self.state["checksum"] = self._snapshot_checksum(body)
        payload = json.dumps(
            self.state,
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
        ).encode("utf-8")
        try:
            self._write_committed(payload)
            self._save_failed = False
            return True
        except OSError as exc:
            if not self._save_failed:
                print("[state] commit failed:", type(exc).__name__, flush=True)
            self._save_failed = True
            self.state["generation"] = generation
            return False

    def replace_alerts(self, alerts: dict, last_alert_sent=None, last_daily=None) -> bool:
        """Atomically replace alert bookkeeping and commit."""
        with self.lock:
            self.state["alerts"] = alerts
            if last_alert_sent is not None:
                self.state["lastAlertSent"] = last_alert_sent
            if last_daily is not None:
                self.state["lastDaily"] = last_daily
            return self.commit_locked()

    def _write_committed(self, payload: bytes) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        temp_name = None
        try:
            fd, temp_name = tempfile.mkstemp(prefix=".state-", dir=str(self.dir))
            with os.fdopen(fd, "wb") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(temp_name, 0o600)
            current = self._read_snapshot(self.primary)
            if current is not None:
                # Rotate the current primary into the backup before touching
                # it; a failed rotation must not replace the primary.
                bak_temp = None
                try:
                    bak_fd, bak_temp = tempfile.mkstemp(prefix=".state-bak-", dir=str(self.dir))
                    with os.fdopen(bak_fd, "wb") as handle:
                        handle.write(
                            json.dumps(current, ensure_ascii=False, indent=2, sort_keys=True).encode("utf-8")
                        )
                        handle.flush()
                        os.fsync(handle.fileno())
                    os.chmod(bak_temp, 0o600)
                    os.replace(bak_temp, self.backup)
                    bak_temp = None
                    self._fsync_dir()
                finally:
                    if bak_temp:
                        try:
                            os.unlink(bak_temp)
                        except OSError:
                            pass
            os.replace(temp_name, self.primary)
            temp_name = None
            self._fsync_dir()
        finally:
            if temp_name:
                try:
                    os.unlink(temp_name)
                except OSError:
                    pass

    def _fsync_dir(self) -> None:
        dir_fd = os.open(str(self.dir), os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)


def format_md_list(arrays: list[dict], usage: dict) -> str:
    """Format all md arrays and identify the array carrying the root filesystem."""
    md_roles = usage.get("mdRoles") if isinstance(usage, dict) else {}
    md_roles = md_roles if isinstance(md_roles, dict) else {}
    system_disk = usage.get("systemDisk") if isinstance(usage, dict) else {}
    system_disk = system_disk if isinstance(system_disk, dict) else {}
    root_source = ((system_disk.get("root") or {}).get("source") or "").strip()
    lines = []
    if system_disk.get("kind") == "md" and system_disk.get("name"):
        lines.append(
            "系统盘：" + str(system_disk.get("name")) + "（系统盘阵列；/ 位于 " + (root_source or "—") + "）"
        )
    elif system_disk.get("kind") == "disk" and system_disk.get("name"):
        lines.append(
            "系统盘：" + str(system_disk.get("name")) + "（单盘；/ 位于 " + (root_source or "—") + "）"
        )
    else:
        lines.append("系统盘：无法识别")
    lines.append("")
    if not arrays:
        lines.append("MD 阵列：无")
        return "\n".join(lines)
    lines.append("MD 阵列：")
    labels = {"ONLINE": "正常", "DEGRADED": "降级", "FAILED": "故障"}
    role_labels = {"system": "系统盘", "storage": "存储空间", "unknown": "无法判断"}
    for array in arrays:
        name = str(array.get("name") or "md")
        role = str(md_roles.get(name) or "unknown")
        health = str(array.get("health") or "").upper()
        active = array.get("active")
        total = array.get("total")
        marker = "*" if role == "system" else " "
        lines.append(
            marker + " " + name + "  " + str(array.get("level") or "?").upper()
            + "  " + str(active if active is not None else "?") + "/" + str(total if total is not None else "?")
            + "  " + labels.get(health, health or "未知")
            + "  " + role_labels.get(role, "无法判断")
        )
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="HOMEPORT NAS status collector and dashboard")
    parser.add_argument("--host", default="0.0.0.0", help="listen address (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=8090, help="listen port (default: 8090)")
    parser.add_argument("--interval", type=int, default=DEFAULT_INTERVAL, help="fast sampling interval in seconds")
    parser.add_argument("--smart-interval", type=int, default=DEFAULT_SMART_INTERVAL, help="SMART/ZFS detail refresh interval in seconds")
    parser.add_argument("--storage-interval", type=int, default=DEFAULT_STORAGE_INTERVAL, help="storage scan refresh interval in seconds")
    parser.add_argument("--max-clients", type=int, default=MAX_CLIENTS, help="maximum concurrent HTTP clients")
    parser.add_argument(
        "--allowed-hosts",
        default=os.environ.get("NAS_MONITOR_ALLOWED_HOSTS", ""),
        help="comma-separated Host header allowlist; empty disables the check",
    )
    parser.add_argument("--test-notify", action="store_true", help="send a WeCom test message and exit")
    parser.add_argument("--md-list", action="store_true", help="list all md arrays and identify the system array")
    parser.add_argument(
        "--legacy-alerts",
        action="store_true",
        help="list old-format alerts still awaiting migration (read-only)",
    )
    parser.add_argument(
        "--drop-legacy-alert",
        metavar="KEY",
        help="remove one unresolved legacy alert by exact key (no identity changes)",
    )
    args = parser.parse_args()

    if args.md_list:
        usage = storage_scan.scan_local_storage()
        print(format_md_list(collect_mdraid(), usage))
        raise SystemExit(0)

    if args.legacy_alerts:
        entries = _list_legacy_alerts()
        if not entries:
            print("没有待迁移的旧格式告警。")
            raise SystemExit(0)
        print("待确认的旧告警（%d 条）：" % len(entries))
        for item in entries:
            marker = "未解析" if item.get("unknown") else "旧文件"
            print(
                "  [%s] %s  %s  %s"
                % (marker, item.get("key"), item.get("severity") or "?", item.get("title") or "")
            )
        print("用 --drop-legacy-alert <key> 精确删除单条；不会创建磁盘身份或绑定盘符。")
        raise SystemExit(0)

    if args.drop_legacy_alert:
        key = str(args.drop_legacy_alert).strip()
        if _drop_legacy_alert(key):
            print("已删除旧告警：", key)
            raise SystemExit(0)
        print("未找到该旧告警 key：", key)
        raise SystemExit(1)

    if args.test_notify:
        webhook = _resolve_wecom_webhook()
        if not webhook:
            print("未找到企业微信 Webhook 配置。")
            raise SystemExit(1)
        content = "\n".join([
            "【HOMEPORT 推送测试】" + socket.gethostname(),
            "时间：" + _format_time(time.time()),
            "企业微信机器人推送配置成功。",
        ])
        ok = all(_post_wecom_text(webhook, chunk) for chunk in _split_message(content))
        print("企业微信推送测试成功。" if ok else "企业微信推送测试失败。")
        raise SystemExit(0 if ok else 1)

    collector = Collector(
        interval=args.interval,
        smart_interval=args.smart_interval,
        storage_interval=args.storage_interval,
    )
    collector.start()
    allowed_hosts = parse_allowed_hosts(args.allowed_hosts)
    server = MonitorHTTPServer(
        (args.host, args.port),
        MonitorHandler,
        collector,
        args.max_clients,
        allowed_hosts=allowed_hosts,
    )

    def shutdown(_signum=None, _frame=None):
        threading.Thread(target=server.shutdown, name="homeport-shutdown", daemon=True).start()

    signal.signal(signal.SIGINT, shutdown)
    signal.signal(signal.SIGTERM, shutdown)

    host = args.host
    print("HOMEPORT NAS Monitor %s" % VERSION, flush=True)
    print("  dashboard: http://%s:%d/" % ("127.0.0.1" if host in ("0.0.0.0", "::") else host, args.port), flush=True)
    print("  api:       http://%s:%d/api/status" % ("127.0.0.1" if host in ("0.0.0.0", "::") else host, args.port), flush=True)
    print("  interval:  %ss fast / %ss SMART / %ss storage" % (args.interval, args.smart_interval, args.storage_interval), flush=True)
    if allowed_hosts:
        print("  hosts:     " + ", ".join(sorted(allowed_hosts)), flush=True)
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        collector.stop()
        server.server_close()


if __name__ == "__main__":
    main()
