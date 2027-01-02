#!/usr/bin/env python3
"""Generic local storage capacity discovery and deduplication.

The scanner is independent from the monitor UI.  It discovers mounted local
filesystems and ZFS pools, then produces one logical capacity record per
filesystem or ZFS pool.  It is intentionally conservative:

* system filesystems are recognised by their actual mount purpose (``/``,
  ``/boot``, ``/boot/efi`` ...), never by the physical disk they happen to
  reside on, so a data filesystem on a system disk (for example ``/vol1``)
  is still counted;
* Btrfs subvolumes, bind mounts, LVM/MD views and duplicate mounts share one
  filesystem identity and are counted once;
* ZFS capacity comes from the root dataset's ``used + available``; ``zpool
  list`` is only used to discover pools and their health.  Its physical pool
  size includes parity for RAIDZ and is never reported as usable capacity;
  ZFS mounts/datasets are not added again and raw ZFS member partitions are
  not mounted filesystems, so they are never counted either;
* unknown or unreliable objects are skipped with a diagnostic entry.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

# Filesystem types that represent real, local, capacity-bearing storage.
LOCAL_STORAGE_FILESYSTEMS = frozenset({
    "ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs", "vfat", "exfat",
    "ntfs", "ntfs3", "fuseblk", "jfs", "reiserfs", "nilfs2", "bcachefs",
    "hfsplus",
})

# Pseudo filesystems and image filesystems without local storage capacity.
PSEUDO_FILESYSTEMS = frozenset({
    "tmpfs", "devtmpfs", "proc", "sysfs", "devpts", "ramfs", "overlay",
    "squashfs", "erofs", "iso9660", "udf", "romfs", "nsfs", "autofs",
    "binfmt_misc", "configfs", "debugfs", "tracefs", "securityfs", "pstore",
    "efivarfs", "fusectl", "mqueue", "hugetlbfs", "rpc_pipefs", "bpf",
    "cgroup", "cgroup2", "selinuxfs", "zsmalloc", "binder", "binderfs",
    "trimafs",
})

# Remote filesystems are not local capacity.
NETWORK_FILESYSTEMS = frozenset({
    "nfs", "nfs4", "cifs", "smb3", "smbfs", "sshfs", "fuse.sshfs",
    "fuse.rclone", "fuse.davfs", "ceph", "glusterfs", "9p", "davfs", "afs",
    "coda", "virtiofs", "fuse.mergerfs",
})

# Only these targets unambiguously mean "this filesystem is the operating
# system's own root/boot storage".  Do NOT add /var, /usr, /home and friends:
# they may be independent data filesystems and are judged by their actual
# filesystem identity instead.
SYSTEM_MOUNT_TARGETS = frozenset({
    "/", "/boot", "/boot/efi", "/boot/firmware", "/efi",
})

ZFS_HEALTHY_STATES = frozenset({"ONLINE", "DEGRADED"})

FS_TYPE_LABELS = {
    "zfs": "ZFS",
    "btrfs": "Btrfs",
    "ext2": "ext2",
    "ext3": "ext3",
    "ext4": "ext4",
    "xfs": "XFS",
    "f2fs": "F2FS",
    "vfat": "VFAT",
    "exfat": "exFAT",
    "ntfs": "NTFS",
    "ntfs3": "NTFS",
    "fuseblk": "NTFS",
    "jfs": "JFS",
    "reiserfs": "ReiserFS",
    "nilfs2": "NILFS2",
    "bcachefs": "bcachefs",
    "hfsplus": "HFS+",
}


def _unescape_mount_path(value: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda match: chr(int(match.group(1), 8)), value)


def parse_mountinfo(text: str) -> list[dict]:
    """Parse /proc/self/mountinfo into mount records with filesystem identity."""
    mounts: list[dict] = []
    for line in (text or "").splitlines():
        if not line.strip():
            continue
        left, separator, right = line.partition(" - ")
        if not separator:
            continue
        left_fields = left.split()
        right_fields = right.split()
        if len(left_fields) < 5 or len(right_fields) < 2:
            continue
        mounts.append({
            "mountPoint": _unescape_mount_path(left_fields[4]),
            "fsRoot": _unescape_mount_path(left_fields[3]),
            "majorMinor": left_fields[2],
            "fsType": right_fields[0],
            "source": _unescape_mount_path(right_fields[1]),
        })
    return mounts


def _run(args: list[str], timeout: float = 4.0) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            args,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            timeout=timeout,
            check=False,
            env=dict(os.environ, LC_ALL="C", LANG="C"),
        )
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except (OSError, subprocess.SubprocessError) as exc:
        return 127, "", str(exc)


def _command(name: str) -> str | None:
    found = shutil.which(name)
    if found:
        return found
    for prefix in ("/sbin", "/usr/sbin"):
        candidate = Path(prefix) / name
        if candidate.is_file():
            return str(candidate)
    return None


def _to_int(value) -> int | None:
    try:
        if value is None or value == "":
            return None
        return int(float(value))
    except (TypeError, ValueError):
        return None


def _fs_type_label(fs_type: str) -> str:
    value = str(fs_type or "")
    return FS_TYPE_LABELS.get(value.lower(), value.upper() if value else "未知")


def _sysfs_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""


def discover_device_topology(sysfs: str = "/sys") -> dict:
    """Read block-device dependency links and Btrfs fsids from sysfs.

    This is auxiliary information for deduplication and diagnostics only.
    Missing sysfs entries or permission errors return partial/empty data and
    must never prevent a mounted filesystem from being counted.
    """
    devices: dict[str, dict] = {}
    block_dir = Path(sysfs) / "class" / "block"
    try:
        entries = sorted(block_dir.iterdir(), key=lambda item: item.name)
    except OSError:
        entries = []

    for entry in entries:
        name = entry.name
        if not name:
            continue
        parent_name = ""
        try:
            if not entry.is_dir():
                continue
            slaves = sorted(child.name for child in (entry / "slaves").iterdir())
        except OSError:
            slaves = []
        try:
            holders = sorted(child.name for child in (entry / "holders").iterdir())
        except OSError:
            holders = []

        if (entry / "md").is_dir():
            kind = "md"
            detail = _sysfs_text(entry / "md" / "level")
        elif (entry / "dm").is_dir():
            kind = "lvm"
            detail = _sysfs_text(entry / "dm" / "name")
        elif (entry / "partition").exists():
            kind = "part"
            detail = ""
            try:
                parent_name = entry.resolve().parent.name
            except OSError:
                parent_name = ""
        elif name.startswith(("loop", "zram", "ram")):
            kind = "other"
            detail = ""
        elif name.startswith("md"):
            kind = "md"
            detail = ""
        else:
            kind = "disk"
            detail = ""

        devices[name] = {
            "kind": kind,
            "detail": detail,
            "majorMinor": _sysfs_text(entry / "dev"),
            "slaves": slaves,
            "holders": holders,
            "parent": parent_name,
        }

    btrfs_fsid: dict[str, str] = {}
    btrfs_dir = Path(sysfs) / "fs" / "btrfs"
    try:
        fsid_entries = list(btrfs_dir.iterdir())
    except OSError:
        fsid_entries = []
    for fsid_entry in fsid_entries:
        if not fsid_entry.is_dir():
            continue
        try:
            device_entries = list((fsid_entry / "devices").iterdir())
        except OSError:
            continue
        for device_entry in device_entries:
            btrfs_fsid[device_entry.name] = fsid_entry.name

    return {"devices": devices, "btrfsFsid": btrfs_fsid, "zfsMembers": {}}


def parse_zpool_status_members(text: str) -> dict[str, list[str]]:
    """Extract member device paths from ``zpool status -P`` output."""
    members: dict[str, list[str]] = {}
    current_pool: str | None = None
    in_config = False
    for raw_line in (text or "").splitlines():
        line = raw_line.rstrip()
        match = re.match(r"^\s*pool:\s*(\S+)", line)
        if match:
            current_pool = match.group(1)
            in_config = False
            continue
        if line.strip() == "config:":
            in_config = True
            continue
        if not in_config:
            continue
        if re.match(r"^\s*errors:", line):
            in_config = False
            continue
        stripped = line.strip()
        if not stripped:
            continue
        token = stripped.split()[0]
        if not current_pool or token == current_pool:
            continue
        if token == "NAME" or token in {"logs", "cache", "spares", "special", "dedup"}:
            continue
        if token.startswith("/dev/"):
            path = token
        elif token.startswith(("sd", "hd", "vd", "xvd", "nvme", "mmcblk", "md", "dm-")):
            path = "/dev/" + token
        else:
            continue
        bucket = members.setdefault(current_pool, [])
        if path not in bucket:
            bucket.append(path)
    return members


def discover_zfs_members() -> tuple[dict[str, list[str]], str | None]:
    """Return ZFS member devices per pool, or an error description."""
    zpool = _command("zpool")
    if not zpool:
        return {}, "找不到 zpool 命令"
    code, output, error = _run([zpool, "status", "-P"], timeout=6)
    if code != 0:
        return {}, (error or output or "zpool status 执行失败").strip()
    return parse_zpool_status_members(output), None


def discover_zfs_pools(diagnostics: list[dict] | None = None) -> list[dict]:
    """Return ZFS pools from ``zpool list``, or [] when unavailable.

    ``zpool list`` is used for pool discovery and health only.  For RAIDZ the
    reported size is physical capacity including parity, so it must not be
    presented as usable filesystem capacity; callers use ``zfs list`` root
    dataset usage for that.
    """
    zpool = _command("zpool")
    if not zpool:
        if diagnostics is not None:
            diagnostics.append({
                "code": "zfs-command-missing",
                "detail": "找不到 zpool 命令，无法发现 ZFS 池",
            })
        return []
    code, output, error = _run(
        [zpool, "list", "-Hp", "-o", "name,size,alloc,free,health"],
        timeout=4,
    )
    if code != 0:
        if diagnostics is not None:
            diagnostics.append({
                "code": "zfs-pools-unavailable",
                "detail": "zpool list 执行失败：" + (error or output or "未知错误").strip()[:200],
            })
        return []
    pools: list[dict] = []
    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        pools.append({
            "name": parts[0],
            "sizeBytes": _to_int(parts[1]),
            "allocBytes": _to_int(parts[2]),
            "freeBytes": _to_int(parts[3]) if len(parts) > 3 else None,
            "health": parts[4] if len(parts) > 4 else "",
        })
    return pools


def discover_zfs_dataset_usage(
    pool_names: list[str] | None = None,
    diagnostics: list[dict] | None = None,
) -> dict[str, dict]:
    """Read root dataset used/avail per pool for user-usable capacity.

    ``zpool list size`` includes pool-level slop/reserve that users cannot
    allocate.  ZFS dataset ``used + available`` excludes that reserved space
    and matches what ``df`` / fnOS report.  Only the pool's root dataset
    (depth 0) is needed; child datasets all share the same pool capacity.
    """
    if not pool_names:
        # No pools means nothing to ask ZFS about; avoid spawning `zfs list`.
        return {}
    zfs = _command("zfs")
    if not zfs:
        if diagnostics is not None:
            diagnostics.append({
                "code": "zfs-command-missing",
                "detail": "找不到 zfs 命令，无法读取 ZFS 根数据集容量",
            })
        return {}
    args = [zfs, "list", "-Hp", "-o", "name,used,avail", "-t", "filesystem"]
    if pool_names:
        args.extend(["-r", *pool_names])
    else:
        args.extend(["-d", "0"])
    code, output, error = _run(args, timeout=4)
    if code != 0:
        if diagnostics is not None:
            diagnostics.append({
                "code": "zfs-dataset-usage-unavailable",
                "detail": "zfs list 执行失败：" + (error or output or "未知错误").strip()[:200],
            })
        return {}
    usage: dict[str, dict] = {}
    for line in output.splitlines():
        parts = line.split("\t")
        if len(parts) < 3:
            parts = line.split()
        if len(parts) < 3:
            continue
        name = parts[0]
        pool_name = name.split("/", 1)[0]
        depth = name.count("/")
        current = usage.get(pool_name)
        # Only the shallowest dataset (the pool root when it exists) holds
        # the whole pool's capacity; never sum child datasets separately.
        if current is None or depth < current["depth"]:
            usage[pool_name] = {
                "rootDataset": name,
                "usedBytes": _to_int(parts[1]),
                "availableBytes": _to_int(parts[2]),
                "depth": depth,
            }
    return usage


def _topology_devices(topology: dict | None) -> dict[str, dict]:
    devices = (topology or {}).get("devices") or {}
    return devices if isinstance(devices, dict) else {}


def _major_minor_to_device(topology: dict | None) -> dict[str, str]:
    result: dict[str, str] = {}
    for name, info in _topology_devices(topology).items():
        value = str((info or {}).get("majorMinor") or "")
        if value:
            result.setdefault(value, name)
    return result


def _mount_device_name(
    mount: dict,
    topology: dict | None,
    major_minor_index: dict[str, str] | None = None,
) -> str | None:
    major_minor = str(mount.get("majorMinor") or "")
    index = major_minor_index if major_minor_index is not None else _major_minor_to_device(topology)
    if major_minor and major_minor in index:
        return index[major_minor]
    source = str(mount.get("source") or "")
    if not source.startswith("/dev/"):
        return None
    try:
        resolved = os.path.realpath(source)
    except OSError:
        resolved = source
    name = resolved.rsplit("/", 1)[-1]
    return name if name in _topology_devices(topology) else None


def _btrfs_fsid_for_mount(
    mount: dict,
    topology: dict | None,
    major_minor_index: dict[str, str] | None = None,
) -> tuple[str | None, str | None]:
    fsids = (topology or {}).get("btrfsFsid") or {}
    if not isinstance(fsids, dict) or not fsids:
        return None, None
    devices = _topology_devices(topology)
    device_name = _mount_device_name(mount, topology, major_minor_index)
    candidates: list[str] = []
    if device_name:
        candidates.append(device_name)
    source = str(mount.get("source") or "")
    if source:
        candidates.append(source)
        try:
            resolved = os.path.realpath(source)
        except OSError:
            resolved = source
        candidates.extend([resolved, source.rsplit("/", 1)[-1], resolved.rsplit("/", 1)[-1]])
    for candidate in candidates:
        fsid = fsids.get(candidate)
        if fsid:
            if device_name is None and candidate in devices:
                device_name = candidate
            return str(fsid), device_name
    return None, device_name


def _fsid_device_names(topology: dict | None, fsid: str) -> list[str]:
    fsids = (topology or {}).get("btrfsFsid") or {}
    if not isinstance(fsids, dict) or not fsid:
        return []
    return sorted({
        str(name) for name, value in fsids.items()
        if value == fsid and name in _topology_devices(topology)
    })


def filesystem_identity(
    mount: dict,
    topology: dict | None = None,
    major_minor_index: dict[str, str] | None = None,
) -> tuple[tuple[str, str], dict] | None:
    """Return a stable identity key and metadata for one mount record.

    ``major:minor`` + filesystem type identifies the same mounted filesystem
    even when it appears under several bind paths.  Btrfs subvolume mounts may
    expose different anonymous device numbers for the same filesystem, so a
    Btrfs filesystem is keyed by its fsid (or its source device when sysfs
    does not expose an fsid); this is required to count a Btrfs filesystem
    with several subvolumes or devices only once.
    """
    fs_type = str(mount.get("fsType") or "")
    major_minor = str(mount.get("majorMinor") or "")
    source = str(mount.get("source") or "")
    if not fs_type:
        return None
    fsid, device_name = (None, None)
    if fs_type == "btrfs":
        fsid, device_name = _btrfs_fsid_for_mount(mount, topology, major_minor_index)
    if fs_type == "btrfs" and fsid:
        key = ("btrfs", "fsid:" + fsid)
        metadata = {
            "type": "btrfs",
            "fsType": fs_type,
            "fsid": fsid,
            "source": ("/dev/" + device_name) if device_name else source,
        }
    elif fs_type == "btrfs" and source.startswith("/dev/"):
        try:
            device = os.path.realpath(source)
        except OSError:
            device = source
        key = ("btrfs", "src:" + device)
        metadata = {"type": "btrfs", "fsType": fs_type, "source": device}
    else:
        if not major_minor:
            return None
        key = (fs_type, "dev:" + major_minor)
        metadata = {"type": "block-filesystem", "fsType": fs_type, "majorMinor": major_minor}
    metadata["id"] = key[0] + ":" + key[1]
    return key, metadata


def _system_identity_keys(
    mounts: list[dict],
    topology: dict | None = None,
    major_minor_index: dict[str, str] | None = None,
    identities: list | None = None,
) -> set[tuple[str, str]]:
    keys: set[tuple[str, str]] = set()
    if identities is None:
        identities = [filesystem_identity(mount, topology, major_minor_index) for mount in mounts]
    for mount, identity in zip(mounts, identities):
        if mount.get("mountPoint") in SYSTEM_MOUNT_TARGETS and mount.get("fsType") != "zfs":
            if identity:
                keys.add(identity[0])
    return keys


def _dependency_chain(device_name: str | None, devices: dict[str, dict]) -> list[str]:
    """Walk block-device dependencies (top-down) without assuming a fixed depth."""
    if not device_name:
        return []
    chain: list[str] = []
    queue = [device_name]
    seen: set[str] = set()
    while queue:
        current = queue.pop(0)
        if not current or current in seen:
            continue
        seen.add(current)
        chain.append(current)
        info = devices.get(current) or {}
        queue.extend(str(item) for item in (info.get("slaves") or []))
        parent = str(info.get("parent") or "")
        if parent:
            queue.append(parent)
    return chain


def _zfs_pool_members(pool_name: str, topology: dict | None, zfs_members: dict | None) -> list[str]:
    members = (zfs_members or {}).get(pool_name) or []
    return sorted({str(item) for item in members if item})


def _resolve_member_device(
    member: str,
    topology: dict | None,
    devices: dict[str, dict],
    major_minor_index: dict[str, str] | None = None,
) -> str:
    """Map a zpool member path (including by-partuuid) to a sysfs device name."""
    raw = str(member or "").strip()
    if not raw:
        return ""
    name = raw.rsplit("/", 1)[-1]
    if name in devices:
        return name
    index = major_minor_index if major_minor_index is not None else _major_minor_to_device(topology)
    if raw.startswith("/dev/"):
        try:
            resolved = os.path.realpath(raw)
        except OSError:
            resolved = raw
        candidate = resolved.rsplit("/", 1)[-1]
        if candidate in devices:
            return candidate
        try:
            device_id = os.stat(raw).st_rdev
        except OSError:
            return candidate
        major_minor = f"{os.major(device_id)}:{os.minor(device_id)}"
        if major_minor in index:
            return index[major_minor]
    return name


def _device_label(name: str, devices: dict[str, dict]) -> str:
    info = devices.get(name) or {}
    kind = str(info.get("kind") or "")
    if kind == "md":
        return "MD RAID"
    if kind == "lvm":
        return "LVM"
    if kind == "part":
        return "分区"
    return kind or "设备"


def _make_usage_record(
    kind: str,
    name: str,
    fs_type: str,
    total: int,
    used: int,
    available: int | None,
    identity: dict | None,
    mountpoints: list[str],
    source: str | None = None,
    layers: list[str] | None = None,
    display_name: str | None = None,
) -> dict:
    used = max(0, min(int(used), int(total)))
    return {
        "id": (identity or {}).get("id") or name,
        "kind": kind,
        "name": name,
        "displayName": display_name or name,
        "fsType": fs_type,
        "typeLabel": _fs_type_label(fs_type),
        "mountpoint": mountpoints[0] if mountpoints else None,
        "mountpoints": mountpoints,
        "device": source,
        "totalBytes": int(total),
        "usedBytes": used,
        "freeBytes": max(int(total) - used, 0),
        "availableBytes": int(available) if available is not None else max(int(total) - used, 0),
        "usedPercent": round(used / int(total) * 100.0, 1) if int(total) > 0 else None,
        "layers": layers or [],
        "identity": identity or {},
    }


def build_storage_usage(
    mounts: list[dict],
    zfs_pools: list[dict] | None,
    statfs=None,
    diagnostics: list[dict] | None = None,
    zfs_dataset_usage: dict[str, dict] | None = None,
    topology: dict | None = None,
    zfs_members: dict[str, list[str]] | None = None,
) -> dict:
    """Turn mount records plus ZFS capacity into one deduplicated usage model."""
    statfs = statfs or os.statvfs
    diagnostics = list(diagnostics or [])
    excluded: list[dict] = []
    duplicates: list[dict] = []
    objects: list[dict] = []
    devices = _topology_devices(topology)
    major_minor_index = _major_minor_to_device(topology)
    identities = [
        filesystem_identity(mount, topology, major_minor_index)
        for mount in mounts
    ]
    covered_devices: set[str] = set()
    system_devices: set[str] = set()

    system_keys = _system_identity_keys(
        mounts, topology, major_minor_index, identities=identities
    )
    md_roles: dict[str, str] = {}
    system_disk: dict = {"kind": "unknown", "name": None, "mdName": None, "diskName": None, "rootDevice": None, "chain": [], "root": None}
    root_mount = next(
        (
            mount for mount in mounts
            if mount.get("mountPoint") == "/" and mount.get("fsType") != "zfs"
        ),
        None,
    )
    if root_mount is not None:
        root_device = _mount_device_name(root_mount, topology, major_minor_index)
        root_devices = [root_device] if root_device else []
        root_identity = filesystem_identity(root_mount, topology, major_minor_index)
        root_fsid = str((root_identity[1] if root_identity else {}).get("fsid") or "")
        if root_fsid:
            for name in _fsid_device_names(topology, root_fsid):
                if name not in root_devices:
                    root_devices.append(name)
        root_chain: list[str] = []
        for root_name in root_devices:
            for name in _dependency_chain(root_name, devices):
                if name not in root_chain:
                    root_chain.append(name)
        root_md_names = [
            name for name in root_chain
            if (devices.get(name) or {}).get("kind") == "md"
        ]
        root_disk_names = [
            name for name in root_chain
            if (devices.get(name) or {}).get("kind") == "disk"
        ]
        # Nested md arrays are theoretically possible; prefer the outermost
        # (first in the dependency chain) but never crash on an empty list.
        system_md_name = root_md_names[0] if root_md_names else None
        for name in root_md_names:
            md_roles[name] = "system"
        root_usage = None
        try:
            root_stat = statfs("/")
        except OSError:
            root_stat = None
        if root_stat is not None:
            block_size = int(getattr(root_stat, "f_frsize", None) or getattr(root_stat, "f_bsize", 0) or 0)
            total_blocks = int(getattr(root_stat, "f_blocks", 0) or 0)
            free_blocks = int(getattr(root_stat, "f_bfree", 0) or 0)
            available_blocks = int(getattr(root_stat, "f_bavail", 0) or 0)
            used = max(0, total_blocks - free_blocks) * block_size
            available = available_blocks * block_size
            total = used + available
            if block_size > 0 and total > 0:
                root_usage = {
                    "mountPoint": "/",
                    "fsType": root_mount.get("fsType"),
                    "source": root_mount.get("source"),
                    "totalBytes": total,
                    "usedBytes": used,
                    "availableBytes": available,
                    "usedPercent": round(used / total * 100.0, 1),
                }
        if system_md_name:
            kind, name = "md", system_md_name
        elif len(root_disk_names) == 1:
            kind, name = "disk", root_disk_names[0]
        else:
            kind, name = "unknown", None
        system_disk = {
            "kind": kind,
            "name": name,
            "mdName": system_md_name,
            "diskName": root_disk_names[0] if len(root_disk_names) == 1 else None,
            "rootDevice": root_device,
            "chain": root_chain,
            "root": root_usage,
        }

    # ZFS datasets all share the pool capacity; count the pool only.
    zfs_mounts_by_pool: dict[str, list[dict]] = {}
    for mount in mounts:
        if mount.get("fsType") != "zfs":
            continue
        pool_name = str(mount.get("source") or "").split("/", 1)[0]
        if not pool_name:
            diagnostics.append({
                "code": "zfs-pool-unknown",
                "detail": "ZFS 挂载缺少池名，已跳过",
                "mountPoint": mount.get("mountPoint"),
            })
            continue
        zfs_mounts_by_pool.setdefault(pool_name, []).append(mount)

    system_zfs_pools = {
        pool_name
        for pool_name, pool_mounts in zfs_mounts_by_pool.items()
        if any(mount.get("mountPoint") in SYSTEM_MOUNT_TARGETS for mount in pool_mounts)
    }
    counted_zfs_pools: set[str] = set()

    for pool in zfs_pools or []:
        if not isinstance(pool, dict):
            continue
        name = str(pool.get("name") or "").strip()
        if not name:
            continue
        pool_mounts = zfs_mounts_by_pool.get(name, [])
        pool_mountpoints = sorted({str(mount.get("mountPoint")) for mount in pool_mounts if mount.get("mountPoint")})
        if name in system_zfs_pools:
            excluded.append({
                "kind": "zfs",
                "name": name,
                "fsType": "zfs",
                "targets": pool_mountpoints,
                "reason": "system-filesystem",
                "detail": "ZFS 池包含系统根/引导挂载点，整池未计入存储空间",
            })
            continue

        health = str(pool.get("health") or "").upper()
        if health and health not in ZFS_HEALTHY_STATES:
            diagnostics.append({
                "code": "zfs-unhealthy",
                "detail": "ZFS 池状态为 " + health + "，容量不可靠，已跳过",
                "name": name,
            })
            continue

        dataset = (zfs_dataset_usage or {}).get(name) or {}
        dataset_used = _to_int(dataset.get("usedBytes"))
        dataset_available = _to_int(dataset.get("availableBytes"))
        if dataset_used is not None and dataset_available is not None and dataset_used + dataset_available > 0:
            # User-usable capacity: excludes pool-level slop/reserve.
            total = dataset_used + dataset_available
            used = dataset_used
            available = dataset_available
        else:
            # Never fall back to `zpool list` size: for RAIDZ that includes
            # parity and is physical capacity, not usable filesystem capacity.
            diagnostics.append({
                "code": "zfs-dataset-usage-unavailable",
                "detail": "无法读取 ZFS 根数据集容量，未计入；不采用 zpool 物理容量估算（RAIDZ 会包含校验空间）",
                "name": name,
            })
            continue
        if total is None or total <= 0:
            diagnostics.append({
                "code": "zfs-invalid-capacity",
                "detail": "ZFS 池容量不可用，已跳过",
                "name": name,
            })
            continue
        if used is None:
            used = 0
        identity = {"type": "zfs-pool", "name": name, "id": "zfs:" + name}
        objects.append(_make_usage_record(
            kind="zfs",
            name=name,
            fs_type="zfs",
            total=total,
            used=used,
            available=available,
            identity=identity,
            mountpoints=pool_mountpoints,
            source="zpool:" + name,
            layers=["ZFS"],
        ))
        counted_zfs_pools.add(name)
        for member in _zfs_pool_members(name, topology, zfs_members):
            resolved = _resolve_member_device(member, topology, devices, major_minor_index)
            for dependency in _dependency_chain(resolved, devices):
                if (devices.get(dependency) or {}).get("kind") == "md" and dependency not in md_roles:
                    md_roles[dependency] = "storage"

    known_pools = {str(pool.get("name")) for pool in (zfs_pools or []) if isinstance(pool, dict)}
    for pool_name, pool_mounts in zfs_mounts_by_pool.items():
        if pool_name in known_pools:
            continue
        diagnostics.append({
            "code": "zfs-pool-missing",
            "detail": "发现 ZFS 挂载但没有对应的池容量信息，已跳过",
            "name": pool_name,
            "mountPoints": sorted({str(mount.get("mountPoint")) for mount in pool_mounts}),
        })

    groups: dict[tuple[str, str], list[dict]] = {}
    for mount, identity in zip(mounts, identities):
        fs_type = str(mount.get("fsType") or "")
        if fs_type == "zfs" or fs_type in PSEUDO_FILESYSTEMS:
            continue
        if fs_type in NETWORK_FILESYSTEMS:
            diagnostics.append({
                "code": "network-filesystem-skipped",
                "detail": "网络文件系统不计入本机存储空间",
                "fsType": fs_type,
                "mountPoint": mount.get("mountPoint"),
            })
            continue
        if fs_type not in LOCAL_STORAGE_FILESYSTEMS:
            diagnostics.append({
                "code": "unsupported-filesystem",
                "detail": "无法可靠识别的文件系统，已跳过",
                "fsType": fs_type,
                "mountPoint": mount.get("mountPoint"),
            })
            continue
        source = str(mount.get("source") or "")
        if source.startswith("/dev/loop"):
            diagnostics.append({
                "code": "loop-device-skipped",
                "detail": "loop 设备由底层文件系统承载，避免重复统计",
                "fsType": fs_type,
                "mountPoint": mount.get("mountPoint"),
                "source": source,
            })
            continue
        if identity is None:
            diagnostics.append({
                "code": "identity-missing",
                "detail": "缺少可靠的文件系统身份信息，已跳过",
                "fsType": fs_type,
                "mountPoint": mount.get("mountPoint"),
            })
            continue
        key = identity[0]
        device_name = _mount_device_name(mount, topology, major_minor_index)
        chain = _dependency_chain(device_name, devices)
        identity_fsid = str(identity[1].get("fsid") or "")
        for name in chain:
            if name in devices:
                covered_devices.add(name)
        if identity_fsid:
            for name in _fsid_device_names(topology, identity_fsid):
                covered_devices.add(name)
                for dependency in _dependency_chain(name, devices):
                    if dependency in devices:
                        covered_devices.add(dependency)
        if key in system_keys:
            for name in chain:
                system_devices.add(name)
            if identity_fsid:
                system_devices.update(_fsid_device_names(topology, identity_fsid))
            continue
        for name in chain:
            if (devices.get(name) or {}).get("kind") == "md" and name not in md_roles:
                md_roles[name] = "storage"
        if identity_fsid:
            for name in _fsid_device_names(topology, identity_fsid):
                for dependency in _dependency_chain(name, devices):
                    if (devices.get(dependency) or {}).get("kind") == "md" and dependency not in md_roles:
                        md_roles[dependency] = "storage"
        groups.setdefault(key, []).append(mount)

    # Report each excluded system filesystem once with all of its mount points.
    system_targets: dict[tuple[str, str], list[str]] = {}
    system_first: dict[tuple[str, str], dict] = {}
    for mount, identity in zip(mounts, identities):
        if mount.get("fsType") == "zfs" or not identity:
            continue
        key = identity[0]
        if key not in system_keys:
            continue
        if mount.get("mountPoint"):
            system_targets.setdefault(key, []).append(str(mount.get("mountPoint")))
        system_first.setdefault(key, mount)
    for key, first_mount in system_first.items():
        targets = sorted(set(system_targets.get(key) or []))
        device_name = _mount_device_name(first_mount, topology, major_minor_index)
        chain = _dependency_chain(device_name, devices)
        for name in chain:
            if name in devices:
                system_devices.add(name)
        excluded.append({
            "kind": "filesystem",
            "name": device_name,
            "fsType": first_mount.get("fsType"),
            "majorMinor": first_mount.get("majorMinor"),
            "source": first_mount.get("source"),
            "targets": targets,
            "devices": chain,
            "reason": "system-filesystem",
            "detail": "系统根/引导文件系统，未计入存储空间",
        })

    for key, group_mounts in sorted(groups.items()):
        fs_type = str(group_mounts[0].get("fsType") or "")
        target_roots = {
            str(mount.get("mountPoint")): str(mount.get("fsRoot") or "")
            for mount in group_mounts
            if mount.get("mountPoint")
        }
        targets = sorted(
            target_roots,
            key=lambda target: (0 if target_roots.get(target) == "/" else 1, len(target), target),
        )
        if not targets:
            continue
        if len(targets) > 1:
            duplicates.append({
                "fsType": fs_type,
                "identity": key[1],
                "mountPoints": sorted(targets),
                "reason": "same-filesystem-identity",
            })

        chosen_stat = None
        primary = None
        last_error = None
        for target in targets:
            try:
                candidate = statfs(target)
            except OSError as exc:
                last_error = exc
                continue
            if candidate is None:
                continue
            block_size = int(getattr(candidate, "f_frsize", None) or getattr(candidate, "f_bsize", 0) or 0)
            if int(getattr(candidate, "f_blocks", 0) or 0) * block_size > 0:
                chosen_stat = candidate
                primary = target
                break
            if chosen_stat is None:
                chosen_stat = candidate
                primary = target
        if chosen_stat is None:
            diagnostics.append({
                "code": "statfs-failed",
                "detail": "无法读取文件系统容量" + (("：" + str(last_error)) if last_error else ""),
                "fsType": fs_type,
                "mountPoints": targets,
            })
            continue

        block_size = int(getattr(chosen_stat, "f_frsize", None) or getattr(chosen_stat, "f_bsize", 0) or 0)
        total_blocks = int(getattr(chosen_stat, "f_blocks", 0) or 0)
        free_blocks = int(getattr(chosen_stat, "f_bfree", 0) or 0)
        available_blocks = int(getattr(chosen_stat, "f_bavail", 0) or 0)
        raw_total = total_blocks * block_size
        used = max(0, total_blocks - free_blocks) * block_size
        available = available_blocks * block_size
        # Total is the user-usable capacity: root-only reserved blocks
        # (f_bfree - f_bavail) are excluded, so used + available == total.
        total = used + available
        if raw_total <= 0 or total <= 0:
            diagnostics.append({
                "code": "invalid-capacity",
                "detail": "文件系统报告的总容量为 0，已跳过",
                "fsType": fs_type,
                "mountPoints": targets,
            })
            continue

        identity = filesystem_identity(group_mounts[0], topology, major_minor_index)
        source = next((str(item.get("source")) for item in group_mounts if item.get("source")), None)
        device_name = next(
            (name for name in (_mount_device_name(item, topology, major_minor_index) for item in group_mounts) if name),
            None,
        )
        chain = _dependency_chain(device_name, devices)
        # Show the meaningful container layers from the bottom up
        # (MD RAID -> LVM -> filesystem); plain partitions and physical
        # disks are not interesting as a separate layer.
        layer_names = [
            _device_label(name, devices)
            for name in reversed(chain)
            if devices and name in devices and (devices.get(name) or {}).get("kind") in {"md", "lvm"}
        ]
        layer_names.append(_fs_type_label(fs_type))
        for name in chain[1:]:
            if name in devices:
                covered_devices.add(name)
        fsid = str((identity[1] if identity else {}).get("fsid") or "")
        if fsid:
            for name in _fsid_device_names(topology, fsid):
                if name != device_name:
                    covered_devices.add(name)
        objects.append(_make_usage_record(
            kind="filesystem",
            name=primary,
            display_name=primary,
            fs_type=fs_type,
            total=total,
            used=used,
            available=available,
            identity=identity[1] if identity else {},
            mountpoints=targets,
            source=source,
            layers=[item for index, item in enumerate(layer_names) if item not in layer_names[:index]],
        ))

    # Devices already represented by a counted filesystem or ZFS pool are
    # recorded once as excluded; they never contribute capacity themselves.
    exclusions: dict[str, dict] = {}
    for device_name in sorted(covered_devices):
        if not device_name or device_name in exclusions or device_name in system_devices:
            continue
        info = devices.get(device_name) or {}
        kind = str(info.get("kind") or "")
        if kind == "disk":
            continue
        exclusions[device_name] = {
            "kind": "block-device",
            "name": device_name,
            "device": "/dev/" + device_name,
            "deviceType": kind,
            "mounts": [],
            "reason": "covered-by-filesystem",
            "detail": "设备已由上层逻辑文件系统或 ZFS 池计入，底层设备不重复累加",
        }

    for pool in (zfs_pools or []):
        if not isinstance(pool, dict):
            continue
        name = str(pool.get("name") or "").strip()
        if not name:
            continue
        if name in system_zfs_pools:
            member_reason = "system-filesystem"
            member_detail = "系统 ZFS 池成员随系统池排除，不单独计入存储空间"
        elif name in counted_zfs_pools:
            member_reason = "covered-by-zfs-pool"
            member_detail = "ZFS 池成员设备已由池容量代表，不重复累加"
        else:
            # The pool was skipped (unhealthy / no dataset usage); its members
            # are not represented by any counted capacity.  The pool-level
            # diagnostic already explains why.
            continue
        members = _zfs_pool_members(name, topology, zfs_members)
        for member in members:
            resolved = _resolve_member_device(member, topology, devices, major_minor_index)
            if resolved in exclusions or resolved in covered_devices:
                continue
            exclusions[resolved] = {
                "kind": "block-device",
                "name": resolved,
                "device": member,
                "deviceType": (devices.get(resolved) or {}).get("kind") or "zfs-member",
                "mounts": [],
                "pool": name,
                "reason": member_reason,
                "detail": member_detail,
            }

    excluded.extend(sorted(exclusions.values(), key=lambda item: str(item.get("name"))))

    # MD arrays are not capacity objects: they are represented by the
    # filesystem mounted on top of them.  If no mounted local filesystem can
    # be traced to an MD array, do not guess its purpose or capacity; leave a
    # diagnostic for later system-disk identification work.
    mounted_devices: set[str] = set()
    for mount, identity in zip(mounts, identities):
        fs_type = str(mount.get("fsType") or "")
        if (
            fs_type == "zfs"
            or fs_type in PSEUDO_FILESYSTEMS
            or fs_type in NETWORK_FILESYSTEMS
            or fs_type not in LOCAL_STORAGE_FILESYSTEMS
        ):
            continue
        if identity is None:
            continue
        device_name = _mount_device_name(mount, topology, major_minor_index)
        if not device_name:
            continue
        for name in _dependency_chain(device_name, devices):
            if name in devices:
                mounted_devices.add(name)

    for name, info in sorted(devices.items()):
        if (info or {}).get("kind") != "md" or name in mounted_devices:
            continue
        diagnostics.append({
            "code": "md-purpose-unknown",
            "detail": "MD 阵列没有挂载本地文件系统，用途无法可靠判断，未计入通用存储空间",
            "name": name,
            "device": "/dev/" + name,
            "level": (info or {}).get("detail") or None,
        })

    objects.sort(key=lambda item: (0 if item["kind"] == "zfs" else 1, str(item["name"])))
    total = sum(int(item["totalBytes"]) for item in objects)
    used = sum(int(item["usedBytes"]) for item in objects)
    available = sum(int(item["availableBytes"]) for item in objects)
    return {
        "totalBytes": total,
        "usedBytes": used,
        "freeBytes": max(total - used, 0),
        "availableBytes": available,
        "usedPercent": round(used / total * 100.0, 1) if total > 0 else None,
        "objectCount": len(objects),
        "objects": objects,
        "excluded": excluded,
        "duplicates": duplicates,
        "diagnostics": diagnostics,
        "mdRoles": md_roles,
        "systemDisk": system_disk,
    }


def scan_storage(
    *,
    zfs_pools: list[dict] | None = None,
    zfs_members: dict[str, list[str]] | None = None,
    zfs_dataset_usage: dict[str, dict] | None = None,
    mountinfo_text: str | None = None,
    statfs=None,
    topology: dict | None = None,
) -> dict:
    """Scan mounted local storage and ZFS pools into one aggregate model.

    ZFS inputs can be supplied by the collector so this module does not need
    to repeat its ``zpool`` / ``zfs`` commands.  When omitted they are
    discovered here for direct/library use.
    """
    diagnostics: list[dict] = []
    if mountinfo_text is None:
        try:
            mountinfo_text = Path("/proc/self/mountinfo").read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            mountinfo_text = ""
            diagnostics.append({
                "code": "mountinfo-unreadable",
                "detail": "无法读取 /proc/self/mountinfo：" + str(exc),
            })
    if zfs_pools is None:
        zfs_pools = discover_zfs_pools(diagnostics)
    if topology is None:
        topology = discover_device_topology()
    if zfs_members is None:
        zfs_members = {}
        if zfs_pools:
            zfs_members, zfs_error = discover_zfs_members()
            if zfs_error:
                diagnostics.append({
                    "code": "zfs-members-unavailable",
                    "detail": "无法读取 ZFS 成员设备：" + zfs_error,
                })
    if zfs_dataset_usage is None:
        pool_names = [
            str(pool.get("name"))
            for pool in zfs_pools
            if isinstance(pool, dict) and pool.get("name")
        ]
        zfs_dataset_usage = discover_zfs_dataset_usage(pool_names, diagnostics)
    return build_storage_usage(
        parse_mountinfo(mountinfo_text),
        zfs_pools,
        statfs=statfs,
        diagnostics=diagnostics,
        zfs_dataset_usage=zfs_dataset_usage,
        topology=topology,
        zfs_members=zfs_members,
    )


def scan_local_storage(
    zfs_pools: list[dict] | None = None,
    zfs_members: dict[str, list[str]] | None = None,
    zfs_dataset_usage: dict[str, dict] | None = None,
    *,
    mountinfo_text: str | None = None,
    statfs=None,
    topology: dict | None = None,
) -> dict:
    """Run only local (mountinfo / sysfs / statvfs) work.

    This entry point never spawns ``zpool`` or ``zfs``; the collector runs it
    in a killable child process so a hung statvfs() cannot block fast samples.
    """
    diagnostics: list[dict] = []
    if mountinfo_text is None:
        try:
            mountinfo_text = Path("/proc/self/mountinfo").read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            mountinfo_text = ""
            diagnostics.append({
                "code": "mountinfo-unreadable",
                "detail": "无法读取 /proc/self/mountinfo：" + str(exc),
            })
    if topology is None:
        topology = discover_device_topology()
    return build_storage_usage(
        parse_mountinfo(mountinfo_text),
        zfs_pools or [],
        statfs=statfs,
        diagnostics=diagnostics,
        zfs_dataset_usage=zfs_dataset_usage or {},
        topology=topology,
        zfs_members=zfs_members or {},
    )


def main() -> None:
    """Child-process entry point reading ZFS inputs as JSON from stdin."""
    raw = sys.stdin.read()
    try:
        payload = json.loads(raw) if raw.strip() else {}
        if not isinstance(payload, dict):
            raise ValueError("payload must be a JSON object")
        result = scan_local_storage(
            payload.get("zfsPools") or [],
            payload.get("zfsMembers") or {},
            payload.get("zfsDatasetUsage") or {},
        )
        json.dump(result, sys.stdout, ensure_ascii=False, separators=(",", ":"))
        sys.stdout.write("\n")
    except Exception as exc:  # print to stderr; the parent reports the failure
        print(type(exc).__name__ + ": " + str(exc), file=sys.stderr, flush=True)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
