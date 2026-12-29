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
* ZFS is counted from ``zpool list`` (logical usable pool capacity) and ZFS
  mounts/datasets are not added again; raw ZFS member partitions are not
  mounted filesystems and are therefore never counted either;
* unknown or unreliable objects are skipped with a diagnostic entry.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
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


def discover_zfs_pools() -> list[dict]:
    """Return ZFS pools with logical capacity fields, or [] when unavailable.

    ``zpool list`` reports logical usable capacity for RAIDZ/mirror vdevs, so
    the result does not double count the same data across redundant disks.
    """
    zpool = _command("zpool")
    if not zpool:
        return []
    code, output, _ = _run(
        [zpool, "list", "-Hp", "-o", "name,size,alloc,free,health"],
        timeout=4,
    )
    if code != 0:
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


def discover_zfs_dataset_usage(pool_names: list[str] | None = None) -> dict[str, dict]:
    """Read root dataset used/avail per pool for user-usable capacity.

    ``zpool list size`` includes pool-level slop/reserve that users cannot
    allocate.  ZFS dataset ``used + available`` excludes that reserved space
    and matches what ``df`` / fnOS report.  Only the pool's root dataset
    (depth 0) is needed; child datasets all share the same pool capacity.
    """
    zfs = _command("zfs")
    if not zfs:
        return {}
    args = [zfs, "list", "-Hp", "-o", "name,used,avail", "-t", "filesystem"]
    if pool_names:
        args.extend(["-r", *pool_names])
    else:
        args.extend(["-d", "0"])
    code, output, _ = _run(args, timeout=4)
    if code != 0:
        return {}
    usage: dict[str, dict] = {}
    for line in output.splitlines():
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


def filesystem_identity(mount: dict) -> tuple[tuple[str, str], dict] | None:
    """Return a stable identity key and metadata for one mount record.

    ``major:minor`` + filesystem type identifies the same mounted filesystem
    even when it appears under several bind paths.  Btrfs subvolume mounts may
    expose different anonymous device numbers for the same filesystem, so a
    Btrfs filesystem is keyed by its source device instead; this is required
    to count a Btrfs filesystem with several subvolumes only once.
    """
    fs_type = str(mount.get("fsType") or "")
    major_minor = str(mount.get("majorMinor") or "")
    source = str(mount.get("source") or "")
    if not fs_type:
        return None
    if fs_type == "btrfs" and source.startswith("/dev/"):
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


def _system_identity_keys(mounts: list[dict]) -> set[tuple[str, str]]:
    keys: set[tuple[str, str]] = set()
    for mount in mounts:
        if mount.get("mountPoint") in SYSTEM_MOUNT_TARGETS and mount.get("fsType") != "zfs":
            identity = filesystem_identity(mount)
            if identity:
                keys.add(identity[0])
    return keys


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
) -> dict:
    used = max(0, min(int(used), int(total)))
    return {
        "id": (identity or {}).get("id") or name,
        "kind": kind,
        "name": name,
        "fsType": fs_type,
        "mountpoint": mountpoints[0] if mountpoints else None,
        "mountpoints": mountpoints,
        "device": source,
        "totalBytes": int(total),
        "usedBytes": used,
        "freeBytes": max(int(total) - used, 0),
        "availableBytes": int(available) if available is not None else max(int(total) - used, 0),
        "usedPercent": round(used / int(total) * 100.0, 1) if int(total) > 0 else None,
        "identity": identity or {},
    }


def build_storage_usage(
    mounts: list[dict],
    zfs_pools: list[dict] | None,
    statfs=None,
    diagnostics: list[dict] | None = None,
    zfs_dataset_usage: dict[str, dict] | None = None,
) -> dict:
    """Turn mount records plus ZFS capacity into one deduplicated usage model."""
    statfs = statfs or os.statvfs
    diagnostics = list(diagnostics or [])
    excluded: list[dict] = []
    duplicates: list[dict] = []
    objects: list[dict] = []

    system_keys = _system_identity_keys(mounts)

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

        pool_size = _to_int(pool.get("sizeBytes"))
        used = _to_int(pool.get("allocBytes"))
        dataset = (zfs_dataset_usage or {}).get(name) or {}
        dataset_used = _to_int(dataset.get("usedBytes"))
        dataset_available = _to_int(dataset.get("availableBytes"))
        if dataset_used is not None and dataset_available is not None and dataset_used + dataset_available > 0:
            # User-usable capacity: excludes pool-level slop/reserve.
            total = dataset_used + dataset_available
            used = dataset_used
            available = dataset_available
        else:
            # Fallback: zpool size minus the 1/32 slop reserve.  zpool free
            # still includes unreachable reserve, so derive usable free from
            # size minus alloc minus slop.
            total = pool_size
            available = _to_int(pool.get("freeBytes"))
            if pool_size is not None and used is not None:
                slop = pool_size // 32
                total = max(pool_size - slop, used)
                available = max(total - used, 0)
        health = str(pool.get("health") or "").upper()
        if health and health not in ZFS_HEALTHY_STATES:
            diagnostics.append({
                "code": "zfs-unhealthy",
                "detail": "ZFS 池状态为 " + health + "，容量不可靠，已跳过",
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
        ))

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
    for mount in mounts:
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
        identity = filesystem_identity(mount)
        if identity is None:
            diagnostics.append({
                "code": "identity-missing",
                "detail": "缺少可靠的文件系统身份信息，已跳过",
                "fsType": fs_type,
                "mountPoint": mount.get("mountPoint"),
            })
            continue
        key = identity[0]
        if key in system_keys:
            continue
        groups.setdefault(key, []).append(mount)

    # Report each excluded system filesystem once with all of its mount points.
    reported_system_keys: set[tuple[str, str]] = set()
    for mount in mounts:
        if mount.get("fsType") == "zfs":
            continue
        identity = filesystem_identity(mount)
        if not identity or identity[0] not in system_keys:
            continue
        key = identity[0]
        if key in reported_system_keys:
            continue
        reported_system_keys.add(key)
        targets = sorted({
            str(item.get("mountPoint")) for item in mounts
            if filesystem_identity(item) and filesystem_identity(item)[0] == key
        })
        excluded.append({
            "kind": "filesystem",
            "fsType": mount.get("fsType"),
            "majorMinor": mount.get("majorMinor"),
            "source": mount.get("source"),
            "targets": targets,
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
        used = (total_blocks - free_blocks) * block_size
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

        identity = filesystem_identity(group_mounts[0])
        source = next((str(item.get("source")) for item in group_mounts if item.get("source")), None)
        objects.append(_make_usage_record(
            kind="filesystem",
            name=primary,
            fs_type=fs_type,
            total=total,
            used=used,
            available=available,
            identity=identity[1] if identity else {},
            mountpoints=targets,
            source=source,
        ))

    objects.sort(key=lambda item: (0 if item["kind"] == "zfs" else 1, str(item["name"])))
    total = sum(int(item["totalBytes"]) for item in objects)
    used = sum(int(item["usedBytes"]) for item in objects)
    return {
        "totalBytes": total,
        "usedBytes": used,
        "freeBytes": max(total - used, 0),
        "usedPercent": round(used / total * 100.0, 1) if total > 0 else None,
        "objectCount": len(objects),
        "objects": objects,
        "excluded": excluded,
        "duplicates": duplicates,
        "diagnostics": diagnostics,
    }


def scan_storage(
    *,
    zfs_pools: list[dict] | None = None,
    mountinfo_text: str | None = None,
    statfs=None,
) -> dict:
    """Scan mounted local storage and ZFS pools into one aggregate model."""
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
        zfs_pools = discover_zfs_pools()
    zfs_dataset_usage = discover_zfs_dataset_usage()
    return build_storage_usage(
        parse_mountinfo(mountinfo_text),
        zfs_pools,
        statfs=statfs,
        diagnostics=diagnostics,
        zfs_dataset_usage=zfs_dataset_usage,
    )
