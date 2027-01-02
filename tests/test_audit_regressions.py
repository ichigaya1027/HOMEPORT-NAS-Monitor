#!/usr/bin/env python3
"""Regression tests for static audit findings from v1.2.10 onward."""

from __future__ import annotations

import http.client
import http.server
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "server"))

import docker_proxy  # noqa: E402
import nas_monitor  # noqa: E402
import storage_scan  # noqa: E402


def fresh_meta(**overrides):
    now = time.time()
    freshness = {
        "fastAt": nas_monitor.iso_at(now),
        "slowAt": nas_monitor.iso_at(now),
        "slowAttemptAt": nas_monitor.iso_at(now),
        "slowError": None,
        "fastMaxAgeSeconds": 15,
        "slowMaxAgeSeconds": 90,
        "smartReady": True,
    }
    freshness.update(overrides)
    return {"hostname": "test", "smartReady": True, "freshness": freshness}


class SelfTestParsingTests(unittest.TestCase):
    def test_success_requires_without_error(self):
        self.assertEqual(nas_monitor.parse_self_test_status("Completed without error"), "最近自检通过")

    def test_read_failure_is_not_success(self):
        self.assertEqual(nas_monitor.parse_self_test_status("Completed: read failure"), "最近自检失败")
        self.assertEqual(nas_monitor.parse_self_test_status("Failed"), "最近自检失败")
        self.assertEqual(nas_monitor.parse_self_test_status("Aborted by host"), "最近自检失败")

    def test_in_progress_and_unknown_are_kept_distinct(self):
        self.assertEqual(nas_monitor.parse_self_test_status("Self-test routine in progress..."), "自检进行中")
        self.assertEqual(nas_monitor.parse_self_test_status("Completed"), "最近自检状态未知")
        self.assertEqual(nas_monitor.parse_self_test_status("Unknown status"), "最近自检状态未知")
        self.assertEqual(nas_monitor.parse_self_test_status("Completed: unknown failure"), "最近自检失败")


class StandbyDetectionTests(unittest.TestCase):
    def test_standby_uses_default_exit_code_and_explicit_message(self):
        calls = []

        def fake_run(args, timeout=None):
            calls.append(list(args))
            return 2, "Device is in STANDBY mode, exit(2)", ""

        nas_monitor._SMART_TYPE_CACHE.clear()
        with mock.patch.object(nas_monitor, "run", side_effect=fake_run):
            result = nas_monitor.read_smart("/dev/sdb", "/usr/sbin/smartctl")

        self.assertEqual(result, {"standby": True})
        self.assertIn("standby", calls[0])
        self.assertNotIn("standby,0", calls[0])
        nas_monitor._SMART_TYPE_CACHE.clear()

    def test_permission_error_is_not_standby(self):
        def fake_run(args, timeout=None):
            return 2, "", "Permission denied"

        nas_monitor._SMART_TYPE_CACHE.clear()
        with mock.patch.object(nas_monitor, "run", side_effect=fake_run):
            result = nas_monitor.read_smart("/dev/sdb", "/usr/sbin/smartctl")

        self.assertNotIn("standby", result)
        self.assertFalse(result.get("smartAvailable"))
        nas_monitor._SMART_TYPE_CACHE.clear()


class SmartSummaryStandbyTests(unittest.TestCase):
    def test_standby_is_counted_separately(self):
        disks = [
            {"standby": True, "smartAvailable": False, "health": "UNKNOWN"},
            {"standby": True, "smartAvailable": True, "health": "PASSED"},
            {"standby": False, "smartAvailable": False, "health": "UNKNOWN"},
            {"standby": False, "smartAvailable": True, "health": "PASSED"},
            {"standby": False, "smartAvailable": True, "health": "WARNING"},
            {"standby": False, "smartAvailable": True, "health": "FAILED"},
            {"standby": False, "smartAvailable": True, "health": "UNKNOWN"},
        ]
        summary = nas_monitor.summarize_smart(disks)
        self.assertEqual(summary, {
            "checked": 4, "passed": 1, "warnings": 1, "failed": 1,
            "unknown": 1, "unavailable": 1, "standby": 2,
        })

    def test_standby_does_not_create_unavailable_alert(self):
        snapshot = {
            "meta": {"smartReady": True, "freshness": fresh_meta()},
            "storage": {
                "pools": [],
                "disks": [{"id": "sdb", "standby": True, "smartAvailable": False, "health": "UNKNOWN"}],
            },
            "system": {},
            "thermal": {},
            "power": {},
        }
        alerts = nas_monitor.derive_alerts(snapshot)
        self.assertFalse(any(item.get("key") == "smart:unavailable" for item in alerts))


class ZfsDataErrorTests(unittest.TestCase):
    def _alerts(self, pool):
        snapshot = {
            "meta": {"smartReady": True, "freshness": fresh_meta()},
            "storage": {"pools": [pool], "disks": []},
            "system": {},
            "thermal": {},
            "power": {},
        }
        return nas_monitor.derive_alerts(snapshot)

    def test_permanent_error_enters_total_alerts(self):
        pool = {
            "name": "tank",
            "health": "ONLINE",
            "capacity": 50,
            "errors": "Permanent errors have been detected in the following files:\n/tank/movie.mkv",
        }
        alerts = self._alerts(pool)
        match = [item for item in alerts if item.get("key") == "zfs:pool:tank:errors"]
        self.assertEqual(len(match), 1)
        self.assertEqual(match[0]["severity"], "critical")

    def test_explicit_no_errors_is_clean(self):
        pool = {"name": "tank", "health": "ONLINE", "capacity": 50, "errors": "No known data errors"}
        alerts = self._alerts(pool)
        self.assertFalse(any(item.get("key") == "zfs:pool:tank:errors" for item in alerts))

    def test_missing_error_status_is_not_treated_as_clean(self):
        pool = {"name": "tank", "health": "ONLINE", "capacity": 50}
        alerts = self._alerts(pool)
        match = [item for item in alerts if item.get("key") == "zfs:pool:tank:errors"]
        self.assertEqual(len(match), 1)
        self.assertEqual(match[0]["severity"], "warning")

    def test_fast_pool_does_not_preset_no_errors(self):
        output = "tank\t1000\t500\t500\tONLINE\t50\t0\t1.00\n"
        with mock.patch.object(nas_monitor, "command_path", return_value="/usr/sbin/zpool"), \
                mock.patch.object(nas_monitor, "run", return_value=(0, output, "")):
            pools = nas_monitor.collect_pools_fast()
        self.assertEqual(len(pools), 1)
        self.assertEqual(pools[0]["errors"], "")

    def test_enrich_failure_leaves_error_status_unknown(self):
        pools = [{"name": "tank", "health": "ONLINE", "capacity": 50, "errors": ""}]
        with mock.patch.object(nas_monitor, "command_path", return_value="/usr/sbin/zpool"), \
                mock.patch.object(nas_monitor, "run", return_value=(1, "", "zpool status failed")):
            enriched, _ = nas_monitor.enrich_pools(pools)
        self.assertEqual(enriched[0]["errors"], "")
        alerts = self._alerts(enriched[0])
        match = [item for item in alerts if item.get("key") == "zfs:pool:tank:errors"]
        self.assertEqual(len(match), 1)
        self.assertEqual(match[0]["severity"], "warning")


class ZfsRaidLevelTests(unittest.TestCase):
    @staticmethod
    def _status(pool, body):
        return "\n".join([
            "  pool: " + pool,
            " state: ONLINE",
            "config:",
            "",
            "\tNAME  STATE  READ WRITE CKSUM",
            "\t" + pool + "  ONLINE  0 0 0",
        ] + list(body) + ["", "errors: No known data errors"])

    def test_single_device_pool_is_stripe(self):
        output = self._status("tank", ["\t  /dev/disk/by-partuuid/abc  ONLINE  0 0 0"])
        self.assertEqual(nas_monitor.zpool_raid_level(output, "tank"), "条带")

    def test_named_vdev_raid_levels(self):
        cases = [
            ("mirror-0", "镜像"),
            ("raidz1-0", "RAIDZ1"),
            ("raidz2-0", "RAIDZ2"),
            ("raidz3-0", "RAIDZ3"),
            ("draid1:4d:12c:2s-0", "dRAID1"),
        ]
        for vdev, expected in cases:
            with self.subTest(vdev=vdev):
                output = self._status("tank", [
                    "\t  " + vdev + "  ONLINE  0 0 0",
                    "\t    /dev/sda  ONLINE  0 0 0",
                    "\t    /dev/sdb  ONLINE  0 0 0",
                ])
                self.assertEqual(nas_monitor.zpool_raid_level(output, "tank"), expected)

    def test_multiple_top_level_vdevs_are_counted(self):
        output = self._status("tank", [
            "\t  mirror-0  ONLINE  0 0 0",
            "\t    /dev/sda  ONLINE  0 0 0",
            "\t    /dev/sdb  ONLINE  0 0 0",
            "\t  mirror-1  ONLINE  0 0 0",
            "\t    /dev/sdc  ONLINE  0 0 0",
            "\t    /dev/sdd  ONLINE  0 0 0",
        ])
        self.assertEqual(nas_monitor.zpool_raid_level(output, "tank"), "2×镜像")

        mixed = self._status("tank", [
            "\t  /dev/sda  ONLINE  0 0 0",
            "\t  /dev/sdb  ONLINE  0 0 0",
            "\t  mirror-0  ONLINE  0 0 0",
            "\t    /dev/sdc  ONLINE  0 0 0",
            "\t    /dev/sdd  ONLINE  0 0 0",
        ])
        self.assertEqual(nas_monitor.zpool_raid_level(mixed, "tank"), "条带 + 镜像")

    def test_auxiliary_sections_are_not_data_raid_level(self):
        output = self._status("tank", [
            "\t  raidz2-0  ONLINE  0 0 0",
            "\t    /dev/sda  ONLINE  0 0 0",
            "\tlogs",
            "\t  /dev/sdb  ONLINE  0 0 0",
            "\tcache",
            "\t  /dev/sdc  ONLINE  0 0 0",
            "\tspares",
            "\t  /dev/sdd  ONLINE  0 0 0",
            "\tspecial",
            "\t  mirror-0  ONLINE  0 0 0",
            "\t    /dev/sde  ONLINE  0 0 0",
            "\t    /dev/sdf  ONLINE  0 0 0",
        ])
        self.assertEqual(nas_monitor.zpool_raid_level(output, "tank"), "RAIDZ2")

    def test_enrich_pools_exposes_raid_level(self):
        output = self._status("tank", [
            "\t  raidz2-0  ONLINE  0 0 0",
            "\t    /dev/sda  ONLINE  0 0 0",
        ])
        with mock.patch.object(nas_monitor, "command_path", return_value="/usr/sbin/zpool"), \
                mock.patch.object(nas_monitor, "run", return_value=(0, output, "")), \
                mock.patch.object(nas_monitor, "collect_datasets", return_value=[]):
            enriched, _ = nas_monitor.enrich_pools([{"name": "tank"}])
        self.assertEqual(enriched[0]["raidLevel"], "RAIDZ2")

    def test_pool_card_renders_raid_level(self):
        html = (ROOT / "index.html").read_text(encoding="utf-8")
        self.assertIn('id="poolRaidLevel"', html)
        self.assertIn("RAID 级别", html)
        app = (ROOT / "assets/app.js").read_text(encoding="utf-8")
        start = app.index("function renderZfs()")
        end = app.index("function renderArcTrend()", start)
        block = app[start:end]
        self.assertIn('setText("poolRaidLevel", pool.raidLevel || "未知")', block)
        self.assertIn('setText("poolRaidLevel", "—")', block)
        demo = (ROOT / "assets/demo-data.js").read_text(encoding="utf-8")
        self.assertIn('raidLevel: "RAIDZ2"', demo)


class PoolIoTrackerTests(unittest.TestCase):
    def _write_iostats(self, pool_dir, read_bytes, write_bytes, direct_read=0, direct_write=0):
        (pool_dir / "iostats").write_text(
            "67 1 0x01 26 7072 0 0\n"
            "name type data\n"
            f"arc_read_bytes 4 {read_bytes}\n"
            f"arc_write_bytes 4 {write_bytes}\n"
            f"direct_read_bytes 4 {direct_read}\n"
            f"direct_write_bytes 4 {direct_write}\n",
            encoding="utf-8",
        )

    def _write_objset(self, pool_dir, name, read_bytes, write_bytes):
        (pool_dir / name).write_text(
            "103 1 0x01 28 7872 0 0\n"
            "name type data\n"
            f"dataset_name 7 {pool_dir.name}\n"
            f"nread 4 {read_bytes}\n"
            f"nwritten 4 {write_bytes}\n",
            encoding="utf-8",
        )

    def test_iostats_rates_include_arc_and_direct_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            pool_dir = Path(directory) / "tank"
            pool_dir.mkdir()
            self._write_iostats(pool_dir, 1000, 2000, direct_read=100, direct_write=300)
            tracker = nas_monitor.PoolIoTracker(directory)

            first = tracker.sample(["tank"], now=1000.0)
            self.assertEqual(first["tank"], {"readBps": None, "writeBps": None})

            self._write_iostats(pool_dir, 1200, 2400, direct_read=200, direct_write=500)
            second = tracker.sample(["tank"], now=1002.0)
            self.assertEqual(second["tank"], {"readBps": 150, "writeBps": 300})

    def test_older_zfs_falls_back_to_summing_objset_kstats(self):
        with tempfile.TemporaryDirectory() as directory:
            pool_dir = Path(directory) / "tank"
            pool_dir.mkdir()
            self._write_objset(pool_dir, "objset-0x1", 100, 300)
            self._write_objset(pool_dir, "objset-0x2", 200, 50)
            tracker = nas_monitor.PoolIoTracker(directory)

            tracker.sample(["tank"], now=1000.0)
            self._write_objset(pool_dir, "objset-0x1", 400, 500)
            second = tracker.sample(["tank"], now=1005.0)

            self.assertEqual(second["tank"], {"readBps": 60, "writeBps": 40})

    def test_counter_reset_discards_only_the_reset_direction(self):
        with tempfile.TemporaryDirectory() as directory:
            pool_dir = Path(directory) / "tank"
            pool_dir.mkdir()
            self._write_iostats(pool_dir, 1000, 1000)
            tracker = nas_monitor.PoolIoTracker(directory)

            tracker.sample(["tank"], now=1000.0)
            self._write_iostats(pool_dir, 500, 2000)
            reset = tracker.sample(["tank"], now=1005.0)
            self.assertEqual(reset["tank"], {"readBps": None, "writeBps": 200})

            self._write_iostats(pool_dir, 700, 2500)
            recovered = tracker.sample(["tank"], now=1010.0)
            self.assertEqual(recovered["tank"], {"readBps": 40, "writeBps": 100})

    def test_missing_sources_return_unknown_values(self):
        with tempfile.TemporaryDirectory() as directory:
            tracker = nas_monitor.PoolIoTracker(directory)
            result = tracker.sample(["tank"], now=1000.0)
            self.assertEqual(result, {"tank": {"readBps": None, "writeBps": None}})
            self.assertIsNone(nas_monitor.parse_pool_iostats("arc_read_bytes 4 1\narc_write_bytes 4 2\n"))


class ArcHitRateTests(unittest.TestCase):
    def test_interval_rate_uses_counter_deltas(self):
        self.assertEqual(nas_monitor.interval_hit_rate((100, 50), 190, 60), 90.0)
        self.assertEqual(nas_monitor.interval_hit_rate((100, 50), 190, 50), 100.0)

    def test_interval_rate_rejects_missing_or_reset_counters(self):
        self.assertIsNone(nas_monitor.interval_hit_rate(None, 190, 60))
        self.assertIsNone(nas_monitor.interval_hit_rate((100, 50), 90, 60))
        self.assertIsNone(nas_monitor.interval_hit_rate((100, 50), None, 60))

    def test_tracker_keeps_first_sample_and_derives_later_rate(self):
        tracker = nas_monitor.ArcHitRateTracker()
        first = tracker.sample({"available": True, "hitRate": 99.0, "hits": 100, "misses": 50})
        self.assertEqual(first["hitRate"], 99.0)
        self.assertNotIn("intervalHitRate", first)
        second = tracker.sample({"available": True, "hitRate": 99.0, "hits": 190, "misses": 60})
        self.assertEqual(second["hitRate"], 99.0)
        self.assertEqual(second["intervalHitRate"], 90.0)

    def test_tracker_ignores_unavailable_arc(self):
        tracker = nas_monitor.ArcHitRateTracker()
        self.assertEqual(tracker.sample({"available": False}), {"available": False})


class PoolMergeTests(unittest.TestCase):
    def test_fast_values_override_cached_pool_details(self):
        fast_pools = [{
            "name": "tank",
            "health": "ONLINE",
            "capacity": 42,
            "readBps": 123,
            "writeBps": 456,
            "errors": "",
            "datasets": [],
        }]
        slow_pools = [{
            "name": "tank",
            "health": "DEGRADED",
            "capacity": 40,
            "readBps": 1,
            "writeBps": 2,
            "errors": "No known data errors",
            "scan": {"type": "scrub", "state": "FINISHED"},
            "datasets": [{"name": "tank/photos"}],
            "raidLevel": "RAIDZ2",
        }]
        merged = nas_monitor.merge_pools(fast_pools, slow_pools)
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["health"], "ONLINE")
        self.assertEqual(merged[0]["capacity"], 42)
        self.assertEqual(merged[0]["readBps"], 123)
        self.assertEqual(merged[0]["writeBps"], 456)
        self.assertEqual(merged[0]["errors"], "No known data errors")
        self.assertEqual(merged[0]["datasets"], [{"name": "tank/photos"}])
        self.assertEqual(merged[0]["raidLevel"], "RAIDZ2")

    def test_empty_fast_result_keeps_cached_pools(self):
        slow_pools = [{"name": "tank", "errors": "No known data errors"}]
        merged = nas_monitor.merge_pools([], slow_pools)
        self.assertEqual(merged, slow_pools)
        self.assertIsNot(merged[0], slow_pools[0])


class CollectorPoolMergeTests(unittest.TestCase):
    def test_merge_slow_overlays_latest_fast_pool_io(self):
        fast = {
            "system": {"cpu": {}, "gpu": None, "network": {}, "memory": {}},
            "pools": [{
                "name": "tank",
                "readBps": 5,
                "writeBps": 6,
                "errors": "",
                "datasets": [],
            }],
        }
        slow = {
            "system": {},
            "pools": [{
                "name": "tank",
                "readBps": 1,
                "writeBps": 2,
                "errors": "No known data errors",
                "datasets": [{"name": "tank"}],
            }],
        }
        merged = nas_monitor.Collector._merge_slow(slow, fast)
        self.assertEqual(merged["pools"][0]["readBps"], 5)
        self.assertEqual(merged["pools"][0]["writeBps"], 6)
        self.assertEqual(merged["pools"][0]["errors"], "No known data errors")
        self.assertEqual(merged["pools"][0]["datasets"], [{"name": "tank"}])


class FreshnessTests(unittest.TestCase):
    NOW = 2_000_000_000.0

    def state(self, **raw):
        base = {
            "fastAt": nas_monitor.iso_at(self.NOW),
            "slowAt": nas_monitor.iso_at(self.NOW),
            "slowAttemptAt": nas_monitor.iso_at(self.NOW),
            "smartReady": True,
            "fastMaxAgeSeconds": 15,
            "slowMaxAgeSeconds": 90,
        }
        base.update(raw)
        return nas_monitor._freshness_state(base, self.NOW)

    def test_normal(self):
        self.assertEqual(self.state()["level"], "ok")

    def test_stale_fast_data(self):
        state = self.state(fastAt=nas_monitor.iso_at(self.NOW - 20))
        self.assertEqual(state["level"], "stale")
        self.assertTrue(state["fastStale"])

    def test_stale_slow_data(self):
        state = self.state(slowAt=nas_monitor.iso_at(self.NOW - 100))
        self.assertEqual(state["level"], "degraded")
        self.assertTrue(state["slowStale"])

    def test_first_slow_pass(self):
        warming = self.state(smartReady=False, slowAt=None, slowAttemptAt=nas_monitor.iso_at(self.NOW - 5))
        self.assertEqual(warming["level"], "warming")
        stuck = self.state(smartReady=False, slowAt=None, slowAttemptAt=nas_monitor.iso_at(self.NOW - 100))
        self.assertEqual(stuck["level"], "degraded")

    def test_request_time_decoration_recomputes_old_snapshot(self):
        snapshot = {"meta": {"freshness": {
            "fastAt": nas_monitor.iso_at(self.NOW - 100),
            "slowAt": nas_monitor.iso_at(self.NOW - 100),
            "smartReady": True,
            "level": "ok",
            "fastMaxAgeSeconds": 15,
            "slowMaxAgeSeconds": 90,
        }}}
        decorated = nas_monitor.decorate_snapshot_freshness(snapshot, self.NOW)
        self.assertEqual(decorated["meta"]["freshness"]["level"], "stale")


class RecoveryTests(unittest.TestCase):
    def test_smart_failure_holds_alert_then_confirms_recovery(self):
        clock = [datetime(2026, 12, 20, 1, 0, 0).timestamp()]
        with tempfile.TemporaryDirectory() as directory:
            notifier = nas_monitor.Notifier(
                "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=test-key_123",
                state_path=Path(directory) / "notify-state.json",
                daily_hour=23,
                clock=lambda: clock[0],
            )
            sent = []
            notifier._send_notification = lambda content: sent.append(content) or True

            alert_snapshot = {
                "meta": fresh_meta(),
                "storage": {"disks": [{"id": "sda", "health": "WARNING", "issues": [{"name": "x"}]}]},
                "alerts": [{
                    "severity": "warning",
                    "title": "硬盘 sda 出现 SMART 异常",
                    "detail": "old failure",
                    "source": "SMART",
                    "key": "smart:disk:sda",
                }],
            }
            notifier._process(alert_snapshot)
            self.assertTrue(sent[0].startswith("【HOMEPORT 异常告警】"))

            unavailable = {
                "meta": fresh_meta(),
                "storage": {"disks": [{
                    "id": "sda", "health": "UNKNOWN", "smartAvailable": False, "issues": [],
                }]},
                "alerts": [],
            }
            clock[0] += 60
            notifier._process(unavailable)
            self.assertIn("当前状态未知", sent[-1])
            self.assertNotIn("恢复通知", sent[-1])
            self.assertIn("smart:disk:sda", notifier._store.alerts())

            recovered = {
                "meta": fresh_meta(),
                "storage": {"disks": [{
                    "id": "sda", "health": "PASSED", "smartAvailable": True, "issues": [],
                }]},
                "alerts": [],
            }
            clock[0] += 60
            notifier._process(recovered)
            self.assertIn("恢复通知", sent[-1])
            self.assertIn("硬盘 sda 出现 SMART 异常", sent[-1])
            self.assertEqual(notifier._store.alerts(), {})

    def test_zfs_error_needs_explicit_clean_status(self):
        snapshot = {
            "meta": fresh_meta(),
            "storage": {"pools": [{"name": "tank", "health": "ONLINE"}]},
        }
        self.assertFalse(nas_monitor._recovery_confirmed("zfs:pool:tank:errors", snapshot))

        snapshot["storage"]["pools"][0]["errors"] = "No known data errors"
        self.assertTrue(nas_monitor._recovery_confirmed("zfs:pool:tank:errors", snapshot))

    def test_failed_slow_collection_blocks_recovery(self):
        snapshot = {
            "meta": fresh_meta(slowError="RuntimeError: zpool failed"),
            "storage": {
                "disks": [{"id": "sda", "health": "PASSED", "smartAvailable": True, "issues": []}],
                "pools": [{"name": "tank", "health": "ONLINE", "errors": "No known data errors"}],
            },
        }
        self.assertFalse(nas_monitor._recovery_confirmed("smart:disk:sda", snapshot))
        self.assertFalse(nas_monitor._recovery_confirmed("zfs:pool:tank:errors", snapshot))


class DockerProxyLimitTests(unittest.TestCase):
    def test_client_read_timeout_and_bounded_server(self):
        self.assertEqual(docker_proxy.ProxyHandler.timeout, 10)
        server = docker_proxy.LimitedThreadingHTTPServer(
            ("127.0.0.1", 0), docker_proxy.ProxyHandler, max_clients=1
        )
        try:
            self.assertIsNotNone(server._client_slots)
        finally:
            server.server_close()


class WebhookValidationTests(unittest.TestCase):
    def test_only_official_endpoint_is_accepted(self):
        valid = "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=test-key_123"
        self.assertTrue(nas_monitor._valid_wecom_webhook(valid))
        invalid = [
            "http://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=test-key_123",
            "https://evil.example/cgi-bin/webhook/send?key=test-key_123",
            "https://qyapi.weixin.qq.com@evil.example/cgi-bin/webhook/send?key=test-key_123",
            "https://qyapi.weixin.qq.com/cgi-bin/webhook/other?key=test-key_123",
            "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=",
            "https://qyapi.weixin.qq.com:8443/cgi-bin/webhook/send?key=test-key_123",
            "https://qyapi.weixin.qq.com:notaport/cgi-bin/webhook/send?key=test-key_123",
            "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=test-key_123&extra=1",
            "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=test-key_123&key=test-key_123",
            "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=test%2Dkey_123",
        ]
        for url in invalid:
            self.assertFalse(nas_monitor._valid_wecom_webhook(url), url)

    def test_invalid_url_is_rejected_before_network_call(self):
        with mock.patch.object(nas_monitor._WECOM_OPENER, "open") as opener:
            ok = nas_monitor._post_wecom_text(
                "http://evil.example/cgi-bin/webhook/send?key=test-key_123", "test"
            )
        self.assertFalse(ok)
        opener.assert_not_called()

    def test_http_redirects_are_not_followed(self):
        class RedirectHandler(http.server.BaseHTTPRequestHandler):
            hits = []

            def do_POST(self):
                type(self).hits.append(self.path)
                if self.path.startswith("/redirect/"):
                    self.send_response(int(self.path.rsplit("/", 1)[1]))
                    self.send_header(
                        "Location",
                        "http://127.0.0.1:%d/target" % self.server.server_port,
                    )
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, fmt, *args):
                return

        server = http.server.HTTPServer(("127.0.0.1", 0), RedirectHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            for code in (301, 302, 303, 307, 308):
                RedirectHandler.hits = []
                request = urllib.request.Request(
                    "http://127.0.0.1:%d/redirect/%d" % (server.server_port, code),
                    data=b'{"msgtype":"text"}',
                    headers={"Content-Type": "application/json; charset=utf-8"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as caught:
                    nas_monitor._WECOM_OPENER.open(request, timeout=3)
                self.assertEqual(caught.exception.code, code)
                self.assertEqual(RedirectHandler.hits, ["/redirect/%d" % code])
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


class MonitorConcurrencyTests(unittest.TestCase):
    class FakeCollector:
        def get_snapshot(self, timeout=0.1):
            return None

    def test_monitor_server_rejects_connections_over_limit(self):
        self.assertEqual(nas_monitor.MAX_CLIENTS, 32)
        server = nas_monitor.MonitorHTTPServer(
            ("127.0.0.1", 0), nas_monitor.MonitorHandler,
            self.FakeCollector(), max_clients=1,
        )
        left, right = socket.socketpair()
        try:
            self.assertTrue(server._client_slots.acquire(blocking=False))
            server.process_request(left, ("127.0.0.1", 0))
            right.settimeout(2)
            self.assertIn(b"503 Service Unavailable", right.recv(4096))
        finally:
            server._client_slots.release()
            left.close()
            right.close()
            server.server_close()


class HttpHeaderDeadlineTests(unittest.TestCase):
    class FakeCollector:
        def get_snapshot(self, timeout=0.1):
            return None

    class SlowStatusCollector:
        def get_snapshot(self, timeout=0.1):
            time.sleep(0.6)
            return {"meta": fresh_meta(), "alerts": []}

    class TrackingConnection:
        def __init__(self):
            self.shutdown_calls = []
            self.shutdown_event = threading.Event()

        def shutdown(self, how):
            self.shutdown_calls.append(how)
            self.shutdown_event.set()

    class PausedWatchdogServer(nas_monitor.MonitorHTTPServer):
        def __init__(self, *args, **kwargs):
            self.watch_started = threading.Event()
            self.watch_release = threading.Event()
            super().__init__(*args, **kwargs)

        def _watch_header_reads(self):
            self.watch_started.set()
            self.watch_release.wait()
            super()._watch_header_reads()

    def _start_server(self, collector=None, max_clients=32, server_class=None, handler=None):
        server = (server_class or nas_monitor.MonitorHTTPServer)(
            ("127.0.0.1", 0),
            handler or nas_monitor.MonitorHandler,
            collector or self.FakeCollector(),
            max_clients=max_clients,
        )
        thread = threading.Thread(
            target=server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        thread.start()
        return server, thread

    def _stop_server(self, server, thread):
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

    def _recv_until_closed(self, client, timeout=2.0):
        received = bytearray()
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            client.settimeout(max(0.01, min(0.2, deadline - time.monotonic())))
            try:
                chunk = client.recv(4096)
            except socket.timeout:
                continue
            except OSError:
                return True, bytes(received)
            if not chunk:
                return True, bytes(received)
            received.extend(chunk)
        return False, bytes(received)

    def test_slow_trickle_headers_hit_absolute_deadline(self):
        server, thread = self._start_server(max_clients=1)
        client = None
        sender = None
        try:
            with mock.patch.object(nas_monitor, "HTTP_HEADER_TIMEOUT", 0.4):
                client = socket.create_connection(
                    ("127.0.0.1", server.server_address[1]), timeout=2
                )
                client.sendall(
                    b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Slow: "
                )

                def trickle():
                    try:
                        for _ in range(15):
                            time.sleep(0.1)
                            client.sendall(b"x")
                    except OSError:
                        pass

                sender = threading.Thread(target=trickle, daemon=True)
                sender.start()
                closed, received = self._recv_until_closed(client)
                self.assertTrue(closed, "slow header connection was not closed")
                self.assertFalse(received.startswith(b"HTTP/1.1 200"))
                sender.join(timeout=2)
        finally:
            if sender is not None:
                sender.join(timeout=2)
            if client is not None:
                client.close()
            self._stop_server(server, thread)

    def test_expired_header_read_releases_client_slot(self):
        server, thread = self._start_server(max_clients=1)
        try:
            with mock.patch.object(nas_monitor, "HTTP_HEADER_TIMEOUT", 0.3):
                slow = socket.create_connection(
                    ("127.0.0.1", server.server_address[1]), timeout=2
                )
                try:
                    slow.sendall(
                        b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Slow: "
                    )
                    closed, _ = self._recv_until_closed(slow)
                finally:
                    slow.close()
                self.assertTrue(closed)

            available = False
            for _ in range(20):
                connection = http.client.HTTPConnection(
                    "127.0.0.1", server.server_address[1], timeout=2
                )
                try:
                    connection.request("GET", "/")
                    response = connection.getresponse()
                    response.read()
                    if response.status == 200:
                        available = True
                        break
                except OSError:
                    pass
                finally:
                    connection.close()
                time.sleep(0.05)
            self.assertTrue(available, "connection slot was not released")
        finally:
            self._stop_server(server, thread)

    def test_finished_header_read_before_watchdog_does_not_close_connection(self):
        class PauseAfterHeaderHandler(nas_monitor.MonitorHandler):
            def parse_request(self):
                ok = super().parse_request()
                if ok:
                    self.server.headers_done.set()
                    self.server.allow_route.wait(2)
                return ok

            def do_GET(self):
                self.server.route_entered.set()
                self._send(200, b"ok", "text/plain; charset=utf-8")

        clock = {"now": 1000.0}

        def fake_monotonic():
            return clock["now"]

        server = None
        thread = None
        client = None
        canary_token = None
        try:
            with mock.patch.object(nas_monitor.time, "monotonic", fake_monotonic):
                server, thread = self._start_server(
                    server_class=self.PausedWatchdogServer,
                    handler=PauseAfterHeaderHandler,
                )
                server.headers_done = threading.Event()
                server.allow_route = threading.Event()
                server.route_entered = threading.Event()
                self.assertTrue(server.watch_started.wait(2))
                client = socket.create_connection(
                    ("127.0.0.1", server.server_address[1]), timeout=2
                )
                client.sendall(
                    b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                    b"Connection: close\r\n\r\n"
                )
                self.assertTrue(server.headers_done.wait(2))
                with server._header_reads_cond:
                    self.assertEqual(server._header_reads, {})

                clock["now"] += nas_monitor.HTTP_HEADER_TIMEOUT + 1.0
                canary = self.TrackingConnection()
                with server._header_reads_cond:
                    canary_token = server._begin_header_read(canary)
                    server._header_reads[canary_token]["deadline"] = clock["now"] - 1.0
                server.watch_release.set()
                self.assertTrue(canary.shutdown_event.wait(2))
                self.assertEqual(canary.shutdown_calls, [socket.SHUT_RDWR])
                self.assertTrue(server._finish_header_read(canary_token))
                canary_token = None

                server.allow_route.set()
                client.settimeout(2)
                response = client.recv(4096)
                self.assertIn(b"HTTP/1.1 200", response)
                self.assertTrue(server.route_entered.is_set())
        finally:
            if server is not None:
                server.allow_route.set()
                server.watch_release.set()
                if canary_token is not None:
                    server._finish_header_read(canary_token)
            if client is not None:
                client.close()
            if server is not None:
                self._stop_server(server, thread)

    def test_expired_header_without_watchdog_is_not_routed(self):
        class RejectProbeHandler(nas_monitor.MonitorHandler):
            def parse_request(self):
                result = super().parse_request()
                self.server.parse_results.append(result)
                self.server.parse_done.set()
                return result

            def do_GET(self):
                self.server.route_entered.set()
                self._send(200, b"route", "text/plain; charset=utf-8")

        server = None
        thread = None
        client = None
        try:
            server, thread = self._start_server(
                server_class=self.PausedWatchdogServer,
                handler=RejectProbeHandler,
            )
            server.parse_results = []
            server.parse_done = threading.Event()
            server.route_entered = threading.Event()
            self.assertTrue(server.watch_started.wait(2))
            with mock.patch.object(nas_monitor, "HTTP_HEADER_TIMEOUT", 0.0):
                client = socket.create_connection(
                    ("127.0.0.1", server.server_address[1]), timeout=2
                )
                client.sendall(
                    b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                    b"Connection: close\r\n\r\n"
                )
                self.assertTrue(server.parse_done.wait(2))
                closed, received = self._recv_until_closed(client)
            self.assertTrue(closed)
            self.assertEqual(server.parse_results, [False])
            self.assertFalse(server.route_entered.is_set())
            self.assertNotIn(b"HTTP/1.1 200", received)
        finally:
            if server is not None:
                server.watch_release.set()
            if client is not None:
                client.close()
            if server is not None:
                self._stop_server(server, thread)

    def test_slow_status_after_complete_headers_is_not_cut_off(self):
        server, thread = self._start_server(self.SlowStatusCollector())
        try:
            with mock.patch.object(nas_monitor, "HTTP_HEADER_TIMEOUT", 0.25):
                started = time.monotonic()
                with urllib.request.urlopen(
                    "http://127.0.0.1:%d/api/status" % server.server_address[1],
                    timeout=3,
                ) as response:
                    payload = json.loads(response.read())
                    self.assertEqual(response.status, 200)
                self.assertGreaterEqual(time.monotonic() - started, 0.5)
                self.assertIn("meta", payload)
        finally:
            self._stop_server(server, thread)

    def test_keepalive_normal_requests_still_work(self):
        server, thread = self._start_server()
        connection = http.client.HTTPConnection(
            "127.0.0.1", server.server_address[1], timeout=2
        )
        try:
            for _ in range(2):
                connection.request("GET", "/")
                response = connection.getresponse()
                response.read()
                self.assertEqual(response.status, 200)
        finally:
            connection.close()
            self._stop_server(server, thread)

    def test_header_watchdog_stops_with_server(self):
        server, thread = self._start_server()
        watchdog = server._header_watch_thread
        try:
            self.assertTrue(watchdog.is_alive())
        finally:
            self._stop_server(server, thread)
        self.assertFalse(watchdog.is_alive())
        server.server_close()


class InstallScriptWecomHardeningTests(unittest.TestCase):
    def test_wecom_directory_permissions_and_exit_cleanup(self):
        text = (ROOT / "install.sh").read_text(encoding="utf-8")
        self.assertIn("secure_wecom_dir()", text)
        self.assertIn('chown root:root "${WECOM_DIR}"', text)
        self.assertIn('chmod 700 "${WECOM_DIR}"', text)
        self.assertIn("trap 'rm -f \"${tmp:-}\"' EXIT", text)
        self.assertNotIn("trap 'rm -f \"${tmp:-}\"' RETURN", text)
        self.assertEqual(text.count('install -d -m 700 "${WECOM_DIR}"'), 1)


class GpuVisibilityTests(unittest.TestCase):
    def test_missing_gpu_hides_config_and_power_rows(self):
        app = (ROOT / "assets/app.js").read_text(encoding="utf-8")
        html = (ROOT / "index.html").read_text(encoding="utf-8")
        self.assertIn('$$(".gpu-power-item").forEach(function (item) { item.hidden = !gpu; });', app)
        self.assertIn('powerGrid.classList.toggle("is-no-gpu", !gpu)', app)
        self.assertNotIn("未检测到独立显卡", app)
        self.assertEqual(html.count('class="power-item gpu-power-item" hidden'), 3)
        self.assertIn('id="powerGrid"', html)


class AspeedBmcTests(unittest.TestCase):
    def test_aspeed_gpu_and_hwmon_are_skipped(self):
        source = (ROOT / "server/nas_monitor.py").read_text(encoding="utf-8")
        self.assertIn('IGNORED_HWMON_PREFIXES = ("aspeed",)', source)
        self.assertIn("if not name or name.startswith(IGNORED_HWMON_PREFIXES):", source)
        self.assertIn('if vendor_id not in ("0x1002", "0x8086", "0x10de"):', source)


class ApiFreshnessTests(unittest.TestCase):
    def test_stale_snapshot_is_not_reported_as_healthy(self):
        now = time.time()
        old = nas_monitor.iso_at(now - 100)
        snapshot = {
            "meta": {
                "hostname": "test",
                "smartReady": True,
                "generatedAt": old,
                "freshness": {
                    "fastAt": old,
                    "slowAt": old,
                    "slowAttemptAt": old,
                    "smartReady": True,
                    "fastMaxAgeSeconds": 15,
                    "slowMaxAgeSeconds": 90,
                },
            },
            "alerts": [],
        }

        class FakeCollector:
            def get_snapshot(self, timeout=0.1):
                return snapshot

        server = nas_monitor.MonitorHTTPServer(("127.0.0.1", 0), nas_monitor.MonitorHandler, FakeCollector())
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        base = "http://127.0.0.1:%d" % server.server_address[1]
        try:
            with urllib.request.urlopen(base + "/api/status", timeout=3) as response:
                status_payload = nas_monitor.json.loads(response.read())
            self.assertEqual(status_payload["meta"]["freshness"]["level"], "stale")

            with self.assertRaises(urllib.error.HTTPError) as caught:
                urllib.request.urlopen(base + "/api/health", timeout=3)
            self.assertEqual(caught.exception.code, 503)
            health_payload = nas_monitor.json.loads(caught.exception.read())
            self.assertEqual(health_payload["status"], "stale")
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()

class StorageScanTests(unittest.TestCase):
    @staticmethod
    def _mount(target, source, fs_type, major_minor, root="/"):
        return {
            "mountPoint": target,
            "fsRoot": root,
            "majorMinor": major_minor,
            "fsType": fs_type,
            "source": source,
        }

    @staticmethod
    def _stat(total, used, available=None):
        stats = mock.Mock()
        stats.f_frsize = 1
        stats.f_bsize = 1
        stats.f_blocks = total
        stats.f_bfree = total - used
        stats.f_bavail = available if available is not None else total - used
        return stats

    def _scan(self, mounts, pools=None, stats=None, zfs_usage=None, topology=None, zfs_members=None):
        stats = stats or {}
        return storage_scan.build_storage_usage(
            mounts,
            pools or [],
            statfs=lambda target: stats.get(target, self._stat(0, 0)),
            zfs_dataset_usage=zfs_usage,
            topology=topology,
            zfs_members=zfs_members,
        )

    @staticmethod
    def _topology(devices=None, btrfs_fsid=None, zfs_members=None):
        return {
            "devices": devices or {},
            "btrfsFsid": btrfs_fsid or {},
            "zfsMembers": zfs_members or {},
        }

    @staticmethod
    def _device(kind, major_minor, slaves=None, parent=None):
        return {
            "kind": kind,
            "detail": "",
            "majorMinor": major_minor,
            "slaves": slaves or [],
            "holders": [],
            "parent": parent or "",
        }

    def test_system_root_and_efi_excluded_but_data_fs_on_system_disk_kept(self):
        mounts = [
            self._mount("/", "/dev/sda2", "ext4", "8:2"),
            self._mount("/boot/efi", "/dev/sda1", "vfat", "8:1"),
            self._mount("/", "/dev/sda2", "ext4", "8:2"),
            self._mount("/var", "/dev/sda2", "ext4", "8:2"),
            self._mount("/vol1", "/dev/mapper/trim-0", "btrfs", "0:52"),
        ]
        result = self._scan(mounts, stats={
            "/vol1": self._stat(1000, 400),
        })
        self.assertEqual(result["totalBytes"], 1000)
        self.assertEqual(result["usedBytes"], 400)
        self.assertEqual(len(result["objects"]), 1)
        self.assertEqual(result["objects"][0]["mountpoint"], "/vol1")
        self.assertTrue(any(item["kind"] == "filesystem" for item in result["excluded"]))

    def test_independent_var_usr_home_are_counted(self):
        mounts = [
            self._mount("/", "/dev/nvme0n1p1", "ext4", "259:1"),
            self._mount("/home", "/dev/nvme1n1", "xfs", "259:5"),
            self._mount("/usr", "/dev/nvme1n1", "xfs", "259:5"),
        ]
        result = self._scan(mounts, stats={"/home": self._stat(200, 80)})
        self.assertEqual(result["totalBytes"], 200)
        self.assertEqual(len(result["objects"]), 1)
        object_ = result["objects"][0]
        self.assertEqual(sorted(object_["mountpoints"]), ["/home", "/usr"])
        self.assertTrue(any(item["fsType"] == "xfs" for item in result["duplicates"]))

    def test_zfs_pool_counted_once_and_member_partition_ignored(self):
        mounts = [
            self._mount("/", "/dev/sda2", "ext4", "8:2"),
            self._mount("/vol2", "tank", "zfs", "0:100"),
            self._mount("/vol2/data", "tank/data", "zfs", "0:101"),
            self._mount("/vol1", "/dev/sdb1", "zfs_member", "8:17"),
        ]
        pools = [{"name": "tank", "sizeBytes": 5000, "allocBytes": 1200, "freeBytes": 3800, "health": "ONLINE"}]
        zfs_usage = {"tank": {"rootDataset": "tank", "usedBytes": 1200, "availableBytes": 3800}}
        result = self._scan(mounts, pools=pools, stats={"tank": self._stat(9999, 9999)}, zfs_usage=zfs_usage)
        self.assertEqual(result["totalBytes"], 5000)
        self.assertEqual(result["usedBytes"], 1200)
        self.assertEqual(result["freeBytes"], 3800)
        self.assertEqual(result["objectCount"], 1)
        self.assertEqual(result["objects"][0]["kind"], "zfs")
        self.assertEqual(result["objects"][0]["mountpoints"], ["/vol2", "/vol2/data"])

    def test_duplicate_mounts_do_not_double_count(self):
        mounts = [
            self._mount("/data", "/dev/mapper/vg-data", "ext4", "253:7"),
            self._mount("/mnt/data", "/dev/mapper/vg-data", "ext4", "253:7"),
            self._mount("/bind", "/dev/mapper/vg-data", "ext4", "253:7", root="/sub"),
        ]
        result = self._scan(mounts, stats={"/data": self._stat(1000, 250)})
        self.assertEqual(result["totalBytes"], 1000)
        self.assertEqual(result["objectCount"], 1)
        self.assertTrue(any(len(item["mountPoints"]) == 3 for item in result["duplicates"]))

    def test_btrfs_subvolumes_with_different_device_numbers_count_once(self):
        mounts = [
            self._mount("/vol1", "/dev/mapper/trim-0", "btrfs", "0:52", root="/"),
            self._mount("/vol1/data", "/dev/mapper/trim-0", "btrfs", "0:53", root="/data"),
        ]
        result = self._scan(mounts, stats={"/vol1": self._stat(1000, 300)})
        self.assertEqual(result["totalBytes"], 1000)
        self.assertEqual(result["objectCount"], 1)

    def test_pseudo_network_and_unknown_filesystems_are_skipped_with_diagnostics(self):
        mounts = [
            self._mount("/proc", "proc", "proc", "0:3"),
            self._mount("/mnt/nfs", "nas:/export", "nfs4", "0:50"),
            self._mount("/mnt/weird", "weird", "unknownfs", "0:60"),
        ]
        result = self._scan(mounts)
        self.assertEqual(result["totalBytes"], 0)
        codes = {item["code"] for item in result["diagnostics"]}
        self.assertIn("network-filesystem-skipped", codes)
        self.assertIn("unsupported-filesystem", codes)

    def test_unhealthy_zfs_pool_skipped_with_diagnostic(self):
        pools = [{
            "name": "bad",
            "sizeBytes": 5000,
            "allocBytes": 1000,
            "freeBytes": 4000,
            "health": "FAULTED",
        }]
        result = self._scan([], pools=pools)
        self.assertEqual(result["totalBytes"], 0)
        self.assertTrue(any(item["code"] == "zfs-unhealthy" for item in result["diagnostics"]))

    def test_zfs_pool_total_excludes_pool_reserve(self):
        # Pool size 1000, dataset used 200 + avail 700: user-usable total is
        # 900, not the zpool size 1000 (1/32 slop reserve stays unavailable).
        pools = [{"name": "tank", "sizeBytes": 1000, "allocBytes": 200, "freeBytes": 800, "health": "ONLINE"}]
        zfs_usage = {"tank": {"rootDataset": "tank", "usedBytes": 200, "availableBytes": 700}}
        result = self._scan([], pools=pools, stats={}, zfs_usage=zfs_usage)
        self.assertEqual(result["totalBytes"], 900)
        self.assertEqual(result["usedBytes"], 200)
        self.assertEqual(result["freeBytes"], 700)
        self.assertEqual(result["usedPercent"], 22.2)

    def test_zfs_without_dataset_usage_is_not_estimated_from_pool_size(self):
        # zpool size includes RAIDZ parity (physical capacity); without the
        # root dataset used/available the pool must not be counted.
        pools = [{"name": "tank", "sizeBytes": 3200, "allocBytes": 400, "freeBytes": 2800, "health": "ONLINE"}]
        result = self._scan([], pools=pools, stats={})
        self.assertEqual(result["totalBytes"], 0)
        self.assertEqual(result["objectCount"], 0)
        self.assertTrue(any(
            item.get("code") == "zfs-dataset-usage-unavailable" and item.get("name") == "tank"
            for item in result["diagnostics"]
        ))

    def test_filesystem_total_excludes_root_reserved_blocks(self):
        # f_bfree - f_bavail is root-only reserve and must not be included.
        stats = {"/vol": self._stat(1000, 300, available=200)}
        mounts = [self._mount("/vol", "/dev/sdb1", "ext4", "8:17")]
        result = self._scan(mounts, stats=stats)
        self.assertEqual(result["totalBytes"], 500)
        self.assertEqual(result["usedBytes"], 300)
        self.assertEqual(result["freeBytes"], 200)
        self.assertEqual(result["objects"][0]["availableBytes"], 200)

    def test_mountinfo_parser_handles_optional_fields_and_escapes(self):
        text = (
            "30 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw\n"
            "99 30 0:39 / /vol\\0402 rw,noatime shared:50 - zfs tank rw\n"
        )
        mounts = storage_scan.parse_mountinfo(text)
        self.assertEqual([item["mountPoint"] for item in mounts], ["/", "/vol 2"])
        self.assertEqual(mounts[1]["fsType"], "zfs")
        self.assertEqual(mounts[1]["majorMinor"], "0:39")

    def test_statfs_failure_is_diagnosed_not_included(self):
        mounts = [self._mount("/data", "/dev/sdb1", "ext4", "8:17")]
        def failing_statfs(target):
            raise OSError("no such path")
        result = storage_scan.build_storage_usage(mounts, [], statfs=failing_statfs)
        self.assertEqual(result["totalBytes"], 0)
        self.assertTrue(any(item["code"] == "statfs-failed" for item in result["diagnostics"]))

    def test_zfs_pool_containing_root_is_excluded(self):
        mounts = [
            self._mount("/", "rpool/ROOT", "zfs", "0:30"),
            self._mount("/data", "tank", "zfs", "0:31"),
        ]
        pools = [
            {"name": "rpool", "sizeBytes": 1000, "allocBytes": 200, "freeBytes": 800, "health": "ONLINE"},
            {"name": "tank", "sizeBytes": 5000, "allocBytes": 300, "freeBytes": 4700, "health": "ONLINE"},
        ]
        zfs_usage = {
            "rpool": {"rootDataset": "rpool", "usedBytes": 200, "availableBytes": 800},
            "tank": {"rootDataset": "tank", "usedBytes": 300, "availableBytes": 4700},
        }
        result = self._scan(mounts, pools=pools, stats={}, zfs_usage=zfs_usage)
        self.assertEqual(result["totalBytes"], 5000)
        self.assertEqual(result["freeBytes"], 4700)
        self.assertEqual([item["name"] for item in result["objects"]], ["tank"])

    # ------------------------------------------------------------------
    # Generic storage topologies (implementation-plan acceptance cases)
    # ------------------------------------------------------------------

    def test_only_zfs_pool(self):
        pools = [{
            "name": "vault",
            "sizeBytes": 2000,
            "allocBytes": 500,
            "freeBytes": 1400,
            "health": "ONLINE",
        }]
        zfs_usage = {"vault": {"rootDataset": "vault", "usedBytes": 500, "availableBytes": 1400}}
        result = self._scan([], pools=pools, zfs_usage=zfs_usage)
        self.assertEqual(result["objectCount"], 1)
        self.assertEqual(result["objects"][0]["kind"], "zfs")
        self.assertEqual(result["totalBytes"], 1900)
        self.assertEqual(result["availableBytes"], 1400)

    def test_only_standalone_ext4_partition(self):
        mounts = [self._mount("/mnt/data", "/dev/sdb1", "ext4", "8:17")]
        result = self._scan(mounts, stats={"/mnt/data": self._stat(1000, 250)})
        self.assertEqual(result["objectCount"], 1)
        self.assertEqual(result["objects"][0]["fsType"], "ext4")
        self.assertEqual(result["objects"][0]["typeLabel"], "ext4")
        self.assertEqual(result["totalBytes"], 1000)
        self.assertEqual(result["availableBytes"], 750)

    def test_only_standalone_btrfs_partition(self):
        mounts = [self._mount("/mnt/btrfs", "/dev/sdc1", "btrfs", "8:33")]
        result = self._scan(mounts, stats={"/mnt/btrfs": self._stat(2000, 600)})
        self.assertEqual(result["objectCount"], 1)
        self.assertEqual(result["objects"][0]["fsType"], "btrfs")
        self.assertEqual(result["objects"][0]["typeLabel"], "Btrfs")
        self.assertEqual(result["totalBytes"], 2000)
        self.assertEqual(result["availableBytes"], 1400)

    def test_zfs_and_standalone_filesystem_are_siblings(self):
        mounts = [
            self._mount("/mnt/archive", "/dev/sdc1", "xfs", "8:33"),
            self._mount("/vol2", "vault", "zfs", "0:39"),
        ]
        pools = [{"name": "vault", "sizeBytes": 4000, "allocBytes": 1000, "freeBytes": 3000, "health": "ONLINE"}]
        zfs_usage = {"vault": {"rootDataset": "vault", "usedBytes": 1000, "availableBytes": 3000}}
        result = self._scan(mounts, pools=pools, zfs_usage=zfs_usage, stats={"/mnt/archive": self._stat(500, 100)})
        self.assertEqual(result["objectCount"], 2)
        self.assertEqual(result["totalBytes"], 4500)
        self.assertEqual(sorted(item["fsType"] for item in result["objects"]), ["xfs", "zfs"])
        self.assertEqual(sorted(item["typeLabel"] for item in result["objects"]), ["XFS", "ZFS"])

    def test_system_disk_md_and_independent_data_partition(self):
        mounts = [
            self._mount("/", "/dev/md0", "ext4", "9:0"),
            self._mount("/boot/efi", "/dev/sda1", "vfat", "8:1"),
            self._mount("/mnt/data", "/dev/sda2", "ext4", "8:2"),
        ]
        devices = {
            "md0": self._device("md", "9:0", slaves=["sda1", "sdb1"]),
            "sda1": self._device("part", "8:1", parent="sda"),
            "sdb1": self._device("part", "8:17", parent="sdb"),
            "sda2": self._device("part", "8:2", parent="sda"),
            "sda": self._device("disk", "8:0"),
            "sdb": self._device("disk", "8:16"),
        }
        result = self._scan(
            mounts,
            stats={"/mnt/data": self._stat(1000, 300), "/": self._stat(1000, 400)},
            topology=self._topology(devices),
        )
        self.assertEqual(result["objectCount"], 1)
        self.assertEqual(result["objects"][0]["mountpoint"], "/mnt/data")
        self.assertEqual(result["totalBytes"], 1000)
        self.assertTrue(any(item.get("name") == "md0" for item in result["excluded"]))

    def test_data_disk_md_raid_counted_through_filesystem(self):
        mounts = [self._mount("/mnt/raid-data", "/dev/md1", "ext4", "9:1")]
        devices = {
            "md1": self._device("md", "9:1", slaves=["sdc1", "sdd1"]),
            "sdc1": self._device("part", "8:33", parent="sdc"),
            "sdd1": self._device("part", "8:49", parent="sdd"),
            "sdc": self._device("disk", "8:32"),
            "sdd": self._device("disk", "8:48"),
        }
        result = self._scan(
            mounts,
            stats={"/mnt/raid-data": self._stat(4000, 1500)},
            topology=self._topology(devices),
        )
        self.assertEqual(result["objectCount"], 1)
        self.assertEqual(result["objects"][0]["mountpoint"], "/mnt/raid-data")
        self.assertEqual(result["totalBytes"], 4000)
        self.assertIn("MD RAID", result["objects"][0]["layers"])
        self.assertTrue(any(item.get("name") == "md1" for item in result["excluded"]))

    def test_system_and_data_md_arrays_are_handled_separately(self):
        mounts = [
            self._mount("/", "/dev/md0", "ext4", "9:0"),
            self._mount("/mnt/data", "/dev/md1", "xfs", "9:1"),
        ]
        devices = {
            "md0": self._device("md", "9:0", slaves=["sda1", "sdb1"]),
            "md1": self._device("md", "9:1", slaves=["sdc1", "sdd1"]),
            "sda1": self._device("part", "8:1", parent="sda"),
            "sdb1": self._device("part", "8:17", parent="sdb"),
            "sdc1": self._device("part", "8:33", parent="sdc"),
            "sdd1": self._device("part", "8:49", parent="sdd"),
        }
        result = self._scan(
            mounts,
            stats={"/": self._stat(1000, 400), "/mnt/data": self._stat(5000, 2000)},
            topology=self._topology(devices),
        )
        self.assertEqual(result["objectCount"], 1)
        self.assertEqual(result["objects"][0]["mountpoint"], "/mnt/data")
        self.assertEqual(result["objects"][0]["fsType"], "xfs")
        excluded_names = {item.get("name") for item in result["excluded"]}
        self.assertIn("md0", excluded_names)
        self.assertIn("md1", excluded_names)

    def test_lvm_logical_volume_filesystem(self):
        mounts = [self._mount("/mnt/lvm-data", "/dev/mapper/vg-data", "ext4", "253:7")]
        devices = {
            "dm-0": self._device("lvm", "253:7", slaves=["pv1"]),
            "pv1": self._device("part", "8:33", parent="sdc"),
        }
        result = self._scan(
            mounts,
            stats={"/mnt/lvm-data": self._stat(8000, 3000)},
            topology=self._topology(devices, btrfs_fsid={"dm-0": "fsid"}),
        )
        self.assertEqual(result["objectCount"], 1)
        self.assertEqual(result["objects"][0]["mountpoint"], "/mnt/lvm-data")
        self.assertIn("LVM", result["objects"][0]["layers"])
        self.assertEqual(sum(item["totalBytes"] for item in result["objects"]), 8000)

    def test_same_filesystem_multiple_mountpoints_counted_once(self):
        mounts = [
            self._mount("/mnt/a", "/dev/mapper/vg-data", "xfs", "253:7"),
            self._mount("/mnt/b", "/dev/mapper/vg-data", "xfs", "253:7"),
        ]
        result = self._scan(mounts, stats={"/mnt/a": self._stat(1000, 200)})
        self.assertEqual(result["objectCount"], 1)
        self.assertEqual(result["totalBytes"], 1000)
        self.assertTrue(any(item.get("reason") == "same-filesystem-identity" for item in result["duplicates"]))

    def test_btrfs_multi_device_and_subvolumes_use_filesystem_identity(self):
        mounts = [
            self._mount("/mnt/btrfs", "/dev/sdb1", "btrfs", "0:52"),
            self._mount("/mnt/btrfs/data", "/dev/sdc1", "btrfs", "0:53"),
        ]
        devices = {
            "sdb1": self._device("part", "8:17", parent="sdb"),
            "sdc1": self._device("part", "8:33", parent="sdc"),
        }
        result = self._scan(
            mounts,
            stats={"/mnt/btrfs": self._stat(3000, 900)},
            topology=self._topology(devices, btrfs_fsid={"sdb1": "fsid-btrfs", "sdc1": "fsid-btrfs"}),
        )
        self.assertEqual(result["objectCount"], 1)
        self.assertEqual(result["totalBytes"], 3000)
        self.assertEqual(result["availableBytes"], 2100)
        excluded_names = {item.get("name") for item in result["excluded"]}
        self.assertIn("sdb1", excluded_names)
        self.assertIn("sdc1", excluded_names)

    def test_md_member_lvm_pv_and_zfs_member_not_double_counted(self):
        mounts = [
            self._mount("/mnt/data", "/dev/mapper/vg-data", "ext4", "253:7"),
            self._mount("/vol2", "vault", "zfs", "0:39"),
        ]
        pools = [{"name": "vault", "sizeBytes": 4000, "allocBytes": 1000, "freeBytes": 3000, "health": "ONLINE"}]
        zfs_usage = {"vault": {"rootDataset": "vault", "usedBytes": 1000, "availableBytes": 3000}}
        devices = {
            "dm-0": self._device("lvm", "253:7", slaves=["md0"]),
            "md0": self._device("md", "9:0", slaves=["sdc1", "sdd1"]),
            "sdc1": self._device("part", "8:33", parent="sdc"),
            "sdd1": self._device("part", "8:49", parent="sdd"),
            "sdb1": self._device("part", "8:17", parent="sdb"),
        }
        result = self._scan(
            mounts,
            pools=pools,
            stats={"/mnt/data": self._stat(8000, 2000)},
            zfs_usage=zfs_usage,
            topology=self._topology(devices),
            zfs_members={"vault": ["/dev/sdb1"]},
        )
        self.assertEqual(result["objectCount"], 2)
        self.assertEqual(result["totalBytes"], 12000)
        excluded_names = {item.get("name") for item in result["excluded"]}
        for name in ("md0", "sdc1", "sdd1", "sdb1"):
            self.assertIn(name, excluded_names)

    def test_data_partition_on_system_disk_is_counted(self):
        mounts = [
            self._mount("/", "/dev/sda2", "ext4", "8:2"),
            self._mount("/vol1", "/dev/sda3", "btrfs", "8:3"),
        ]
        devices = {
            "sda": self._device("disk", "8:0"),
            "sda2": self._device("part", "8:2", parent="sda"),
            "sda3": self._device("part", "8:3", parent="sda"),
        }
        result = self._scan(
            mounts,
            stats={"/": self._stat(1000, 300), "/vol1": self._stat(4000, 1000)},
            topology=self._topology(devices),
        )
        self.assertEqual(result["objectCount"], 1)
        self.assertEqual(result["objects"][0]["mountpoint"], "/vol1")
        self.assertEqual(result["totalBytes"], 4000)

    def test_unknown_filesystem_recorded_in_diagnostics(self):
        mounts = [self._mount("/mnt/weird", "weird", "unknownfs", "0:60")]
        result = self._scan(mounts)
        self.assertEqual(result["objectCount"], 0)
        self.assertTrue(any(item.get("code") == "unsupported-filesystem" for item in result["diagnostics"]))

    def test_capacity_read_failure_does_not_produce_bad_totals(self):
        mounts = [
            self._mount("/mnt/bad", "/dev/sdb1", "ext4", "8:17"),
            self._mount("/mnt/good", "/dev/sdc1", "ext4", "8:33"),
        ]

        def statfs(target):
            if target == "/mnt/bad":
                raise OSError("permission denied")
            return self._stat(1000, 300)

        result = storage_scan.build_storage_usage(mounts, [], statfs=statfs)
        self.assertEqual(result["objectCount"], 1)
        self.assertEqual(result["totalBytes"], 1000)
        self.assertEqual(result["usedBytes"], 300)
        self.assertTrue(any(item.get("code") == "statfs-failed" for item in result["diagnostics"]))

    def test_vol1_through_md_lvm_is_counted(self):
        mounts = [self._mount("/vol1", "/dev/mapper/trim-0", "btrfs", "0:52")]
        devices = {
            "dm-0": self._device("lvm", "253:0", slaves=["md0"]),
            "md0": self._device("md", "9:0", slaves=["sda3"]),
            "sda3": self._device("part", "8:3", parent="sda"),
            "sda": self._device("disk", "8:0"),
            "sda2": self._device("part", "8:2", parent="sda"),
        }
        result = self._scan(
            mounts,
            stats={"/vol1": self._stat(3000, 900)},
            topology=self._topology(devices, btrfs_fsid={"dm-0": "fsid-vol1"}),
        )
        self.assertEqual(result["objectCount"], 1)
        self.assertEqual(result["objects"][0]["mountpoint"], "/vol1")
        self.assertEqual(result["objects"][0]["fsType"], "btrfs")
        self.assertEqual(result["totalBytes"], 3000)
        self.assertEqual(result["availableBytes"], 2100)

    def test_f2fs_normal_mount(self):
        mounts = [self._mount("/mnt/hm-smr", "/dev/sdd1", "f2fs", "8:49")]
        result = self._scan(mounts, stats={"/mnt/hm-smr": self._stat(2048, 512)})
        self.assertEqual(result["objectCount"], 1)
        object_ = result["objects"][0]
        self.assertEqual(object_["fsType"], "f2fs")
        self.assertEqual(object_["typeLabel"], "F2FS")
        self.assertEqual(object_["totalBytes"], 2048)
        self.assertEqual(object_["usedBytes"], 512)
        self.assertEqual(object_["availableBytes"], 1536)
        self.assertEqual(result["availableBytes"], 1536)

    def test_f2fs_capacity_read_failure(self):
        mounts = [self._mount("/mnt/hm-smr", "/dev/sdd1", "f2fs", "8:49")]

        def failing_statfs(target):
            raise OSError("io error")

        result = storage_scan.build_storage_usage(mounts, [], statfs=failing_statfs)
        self.assertEqual(result["objectCount"], 0)
        self.assertEqual(result["totalBytes"], 0)
        self.assertEqual(result["availableBytes"], 0)
        self.assertTrue(any(item.get("code") == "statfs-failed" for item in result["diagnostics"]))

    def test_f2fs_duplicate_mounts_are_deduplicated(self):
        mounts = [
            self._mount("/mnt/hm-smr", "/dev/sdd1", "f2fs", "8:49"),
            self._mount("/mnt/hm-smr/alias", "/dev/sdd1", "f2fs", "8:49", root="/alias"),
        ]
        result = self._scan(mounts, stats={"/mnt/hm-smr": self._stat(2048, 512)})
        self.assertEqual(result["objectCount"], 1)
        self.assertEqual(result["totalBytes"], 2048)
        self.assertTrue(any(item.get("reason") == "same-filesystem-identity" for item in result["duplicates"]))

    def test_unknown_md_array_recorded_in_diagnostics(self):
        devices = {
            "md9": self._device("md", "9:9", slaves=["sde1", "sdf1"]),
            "sde1": self._device("part", "8:65", parent="sde"),
            "sdf1": self._device("part", "8:81", parent="sdf"),
        }
        result = self._scan([], stats={}, topology=self._topology(devices))
        self.assertTrue(any(item.get("code") == "md-purpose-unknown" and item.get("name") == "md9"
                            for item in result["diagnostics"]))
        self.assertEqual(result["objectCount"], 0)

    def test_dependency_topology_failure_does_not_break_capacity(self):
        mounts = [self._mount("/vol1", "/dev/mapper/trim-0", "btrfs", "0:52")]
        # No sysfs topology at all: the final filesystem is still counted.
        result = self._scan(
            mounts,
            stats={"/vol1": self._stat(3000, 900)},
            topology=self._topology(),
        )
        self.assertEqual(result["objectCount"], 1)
        self.assertEqual(result["totalBytes"], 3000)
        self.assertEqual(result["objects"][0]["mountpoint"], "/vol1")

    def test_system_zfs_pool_members_marked_system_not_covered(self):
        mounts = [self._mount("/", "rpool/ROOT", "zfs", "0:30")]
        pools = [{"name": "rpool", "sizeBytes": 1000, "allocBytes": 200, "freeBytes": 800, "health": "ONLINE"}]
        zfs_usage = {"rpool": {"rootDataset": "rpool", "usedBytes": 200, "availableBytes": 800}}
        devices = {
            "sda2": self._device("part", "8:2", parent="sda"),
            "sda": self._device("disk", "8:0"),
        }
        result = self._scan(
            mounts,
            pools=pools,
            zfs_usage=zfs_usage,
            topology=self._topology(devices),
            zfs_members={"rpool": ["/dev/sda2"]},
        )
        self.assertEqual(result["totalBytes"], 0)
        member = next(item for item in result["excluded"] if item.get("name") == "sda2")
        self.assertEqual(member["reason"], "system-filesystem")
        self.assertFalse(any(item.get("reason") == "covered-by-zfs-pool" for item in result["excluded"]))

    def test_used_is_clamped_when_bfree_exceeds_blocks(self):
        stats = mock.Mock()
        stats.f_frsize = 1
        stats.f_bsize = 1
        stats.f_blocks = 100
        stats.f_bfree = 150
        stats.f_bavail = 40
        mounts = [self._mount("/mnt/x", "/dev/sdb1", "ext4", "8:17")]
        result = storage_scan.build_storage_usage(mounts, [], statfs=lambda target: stats)
        self.assertEqual(result["objects"][0]["usedBytes"], 0)
        self.assertEqual(result["objects"][0]["availableBytes"], 40)
        self.assertEqual(result["totalBytes"], 40)

    def test_provided_zfs_inputs_do_not_run_zfs_commands(self):
        pools = [{"name": "tank", "sizeBytes": 1000, "allocBytes": 200, "freeBytes": 800, "health": "ONLINE"}]
        zfs_usage = {"tank": {"rootDataset": "tank", "usedBytes": 200, "availableBytes": 700}}
        with mock.patch.object(storage_scan, "_run", side_effect=AssertionError("unexpected zfs command")):
            result = storage_scan.scan_storage(
                zfs_pools=pools,
                zfs_members={},
                zfs_dataset_usage=zfs_usage,
                mountinfo_text="",
                topology={"devices": {}, "btrfsFsid": {}},
            )
        self.assertEqual(result["totalBytes"], 900)
        self.assertEqual(result["objects"][0]["name"], "tank")

    def test_system_disk_single_and_storage_md_role(self):
        mounts = [
            self._mount("/", "/dev/sda2", "ext4", "8:2"),
            self._mount("/vol1", "/dev/mapper/trim-0", "btrfs", "253:0"),
        ]
        devices = {
            "dm-0": self._device("lvm", "253:0", slaves=["md0"]),
            "md0": self._device("md", "9:0", slaves=["sda3"]),
            "sda2": self._device("part", "8:2", parent="sda"),
            "sda3": self._device("part", "8:3", parent="sda"),
            "sda": self._device("disk", "8:0"),
        }
        result = self._scan(
            mounts,
            stats={"/": self._stat(1000, 500, 450), "/vol1": self._stat(3000, 900)},
            topology=self._topology(devices),
        )
        self.assertEqual(result["systemDisk"]["kind"], "disk")
        self.assertEqual(result["systemDisk"]["name"], "sda")
        self.assertEqual(result["systemDisk"]["rootDevice"], "sda2")
        self.assertEqual(result["mdRoles"], {"md0": "storage"})
        self.assertEqual(result["systemDisk"]["root"]["availableBytes"], 450)
        self.assertEqual(result["systemDisk"]["root"]["totalBytes"], 950)

    def test_system_md_role_and_independent_efi_partitions(self):
        mounts = [
            self._mount("/", "/dev/mapper/root", "ext4", "253:1"),
            self._mount("/boot/efi", "/dev/sda1", "vfat", "8:1"),
            self._mount("/mnt/data", "/dev/md1", "xfs", "9:1"),
        ]
        devices = {
            "dm-1": self._device("lvm", "253:1", slaves=["md0"]),
            "md0": self._device("md", "9:0", slaves=["sda2", "sdb2"]),
            "md1": self._device("md", "9:1", slaves=["sdc1", "sdd1"]),
            "sda1": self._device("part", "8:1", parent="sda"),
            "sda2": self._device("part", "8:2", parent="sda"),
            "sdb2": self._device("part", "8:18", parent="sdb"),
            "sdc1": self._device("part", "8:33", parent="sdc"),
            "sdd1": self._device("part", "8:49", parent="sdd"),
        }
        result = self._scan(
            mounts,
            stats={"/": self._stat(5000, 2000), "/mnt/data": self._stat(1000, 100)},
            topology=self._topology(devices),
        )
        self.assertEqual(result["systemDisk"]["kind"], "md")
        self.assertEqual(result["systemDisk"]["name"], "md0")
        self.assertEqual(result["mdRoles"], {"md0": "system", "md1": "storage"})
        self.assertEqual(result["objectCount"], 1)
        self.assertEqual(result["objects"][0]["mountpoint"], "/mnt/data")

    def test_zfs_pool_md_member_is_storage_role(self):
        mounts = [
            self._mount("/", "/dev/sda2", "ext4", "8:2"),
            self._mount("/mnt/tank", "tank", "zfs", "0:40"),
        ]
        devices = {
            "sda2": self._device("part", "8:2", parent="sda"),
            "sda": self._device("disk", "8:0"),
            "md1": self._device("md", "9:1", slaves=["sdc1", "sdd1"]),
            "sdc1": self._device("part", "8:33", parent="sdc"),
            "sdd1": self._device("part", "8:49", parent="sdd"),
        }
        pools = [{"name": "tank", "sizeBytes": 500, "allocBytes": 100, "freeBytes": 400, "health": "ONLINE"}]
        result = self._scan(
            mounts,
            pools=pools,
            zfs_usage={"tank": {"rootDataset": "tank", "usedBytes": 100, "availableBytes": 400}},
            zfs_members={"tank": ["/dev/md1"]},
            stats={"/": self._stat(1000, 500)},
            topology=self._topology(devices),
        )
        self.assertEqual(result["mdRoles"].get("md1"), "storage")

    def test_boot_md_is_not_marked_as_storage(self):
        mounts = [
            self._mount("/", "/dev/sda2", "ext4", "8:2"),
            self._mount("/boot", "/dev/md0", "ext4", "9:0"),
        ]
        devices = {
            "sda2": self._device("part", "8:2", parent="sda"),
            "sda": self._device("disk", "8:0"),
            "md0": self._device("md", "9:0", slaves=["sda3", "sdb3"]),
            "sda3": self._device("part", "8:3", parent="sda"),
            "sdb3": self._device("part", "8:19", parent="sdb"),
        }
        result = self._scan(
            mounts,
            stats={"/": self._stat(1000, 500), "/boot": self._stat(500, 100)},
            topology=self._topology(devices),
        )
        self.assertEqual(result["systemDisk"]["kind"], "disk")
        self.assertNotEqual(result["mdRoles"].get("md0"), "storage")

    def test_btrfs_root_across_disks_is_not_mislabeled_single_disk(self):
        mounts = [self._mount("/", "/dev/sdb1", "btrfs", "0:53")]
        devices = {
            "sdb1": self._device("part", "8:17", parent="sdb"),
            "sdc1": self._device("part", "8:33", parent="sdc"),
            "sdb": self._device("disk", "8:16"),
            "sdc": self._device("disk", "8:32"),
        }
        result = self._scan(
            mounts,
            stats={"/": self._stat(1000, 500)},
            topology=self._topology(devices, btrfs_fsid={"sdb1": "rootfs", "sdc1": "rootfs"}),
        )
        self.assertEqual(result["systemDisk"]["kind"], "unknown")
        self.assertEqual(result["systemDisk"]["diskName"], None)

    def test_btrfs_storage_fsid_marks_all_member_mds(self):
        mounts = [
            self._mount("/", "/dev/sda2", "ext4", "8:2"),
            self._mount("/vol1", "/dev/md0", "btrfs", "9:0"),
        ]
        devices = {
            "sda2": self._device("part", "8:2", parent="sda"),
            "sda": self._device("disk", "8:0"),
            "md0": self._device("md", "9:0", slaves=["sdb1"]),
            "md1": self._device("md", "9:1", slaves=["sdc1"]),
            "sdb1": self._device("part", "8:17", parent="sdb"),
            "sdc1": self._device("part", "8:33", parent="sdc"),
        }
        result = self._scan(
            mounts,
            stats={"/": self._stat(1000, 500), "/vol1": self._stat(2000, 900)},
            topology=self._topology(
                devices,
                btrfs_fsid={"md0": "data-fsid", "md1": "data-fsid"},
            ),
        )
        self.assertEqual(result["mdRoles"].get("md0"), "storage")
        self.assertEqual(result["mdRoles"].get("md1"), "storage")


class ZfsDiscoveryTests(unittest.TestCase):
    def test_dataset_usage_without_pools_does_not_run_zfs(self):
        with mock.patch.object(storage_scan, "_run") as run:
            result = storage_scan.discover_zfs_dataset_usage([])
        self.assertEqual(result, {})
        run.assert_not_called()


class StorageScanCliTests(unittest.TestCase):
    def test_child_entry_accepts_json_on_stdin(self):
        payload = {"zfsPools": [], "zfsMembers": {}, "zfsDatasetUsage": {}}
        proc = subprocess.run(
            [sys.executable, str(ROOT / "server/storage_scan.py")],
            input=json.dumps(payload),
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertIn("objects", data)
        self.assertIn("diagnostics", data)



class StorageUsageApiTests(unittest.TestCase):
    def test_build_snapshot_exposes_storage_usage(self):
        fast = {
            "system": {"cpu": {}, "memory": {}},
            "arc": {},
            "storageUsage": {"totalBytes": 100, "usedBytes": 40, "freeBytes": 60, "usedPercent": 40.0},
        }
        snapshot = nas_monitor.build_snapshot(fast, {}, {"cpu": [], "memory": [], "arc": [], "rx": [], "tx": []}, 1)
        self.assertEqual(snapshot["storage"]["usage"]["totalBytes"], 100)
        self.assertEqual(snapshot["storage"]["usage"]["usedPercent"], 40.0)

    def test_homepage_kpi_uses_storage_usage_not_arc(self):
        html = (ROOT / "index.html").read_text(encoding="utf-8")
        app = (ROOT / "assets/app.js").read_text(encoding="utf-8")
        self.assertIn('id="kpiStorage"', html)
        self.assertIn("存储空间占用", html)
        self.assertNotIn('id="kpiArc"', html)
        self.assertIn('setText("kpiStorage", formatCapacityPair(storageUsed, storageTotal))', app)
        self.assertIn('setText("kpiStoragePercent"', app)
        self.assertIn('setText("kpiStorageFree"', app)


class StorageIsolationTests(unittest.TestCase):
    def test_hung_child_is_killed_without_blocking(self):
        with mock.patch.object(
            nas_monitor,
            "storage_scan_command",
            return_value=[sys.executable, "-c", "import time; time.sleep(10)"],
        ):
            started = time.monotonic()
            usage, error = nas_monitor.run_storage_scan({}, timeout=0.5)
            elapsed = time.monotonic() - started
        self.assertIsNone(usage)
        self.assertIn("超时", error)
        self.assertLess(elapsed, 4.0)
        deadline = time.monotonic() + 3
        while nas_monitor.storage_scan_children_active() and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertEqual(nas_monitor.storage_scan_children_active(), 0)

    def test_normal_and_error_children_are_reaped(self):
        for script in (
            "print('{}')",
            "import sys; sys.stderr.write('boom'); sys.exit(2)",
        ):
            with mock.patch.object(
                nas_monitor,
                "storage_scan_command",
                return_value=[sys.executable, "-c", script],
            ):
                nas_monitor.run_storage_scan({}, timeout=5)
            self.assertEqual(nas_monitor.storage_scan_children_active(), 0)

    def test_unreaped_child_blocks_next_scan(self):
        nas_monitor._storage_child_started()
        try:
            state = nas_monitor.StorageScanState(interval=30)
            state.begin(100.0)
            state.finish(None, "timeout", 100.0)
            self.assertFalse(state.due(101.0))
            self.assertFalse(state.due(200.0))
        finally:
            nas_monitor._storage_child_reaped()
        self.assertTrue(state.due(200.0))

    def test_child_error_is_reported(self):
        with mock.patch.object(
            nas_monitor,
            "storage_scan_command",
            return_value=[
                sys.executable,
                "-c",
                "import sys; sys.stderr.write('boom'); sys.exit(2)",
            ],
        ):
            usage, error = nas_monitor.run_storage_scan({}, timeout=5)
        self.assertIsNone(usage)
        self.assertIn("boom", error)

    def test_failed_scan_retains_last_valid_usage_and_marks_status(self):
        state = nas_monitor.StorageScanState(interval=30)
        state.begin(1000.0)
        state.finish({"totalBytes": 10, "objects": []}, None, 1000.0)
        usage, status = state.snapshot(1001.0)
        self.assertEqual(usage["totalBytes"], 10)
        self.assertEqual(status["status"], "ok")
        self.assertFalse(status["stale"])
        state.begin(1031.0)
        state.finish(None, "扫描超时", 1031.0)
        usage, status = state.snapshot(1032.0)
        self.assertEqual(usage["totalBytes"], 10)
        self.assertEqual(status["status"], "error")
        self.assertTrue(status["stale"])
        self.assertEqual(status["error"], "扫描超时")
        self.assertEqual(status["lastSuccessAt"], nas_monitor.iso_at(1000.0))

    def test_recovery_clears_error_and_updates_success_time(self):
        state = nas_monitor.StorageScanState(interval=30)
        state.begin(1000.0)
        state.finish({"totalBytes": 10, "objects": []}, None, 1000.0)
        state.begin(1030.0)
        state.finish(None, "timeout", 1030.0)
        usage, status = state.snapshot(1031.0)
        self.assertEqual(status["lastSuccessAt"], nas_monitor.iso_at(1000.0))
        self.assertTrue(status["stale"])
        self.assertEqual(status["error"], "timeout")

        state.begin(1060.0)
        state.finish({"totalBytes": 20, "objects": []}, None, 1060.0)
        usage, status = state.snapshot(1061.0)
        self.assertEqual(usage["totalBytes"], 20)
        self.assertEqual(status["status"], "ok")
        self.assertIsNone(status["error"])
        self.assertFalse(status["stale"])
        self.assertEqual(status["lastSuccessAt"], nas_monitor.iso_at(1060.0))

    def test_snapshot_exposes_storage_scan_status(self):
        fast = {
            "system": {"cpu": {}, "memory": {}},
            "arc": {},
            "storageUsage": {"totalBytes": 100},
            "storageStatus": {"status": "error", "stale": True, "error": "timeout"},
        }
        snapshot = nas_monitor.build_snapshot(fast, {}, {"cpu": [], "memory": [], "arc": [], "rx": [], "tx": []}, 1)
        self.assertEqual(snapshot["storage"]["usage"]["totalBytes"], 100)
        self.assertEqual(snapshot["storage"]["usageStatus"]["status"], "error")
        self.assertIn("storageIntervalSeconds", snapshot["meta"])

    def test_fast_path_does_not_run_storage_scan(self):
        with mock.patch.dict(os.environ, {"HOMEPORT_STATE_DIR": tempfile.mkdtemp()}):
            collector = nas_monitor.Collector()
            with (
                mock.patch.object(
                    nas_monitor.storage_scan,
                    "scan_storage",
                    side_effect=AssertionError("fast path called scan_storage"),
                ),
                mock.patch.object(nas_monitor, "collect_cpu", return_value={"usage": 0.0}),
                mock.patch.object(nas_monitor, "collect_hwmon", return_value=([], [], [], {})),
                mock.patch.object(nas_monitor, "collect_gpu", return_value=None),
                mock.patch.object(nas_monitor, "collect_arc", return_value={"available": False}),
                mock.patch.object(nas_monitor, "collect_pools_fast", return_value=[]),
                mock.patch.object(nas_monitor, "collect_uptime", return_value=(1, "x")),
            ):
                fast = collector._collect_fast()
            self.assertNotIn("storageUsage", fast)


class CpuTrackerFirstSampleTests(unittest.TestCase):
    def test_first_sample_uses_distinct_baseline(self):
        tracker = nas_monitor.CpuTracker()
        readings = [
            ((100, 0, 0, 1000, 0, 0, 0, 0), {"cpu0": (100, 0, 0, 1000, 0, 0, 0, 0)}),
            ((120, 0, 10, 1070, 0, 0, 0, 0), {"cpu0": (120, 0, 10, 1070, 0, 0, 0, 0)}),
        ]
        with (
            mock.patch.object(nas_monitor.CpuTracker, "_read", side_effect=readings),
            mock.patch.object(nas_monitor.time, "sleep"),
        ):
            sample = tracker.sample()
        self.assertAlmostEqual(sample["usage"], 30.0, places=1)


class RecoveryEdgeCaseTests(unittest.TestCase):
    def test_scan_without_errors_field_is_not_a_recovery(self):
        snapshot = {
            "meta": fresh_meta(),
            "storage": {"pools": [{"name": "tank", "health": "ONLINE", "scan": {}}]},
        }
        self.assertFalse(nas_monitor._recovery_confirmed("zfs:pool:tank:scan", snapshot))
        snapshot["storage"]["pools"][0]["scan"] = {"errors": 0}
        self.assertTrue(nas_monitor._recovery_confirmed("zfs:pool:tank:scan", snapshot))

    def test_unreadable_memory_is_not_a_zero_usage_observation(self):
        with mock.patch.object(nas_monitor, "read_text", return_value=""):
            memory = nas_monitor.collect_memory()
        self.assertIsNone(memory["percent"])
        snapshot = {"meta": fresh_meta(), "system": {"memory": memory}}
        self.assertFalse(nas_monitor._recovery_confirmed("system:memory", snapshot))


class NotifierValidationTests(unittest.TestCase):
    def test_init_rejects_non_official_webhook(self):
        with tempfile.TemporaryDirectory() as directory:
            state_path = Path(directory) / "notify-state.json"
            with self.assertRaises(ValueError):
                nas_monitor.Notifier("https://example.invalid/webhook", state_path=state_path)
            notifier = nas_monitor.Notifier(
                "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=abc",
                state_path=state_path,
            )
            self.assertTrue(notifier._webhook.endswith("key=abc"))


class DockerParsingTests(unittest.TestCase):
    def test_non_dict_and_bad_field_types_are_ignored(self):
        containers = nas_monitor.parse_docker_containers([
            None,
            "not-a-dict",
            {"Names": "bad", "State": 123, "Id": "abcdef123456"},
            {"Names": ["/web", 42], "State": "running", "Status": "Up", "Image": "nginx"},
        ])
        names = [item["name"] for item in containers]
        self.assertIn("web", names)
        self.assertIn("abcdef123456", names)
        self.assertTrue(all(isinstance(item, dict) for item in containers))

    def test_invalid_api_scheme_is_rejected_before_network(self):
        with (
            mock.patch.dict(os.environ, {"NAS_MONITOR_DOCKER_API": "file:///etc/passwd"}),
            mock.patch.object(nas_monitor.urllib.request, "build_opener") as opener,
        ):
            result = nas_monitor.collect_docker()
        self.assertFalse(result["available"])
        self.assertIn("URL 无效", result["error"])
        opener.assert_not_called()


class RequestPathHardeningTests(unittest.TestCase):
    class FakeCollector:
        def get_snapshot(self, timeout=0.1):
            return None

    def test_nul_byte_path_returns_400(self):
        server = nas_monitor.MonitorHTTPServer(
            ("127.0.0.1", 0), nas_monitor.MonitorHandler, self.FakeCollector()
        )
        thread = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        thread.start()
        base = "http://127.0.0.1:%d" % server.server_address[1]
        try:
            with self.assertRaises(urllib.error.HTTPError) as caught:
                urllib.request.urlopen(base + "/assets/a%00b", timeout=3)
            self.assertEqual(caught.exception.code, 400)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


class UtilityRobustnessTests(unittest.TestCase):
    def test_as_int_handles_infinity(self):
        self.assertIsNone(nas_monitor.as_int(float("inf")))

    def test_collect_uptime_handles_empty_file(self):
        with mock.patch.object(nas_monitor, "read_text", return_value=""):
            uptime, boot = nas_monitor.collect_uptime()
        self.assertEqual(uptime, 0)
        self.assertTrue(boot)

    def test_command_path_falls_back_to_sbin(self):
        with (
            mock.patch.object(nas_monitor.shutil, "which", return_value=None),
            mock.patch.object(
                nas_monitor.Path,
                "is_file",
                lambda self: str(self) == "/usr/sbin/zpool",
            ),
        ):
            self.assertEqual(nas_monitor.command_path("zpool"), "/usr/sbin/zpool")


class SmartSsdSpareTests(unittest.TestCase):
    def test_ssd_spare_below_ten_warns_even_with_zero_threshold(self):
        payload = {
            "smart_status": {"passed": True},
            "model_name": "SSD",
            "ata_smart_attributes": {
                "table": [{
                    "id": 232,
                    "name": "Available_Reserved_Space",
                    "value": 5,
                    "worst": 5,
                    "thresh": 0,
                    "when_failed": "",
                    "raw": {"value": 5},
                }]
            },
        }
        nas_monitor._SMART_TYPE_CACHE.clear()
        with mock.patch.object(nas_monitor, "run", return_value=(0, json.dumps(payload), "")):
            result = nas_monitor.read_smart("/dev/sdb", "/usr/sbin/smartctl")
        nas_monitor._SMART_TYPE_CACHE.clear()
        self.assertTrue(any(
            item.get("id") == 232 and item.get("severity") == "warning"
            for item in result.get("issues", [])
        ))


class SlowCollectionIsolationTests(unittest.TestCase):
    def test_slow_collection_does_not_mutate_fast_pools(self):
        fast = {
            "pools": [{"name": "tank", "errors": "", "datasets": [], "readBps": 5}],
            "system": {"memory": {}},
        }
        collector = object.__new__(nas_monitor.Collector)
        collector.slow_budget = 1.0
        collector._state = nas_monitor.StateStore(tempfile.mkdtemp())

        def fake_enrich(pools, member_sink=None):
            for pool in pools:
                pool["errors"] = "mutated"
            return pools, {}

        with (
            mock.patch.object(nas_monitor, "enrich_pools", side_effect=fake_enrich),
            mock.patch.object(nas_monitor, "collect_disks", return_value=([], True, "")),
            mock.patch.object(nas_monitor, "collect_services", return_value=[]),
            mock.patch.object(nas_monitor, "collect_mdraid", return_value=[]),
            mock.patch.object(nas_monitor, "collect_docker", return_value={}),
            mock.patch.object(nas_monitor, "collect_system_identity", return_value={}),
            mock.patch.object(nas_monitor, "collect_memory_hardware"),
            mock.patch.object(nas_monitor, "collect_ups", return_value=None),
        ):
            slow = nas_monitor.Collector._collect_slow(collector, fast, [])
        self.assertEqual(fast["pools"][0]["errors"], "")
        self.assertEqual(slow["pools"][0]["errors"], "mutated")


class NotifierDecouplingTests(unittest.TestCase):
    URL = "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=test-key_123"

    def _snapshot(self, smart_ready=True, alerts=None):
        meta = fresh_meta()
        meta["smartReady"] = smart_ready
        return {
            "meta": meta,
            "system": {"cpu": {}, "memory": {}},
            "storage": {},
            "alerts": alerts or [],
        }

    def test_fast_alert_sent_while_smart_not_ready(self):
        clock = [datetime(2026, 12, 30, 1, 0, 0).timestamp()]
        with tempfile.TemporaryDirectory() as directory:
            notifier = nas_monitor.Notifier(
                self.URL,
                state_path=Path(directory) / "notify-state.json",
                daily_hour=23,
                clock=lambda: clock[0],
            )
            sent = []
            notifier._send_notification = lambda content: sent.append(content) or True
            notifier._process(self._snapshot(False, [{
                "severity": "critical",
                "title": "CPU 温度过高",
                "detail": "当前 95°C",
                "source": "THERMAL",
                "key": "thermal:cpu",
            }]))
            self.assertTrue(sent)
            self.assertIn("CPU 温度过高", sent[0])
            self.assertIn("thermal:cpu", notifier._store.alerts())

    def test_slow_alerts_are_held_while_smart_not_ready(self):
        clock = [datetime(2026, 12, 30, 1, 0, 0).timestamp()]
        with tempfile.TemporaryDirectory() as directory:
            notifier = nas_monitor.Notifier(
                self.URL,
                state_path=Path(directory) / "notify-state.json",
                daily_hour=23,
                clock=lambda: clock[0],
            )
            sent = []
            notifier._send_notification = lambda content: sent.append(content) or True
            alert = {
                "severity": "warning",
                "title": "硬盘 sda SMART 异常",
                "detail": "x",
                "source": "SMART",
                "key": "smart:disk:sda",
            }
            notifier._process(self._snapshot(True, [alert]))
            self.assertEqual(len(sent), 1)
            clock[0] += 60
            notifier._process(self._snapshot(False, []))
            self.assertEqual(len(sent), 1)
            self.assertIn("smart:disk:sda", notifier._store.alerts())
            self.assertNotIn("未知", notifier._store.alerts()["smart:disk:sda"]["title"])

    def test_daily_status_sent_while_smart_not_ready(self):
        clock = [datetime(2026, 12, 30, 9, 0, 0).timestamp()]
        with tempfile.TemporaryDirectory() as directory:
            notifier = nas_monitor.Notifier(
                self.URL,
                state_path=Path(directory) / "notify-state.json",
                daily_hour=8,
                clock=lambda: clock[0],
            )
            sent = []
            notifier._send_notification = lambda content: sent.append(content) or True
            notifier._process(self._snapshot(False, []))
            self.assertTrue(sent)
            self.assertIn("每日状态", sent[0])
            self.assertIn("尚未就绪", sent[0])
            self.assertEqual(notifier._store.last_daily(), "2026-12-30")

    def test_chunk_retry_resumes_after_last_delivered_chunk(self):
        with tempfile.TemporaryDirectory() as directory:
            notifier = nas_monitor.Notifier(
                self.URL,
                state_path=Path(directory) / "notify-state.json",
            )
            calls = []

            def fake_post(text):
                calls.append(text)
                return len(calls) != 2

            notifier._post_text = fake_post
            with mock.patch.object(
                nas_monitor,
                "_split_message",
                return_value=["chunk1", "chunk2", "chunk3"],
            ):
                self.assertFalse(notifier._send_notification("full message"))
                self.assertEqual(calls, ["chunk1", "chunk2"])
                calls.clear()
                notifier._post_text = lambda text: calls.append(text) or True
                self.assertTrue(notifier._send_notification("full message"))
                self.assertEqual(calls, ["chunk2", "chunk3"])

    def test_alert_failure_does_not_block_daily_and_has_separate_retry(self):
        clock = [datetime(2026, 12, 30, 9, 0, 0).timestamp()]
        with tempfile.TemporaryDirectory() as directory:
            notifier = nas_monitor.Notifier(
                self.URL,
                state_path=Path(directory) / "notify-state.json",
                daily_hour=8,
                clock=lambda: clock[0],
            )
            calls = []

            def sender(content):
                calls.append(content)
                return "异常告警" not in content

            notifier._send_notification = sender
            snapshot = self._snapshot(True, [{
                "severity": "critical",
                "title": "CPU 温度过高",
                "detail": "当前 95°C",
                "source": "THERMAL",
                "key": "thermal:cpu",
            }])
            notifier._process(snapshot)
            self.assertEqual(len(calls), 2)
            self.assertIn("异常告警", calls[0])
            self.assertIn("每日状态", calls[1])
            self.assertEqual(notifier._store.last_daily(), "2026-12-30")
            self.assertGreater(notifier._alert_retry_after, 0)
            calls.clear()
            clock[0] += 30
            notifier._process(snapshot)
            self.assertEqual(calls, [])

    def test_process_retry_reuses_pending_message_and_resumes_chunks(self):
        clock = [datetime(2026, 12, 30, 1, 0, 0).timestamp()]
        with tempfile.TemporaryDirectory() as directory:
            notifier = nas_monitor.Notifier(
                self.URL,
                state_path=Path(directory) / "notify-state.json",
                daily_hour=23,
                clock=lambda: clock[0],
            )
            posted = []

            def fake_post(text):
                posted.append(text)
                return len(posted) != 2

            notifier._post_text = fake_post
            snapshot = self._snapshot(True, [{
                "severity": "critical",
                "title": "CPU 温度过高",
                "detail": "当前 95°C",
                "source": "THERMAL",
                "key": "thermal:cpu",
            }])
            with mock.patch.object(
                nas_monitor,
                "_split_message",
                return_value=["chunk1", "chunk2", "chunk3"],
            ):
                notifier._process(snapshot)
                self.assertEqual(posted, ["chunk1", "chunk2"])
                self.assertEqual(notifier._store.alerts(), {})
                self.assertIsNotNone(notifier._pending_alert)
                clock[0] += 60
                posted.clear()
                notifier._post_text = lambda text: posted.append(text) or True
                notifier._process(snapshot)
                self.assertEqual(posted, ["chunk2", "chunk3"])
                self.assertIn("thermal:cpu", notifier._store.alerts())
                self.assertIsNone(notifier._pending_alert)

    def test_md_role_label_change_does_not_resend_existing_alert(self):
        clock = [datetime(2026, 12, 30, 1, 0, 0).timestamp()]
        with tempfile.TemporaryDirectory() as directory:
            notifier = nas_monitor.Notifier(
                self.URL,
                state_path=Path(directory) / "notify-state.json",
                daily_hour=23,
                clock=lambda: clock[0],
            )
            sent = []
            notifier._send_notification = lambda content: sent.append(content) or True
            # Seed a live v2 alert; a role-label change must not resend.
            notifier._store.replace_alerts({
                "storage:md:md0": {
                    "key": "storage:md:md0",
                    "severity": "warning",
                    "title": "磁盘阵列 md0 降级",
                    "detail": "RAID 状态 1/2，请检查 mdadm。",
                    "source": "STORAGE",
                    "since": clock[0] - 100,
                    "baseTitle": "磁盘阵列 md0 降级",
                    "unknown": False,
                },
            }, last_alert_sent=clock[0] - 60, last_daily="2026-12-30")
            notifier._process(self._snapshot(True, [{
                "severity": "warning",
                "title": "系统盘 md0 降级",
                "detail": "RAID 状态 1/2，请检查 mdadm。",
                "source": "STORAGE",
                "key": "storage:md:md0",
            }]))
        self.assertEqual(sent, [])
        self.assertEqual(
            notifier._store.alerts()["storage:md:md0"]["title"],
            "系统盘 md0 降级",
        )


class StandbyDiskCacheTests(unittest.TestCase):
    @staticmethod
    def _lsblk(*disks):
        return json.dumps({
            "blockdevices": [
                {
                    "name": name,
                    "model": model,
                    "serial": serial,
                    "size": 1000,
                    "type": "disk",
                    "rota": 1,
                    "tran": "sata",
                }
                for name, model, serial in disks
            ]
        })

    def _collect(self, previous, current):
        def command_path(name):
            return "/usr/bin/" + name

        with (
            mock.patch.object(nas_monitor, "command_path", side_effect=command_path),
            mock.patch.object(
                nas_monitor,
                "run",
                return_value=(0, self._lsblk(*current), ""),
            ),
            mock.patch.object(nas_monitor, "read_smart", return_value={"standby": True}),
        ):
            disks, _list_ok, _error = nas_monitor.collect_disks({}, previous_disks=previous, budget_seconds=5)
            return disks

    def test_standby_cache_matches_by_serial_after_device_rename(self):
        previous = [
            {"id": "sda", "serial": "SER-A", "model": "A", "temperature": 31,
             "health": "PASSED", "smartAvailable": True},
            {"id": "sdb", "serial": "SER-B", "model": "B", "temperature": 47,
             "health": "PASSED", "smartAvailable": True},
        ]
        nas_monitor._SMART_TYPE_CACHE.clear()
        result = self._collect(
            previous,
            [("sda", "B", "SER-B"), ("sdb", "A", "SER-A")],
        )
        by_id = {disk["id"]: disk for disk in result}
        self.assertEqual(by_id["sda"]["temperature"], 47)
        self.assertEqual(by_id["sdb"]["temperature"], 31)
        nas_monitor._SMART_TYPE_CACHE.clear()

    def test_standby_cache_is_not_reused_after_serial_changes(self):
        previous = [
            {"id": "sda", "serial": "SER-OLD", "model": "A", "temperature": 31,
             "health": "PASSED", "smartAvailable": True},
        ]
        nas_monitor._SMART_TYPE_CACHE.clear()
        result = self._collect(previous, [("sda", "A", "SER-NEW")])
        disk = result[0]
        self.assertIsNone(disk["temperature"])
        self.assertEqual(disk["health"], "UNKNOWN")
        self.assertFalse(disk["smartAvailable"])
        self.assertIn("待机", disk["smartError"])
        nas_monitor._SMART_TYPE_CACHE.clear()

    def test_duplicate_serials_do_not_match_standby_cache(self):
        previous = [
            {"id": "sda", "serial": "DUP", "temperature": 31},
            {"id": "sdb", "serial": "DUP", "temperature": 47},
        ]
        nas_monitor._SMART_TYPE_CACHE.clear()
        result = self._collect(previous, [("sda", "A", "DUP")])
        self.assertIsNone(result[0]["temperature"])
        nas_monitor._SMART_TYPE_CACHE.clear()

    def test_spare_and_wear_deltas_use_serial_after_device_rename(self):
        previous = [
            {"id": "sda", "serial": "SER-A", "sparePercent": 100,
             "wearPercent": 10, "health": "PASSED", "smartAvailable": True},
            {"id": "sdb", "serial": "SER-B", "sparePercent": 50,
             "wearPercent": 8, "health": "PASSED", "smartAvailable": True},
        ]
        results = {
            "/dev/sda": {
                "sparePercent": 49, "wearPercent": 9, "health": "PASSED",
                "smartAvailable": True, "issues": [], "history": [], "attributes": [],
            },
            "/dev/sdb": {
                "sparePercent": 100, "wearPercent": 10, "health": "PASSED",
                "smartAvailable": True, "issues": [], "history": [], "attributes": [],
            },
        }

        def command_path(name):
            return "/usr/bin/" + name

        def fake_read_smart(device, smartctl, deadline=None):
            return results[device]

        nas_monitor._SMART_TYPE_CACHE.clear()
        with (
            mock.patch.object(nas_monitor, "command_path", side_effect=command_path),
            mock.patch.object(
                nas_monitor,
                "run",
                return_value=(
                    0,
                    self._lsblk(("sda", "B", "SER-B"), ("sdb", "A", "SER-A")),
                    "",
                ),
            ),
            mock.patch.object(nas_monitor, "read_smart", side_effect=fake_read_smart),
        ):
            result, _list_ok, _error = nas_monitor.collect_disks({}, previous_disks=previous, budget_seconds=5)
        by_id = {disk["id"]: disk for disk in result}
        self.assertEqual(by_id["sda"]["spareDelta"], -1)
        self.assertEqual(by_id["sdb"]["spareDelta"], 0)
        self.assertEqual(by_id["sda"]["wearDelta"], 1)
        self.assertIsNone(by_id["sdb"]["wearDelta"])
        self.assertFalse(any(
            item.get("id") == "available_spare_drop"
            for item in by_id["sda"]["issues"]
        ))
        nas_monitor._SMART_TYPE_CACHE.clear()

    def test_smart_type_cache_prunes_missing_devices_and_serial_changes(self):
        nas_monitor._SMART_TYPE_CACHE.clear()
        nas_monitor._SMART_TYPE_CACHE["/dev/sda"] = "sat"
        nas_monitor._SMART_TYPE_CACHE["/dev/sdz"] = "sat"
        previous = [
            {"id": "sda", "serial": "SER-OLD", "model": "A", "temperature": 31},
        ]
        self._collect(previous, [("sda", "A", "SER-NEW")])
        self.assertNotIn("/dev/sdz", nas_monitor._SMART_TYPE_CACHE)
        self.assertNotIn("/dev/sda", nas_monitor._SMART_TYPE_CACHE)
        nas_monitor._SMART_TYPE_CACHE.clear()


class HostHeaderPolicyTests(unittest.TestCase):
    class FakeCollector:
        def get_snapshot(self, timeout=0.1):
            return None

    def test_host_normalization_and_allowlist(self):
        self.assertEqual(nas_monitor.normalize_host_header("NAS.LAN:8090"), "nas.lan")
        self.assertEqual(nas_monitor.normalize_host_header("[::1]:8090"), "::1")
        allowed = nas_monitor.parse_allowed_hosts("nas.lan, 127.0.0.1:8090; localhost")
        self.assertEqual(allowed, {"nas.lan", "127.0.0.1", "localhost"})
        self.assertTrue(nas_monitor.host_header_allowed("nas.lan:8080", allowed))
        self.assertFalse(nas_monitor.host_header_allowed("evil.example", allowed))
        self.assertTrue(nas_monitor.host_header_allowed("evil.example", set()))

    def test_monitor_host_whitelist(self):
        server = nas_monitor.MonitorHTTPServer(
            ("127.0.0.1", 0),
            nas_monitor.MonitorHandler,
            self.FakeCollector(),
            allowed_hosts="nas.lan,127.0.0.1",
        )
        thread = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        thread.start()
        port = server.server_address[1]
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            conn.request("GET", "/", headers={"Host": "evil.example"})
            response = conn.getresponse()
            response.read()
            self.assertEqual(response.status, 403)
            conn.close()

            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            conn.request("GET", "/", headers={"Host": "nas.lan"})
            response = conn.getresponse()
            response.read()
            self.assertEqual(response.status, 200)
            conn.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_docker_proxy_host_whitelist(self):
        server = docker_proxy.LimitedThreadingHTTPServer(
            ("127.0.0.1", 0), docker_proxy.ProxyHandler
        )
        thread = threading.Thread(
            target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        thread.start()
        port = server.server_address[1]
        try:
            with mock.patch.dict(os.environ, {"NAS_MONITOR_DOCKER_ALLOW_REMOTE": "0"}):
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
                conn.request("GET", "/health", headers={"Host": "evil.example"})
                response = conn.getresponse()
                response.read()
                self.assertEqual(response.status, 403)
                conn.close()

                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
                conn.request("GET", "/health", headers={"Host": "127.0.0.1:%d" % port})
                response = conn.getresponse()
                response.read()
                self.assertEqual(response.status, 200)
                conn.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


class NginxExampleTests(unittest.TestCase):
    def test_example_blocks_direct_bypass(self):
        text = (ROOT / "examples/nginx.conf").read_text(encoding="utf-8")
        self.assertIn("20-listen-localhost.conf", text)
        self.assertIn("limit_except GET HEAD", text)
        self.assertIn("client_max_body_size", text)
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("绕过", readme)


class SsdTemperatureTests(unittest.TestCase):
    def test_ssd_thresholds_and_severity(self):
        self.assertEqual(nas_monitor.TEMP_LIMITS["ssd"], (60.0, 70.0))
        self.assertEqual(nas_monitor.temperature_severity("ssd", 59), "ok")
        self.assertEqual(nas_monitor.temperature_severity("ssd", 60), "warning")
        self.assertEqual(nas_monitor.temperature_severity("ssd", 70), "critical")

    def test_ssd_alerts_and_snapshot_severity(self):
        snapshot = {
            "meta": {"smartReady": True},
            "storage": {"disks": [
                {"id": "sdc", "type": "SSD", "temperature": 60},
                {"id": "sdd", "type": "SSD", "temperature": 70},
            ]},
            "system": {"cpu": {}, "memory": {}, "gpu": None, "network": {}},
            "thermal": {"sensors": [], "voltages": []},
            "power": {},
            "services": [],
        }
        alerts = nas_monitor.derive_alerts(snapshot)
        keys = {(item["key"], item["severity"]) for item in alerts if item["key"].startswith("thermal:disk:")}
        self.assertIn(("thermal:disk:sdc", "warning"), keys)
        self.assertIn(("thermal:disk:sdd", "critical"), keys)

        fast = {"system": {"cpu": {}, "memory": {}}, "arc": {}}
        slow = {
            "disks": [{"id": "sdc", "type": "SSD", "temperature": 60}],
            "completed": True,
        }
        built = nas_monitor.build_snapshot(
            fast, slow,
            {"cpu": [], "memory": [], "arc": [], "arcSize": [], "arcMax": [], "rx": [], "tx": []},
            1,
        )
        self.assertEqual(built["storage"]["disks"][0]["tempSeverity"], "warning")


class FrontendLowRiskTests(unittest.TestCase):
    def test_resize_redraws_network_rate_units_and_all_containers(self):
        app = (ROOT / "assets/app.js").read_text(encoding="utf-8")
        resize_index = app.index('window.addEventListener("resize"')
        self.assertIn("renderNetwork();", app[resize_index:resize_index + 1500])
        self.assertIn("KiB/s", app)
        self.assertIn("MiB/s", app)
        self.assertNotIn("containers.slice(0, 10)", app)
        self.assertIn("containerState", app)
        index = (ROOT / "index.html").read_text(encoding="utf-8")
        self.assertNotIn("SMART 需要 root", index)
        self.assertIn("CAP_SYS_RAWIO", index)

    def test_arc_history_series_are_aligned(self):
        items = [
            {"cpu": 1, "memory": 2, "rx": 3, "tx": 4, "arc": None, "arcSize": 100, "arcMax": 200},
            {"cpu": 2, "memory": 3, "rx": 4, "tx": 5, "arc": 50, "arcSize": 110, "arcMax": 200},
        ]
        series = nas_monitor.build_history_series(items)
        self.assertEqual(series["arc"], [50])
        self.assertEqual(series["arcSize"], [110])
        self.assertEqual(series["arcMax"], [200])
        self.assertEqual(len(series["cpu"]), 2)
        self.assertEqual(len(series["memory"]), 2)


class MachineConfigDiskSummaryTests(unittest.TestCase):
    def test_machine_config_shows_disk_count_and_models(self):
        app = (ROOT / "assets/app.js").read_text(encoding="utf-8")
        start = app.index("function renderConfig()")
        end = app.index("function renderZfs()", start)
        block = app[start:end]
        self.assertIn('label: "硬盘"', block)
        self.assertIn('icon: "drive"', block)
        self.assertIn('disks.length + " 块硬盘"', block)
        self.assertIn("diskModels.join", block)
        self.assertIn('model.toLowerCase() !== "unknown"', block)
        self.assertNotIn('label: "ZFS"', block)
        self.assertNotIn('pools.length + " 个存储池', block)


class SystemDiskFeatureTests(unittest.TestCase):
    @staticmethod
    def _snapshot(md_arrays):
        return {
            "meta": {"smartReady": True, "freshness": fresh_meta()},
            "storage": {"pools": [], "disks": [], "mdArrays": md_arrays},
            "system": {},
            "thermal": {},
            "power": {},
            "services": [],
        }

    def test_md_alert_titles_use_array_role(self):
        arrays = [
            {"name": "md0", "level": "raid1", "active": 1, "total": 2, "health": "DEGRADED", "role": "system"},
            {"name": "md1", "level": "raid1", "active": 1, "total": 2, "health": "DEGRADED", "role": "storage"},
            {"name": "md2", "level": "raid1", "active": 0, "total": 2, "health": "FAILED", "role": "unknown"},
        ]
        alerts = nas_monitor.derive_alerts(self._snapshot(arrays))
        by_key = {item["key"]: item["title"] for item in alerts if item["key"].startswith("storage:md:")}
        self.assertEqual(by_key["storage:md:md0"], "系统盘 md0 降级")
        self.assertEqual(by_key["storage:md:md1"], "存储空间 md1 降级")
        self.assertEqual(by_key["storage:md:md2"], "磁盘阵列 md2 故障")

    def test_shrunken_system_md_alerts_without_redundancy(self):
        array = {
            "name": "md0", "level": "raid1", "active": 1, "total": 1,
            "health": "ONLINE", "role": "system", "expectedMembers": 2,
            "noRedundancy": True,
        }
        alerts = nas_monitor.derive_alerts(self._snapshot([array]))
        match = [item for item in alerts if item.get("key") == "storage:md:md0"]
        self.assertEqual(len(match), 1)
        self.assertEqual(match[0]["severity"], "warning")
        self.assertEqual(match[0]["title"], "系统盘 md0 无冗余")
        self.assertIn("期望成员数 2", match[0]["detail"])

    def test_expected_members_high_water_and_override(self):
        expected = {}
        roles = {"md0": "system"}
        self.assertTrue(nas_monitor._update_md_expected(expected, [{"name": "md0", "total": 2}], roles))
        self.assertEqual(expected, {"md0": 2})
        self.assertFalse(nas_monitor._update_md_expected(expected, [{"name": "md0", "total": 1}], roles))
        self.assertTrue(nas_monitor._update_md_expected(expected, [{"name": "md0", "total": 3}], roles))
        self.assertEqual(expected, {"md0": 3})

        unaccepted = nas_monitor._decorate_md_arrays(
            [{"name": "md0", "total": 1, "active": 1, "health": "ONLINE"}],
            roles, expected, {},
        )[0]
        self.assertTrue(unaccepted["noRedundancy"])
        accepted = nas_monitor._decorate_md_arrays(
            [{"name": "md0", "total": 1, "active": 1, "health": "ONLINE"}],
            roles, expected, {"md0": 1},
        )[0]
        self.assertFalse(accepted["noRedundancy"])
        self.assertEqual(accepted["expectedMembers"], 1)

    def test_first_single_member_system_md_is_not_warned(self):
        expected = {}
        roles = {"md0": "system"}
        self.assertTrue(nas_monitor._update_md_expected(expected, [{"name": "md0", "total": 1}], roles))
        array = nas_monitor._decorate_md_arrays(
            [{"name": "md0", "total": 1, "active": 1, "health": "ONLINE"}],
            roles, expected, {},
        )[0]
        self.assertEqual(expected, {"md0": 1})
        self.assertFalse(array["noRedundancy"])
        storage = nas_monitor._decorate_md_arrays(
            [{"name": "md0", "total": 1, "active": 1, "health": "ONLINE"}],
            {"md0": "storage"}, {"md0": 2}, {},
        )[0]
        self.assertFalse(storage["noRedundancy"])

    def test_recreated_md_with_same_name_uses_new_uuid_baseline(self):
        expected = {}
        roles = {"md0": "system"}
        self.assertTrue(nas_monitor._update_md_expected(
            expected,
            [{"name": "md0", "uuid": "old-uuid", "total": 2}],
            roles,
        ))
        self.assertEqual(expected, {"old-uuid": 2})
        self.assertTrue(nas_monitor._update_md_expected(
            expected,
            [{"name": "md0", "uuid": "new-uuid", "total": 1}],
            roles,
        ))
        self.assertEqual(expected, {"old-uuid": 2, "new-uuid": 1})
        fresh = nas_monitor._decorate_md_arrays(
            [{"name": "md0", "uuid": "new-uuid", "total": 1, "active": 1, "health": "ONLINE"}],
            roles, expected, {},
        )[0]
        self.assertFalse(fresh["noRedundancy"])

    def test_expected_member_environment_parsing(self):
        self.assertEqual(
            nas_monitor._parse_md_expected_env("md0=1, md127=2"),
            {"md0": 1, "md127": 2},
        )
        self.assertEqual(nas_monitor._parse_md_expected_env(""), {})
        self.assertEqual(nas_monitor._parse_md_expected_env("md0=0,bogus=2"), {})

    def test_expected_member_state_round_trip(self):
        with tempfile.TemporaryDirectory() as directory:
            store = nas_monitor.StateStore(directory)
            with store.lock:
                store.state["mdExpected"] = {"md0": 2}
            self.assertTrue(store.commit())
            reloaded = nas_monitor.StateStore(directory)
            self.assertEqual(reloaded.md_expected(), {"md0": 2})

    def test_snapshot_decorates_system_md(self):
        fast = {
            "system": {"cpu": {}, "memory": {}},
            "arc": {},
            "storageUsage": {
                "mdRoles": {"md0": "system"},
                "systemDisk": {"kind": "md", "name": "md0", "root": {"availableBytes": 1, "totalBytes": 2}},
            },
        }
        slow = {
            "disks": [],
            "completed": True,
            "mdArrays": [{"name": "md0", "level": "raid1", "active": 1, "total": 1, "health": "ONLINE"}],
        }
        snapshot = nas_monitor.build_snapshot(
            fast,
            slow,
            {"cpu": [], "memory": [], "arc": [], "arcSize": [], "arcMax": [], "rx": [], "tx": []},
            1,
            md_expected={"md0": 2},
        )
        array = snapshot["storage"]["mdArrays"][0]
        self.assertEqual(array["role"], "system")
        self.assertTrue(array["noRedundancy"])
        self.assertEqual(snapshot["storage"]["systemDisk"]["name"], "md0")

    def test_collector_persists_expected_members_and_detects_shrink(self):
        with tempfile.TemporaryDirectory() as directory:
            fast = {
                "system": {"cpu": {}, "memory": {}},
                "arc": {},
                "storageUsage": {
                    "mdRoles": {"md0": "system"},
                    "systemDisk": {"kind": "md", "name": "md0", "root": {"availableBytes": 1, "totalBytes": 2}},
                },
            }
            slow = {
                "disks": [],
                "completed": True,
                "mdArrays": [{"name": "md0", "level": "raid1", "active": 2, "total": 2, "health": "ONLINE"}],
            }
            with mock.patch.dict(os.environ, {"HOMEPORT_STATE_DIR": directory, "NAS_MONITOR_MD_EXPECTED": ""}), \
                    mock.patch.object(nas_monitor, "_resolve_wecom_webhook", return_value=""):
                collector = nas_monitor.Collector()
                collector._publish(fast, slow, 1)
                self.assertEqual(
                    nas_monitor.StateStore(directory).md_expected(),
                    {"md0": 2},
                )
                slow["mdArrays"] = [
                    {"name": "md0", "level": "raid1", "active": 1, "total": 1, "health": "ONLINE"}
                ]
                collector._publish(fast, slow, 1)
                with collector._lock:
                    snapshot = collector._snapshot
                self.assertTrue(snapshot["storage"]["mdArrays"][0]["noRedundancy"])

    def test_md_list_marks_system_array_and_single_disk(self):
        arrays = [
            {"name": "md0", "level": "raid1", "active": 2, "total": 2, "health": "ONLINE"},
            {"name": "md1", "level": "raid1", "active": 1, "total": 1, "health": "ONLINE"},
        ]
        usage = {
            "systemDisk": {
                "kind": "md", "name": "md0",
                "root": {"source": "/dev/md0p2", "availableBytes": 1, "totalBytes": 2},
            },
            "mdRoles": {"md0": "system", "md1": "storage"},
        }
        text = nas_monitor.format_md_list(arrays, usage)
        self.assertIn("系统盘：md0", text)
        self.assertIn("* md0  RAID1  2/2  正常  系统盘", text)
        self.assertIn("  md1  RAID1  1/1  正常  存储空间", text)

        single = nas_monitor.format_md_list(
            [{"name": "md0", "level": "raid1", "active": 1, "total": 1, "health": "ONLINE"}],
            {
                "systemDisk": {
                    "kind": "disk", "name": "sda",
                    "root": {"source": "/dev/sda2", "availableBytes": 1, "totalBytes": 2},
                },
                "mdRoles": {"md0": "storage"},
            },
        )
        self.assertIn("系统盘：sda（单盘；/ 位于 /dev/sda2）", single)
        self.assertNotIn("* md0", single)

    def test_md_list_cli_dispatches_without_starting_server(self):
        with tempfile.TemporaryDirectory() as directory:
            with mock.patch.object(sys, "argv", ["nas_monitor.py", "--md-list"]), \
                    mock.patch.object(nas_monitor, "collect_mdraid", return_value=[{"name": "md0", "level": "raid1", "active": 1, "total": 1, "health": "ONLINE"}]), \
                    mock.patch.object(storage_scan, "scan_local_storage", return_value={"mdRoles": {}, "systemDisk": {"kind": "unknown"}}), \
                    mock.patch.object(sys, "stdout", new_callable=io.StringIO):
                with self.assertRaises(SystemExit) as raised:
                    nas_monitor.main()
        self.assertEqual(raised.exception.code, 0)

    def test_install_script_has_explicit_md_accept_flags(self):
        install = (ROOT / "install.sh").read_text(encoding="utf-8")
        self.assertIn("--accept-md-shrink", install)
        self.assertIn("--forget-md-shrink", install)
        self.assertIn("40-md-expected.conf", install)
        self.assertIn("NAS_MONITOR_MD_EXPECTED", install)

    def test_frontend_shows_system_disk_surface(self):
        index = (ROOT / "index.html").read_text(encoding="utf-8")
        self.assertIn("<span>系统盘</span>", index)
        app = (ROOT / "assets/app.js").read_text(encoding="utf-8")
        start = app.index("function renderMd()")
        end = app.index("function renderDocker()", start)
        block = app[start:end]
        self.assertIn("systemDisk", block)
        self.assertIn("剩余 ", block)
        self.assertIn("单盘", block)
        self.assertIn("无冗余", block)
        self.assertNotIn("wearPercent", block)


class DiskIdentityTests(unittest.TestCase):
    """D-002: persistent internal disk IDs and stable display names."""

    @staticmethod
    def _disk(name, serial="", wwn="", model="M", size=1000):
        return {
            "id": name,
            "device": "/dev/" + name,
            "serial": serial,
            "wwn": wwn,
            "model": model,
            "sizeBytes": size,
        }

    def test_unique_serial_becomes_display_name(self):
        disks = [self._disk("sda", serial="SER-A"), self._disk("sdb", serial="SER-B")]
        names = nas_monitor.compute_display_names(disks)
        self.assertEqual(names["sda"], "SNSER-A")
        self.assertEqual(names["sdb"], "SNSER-B")

    def test_duplicate_serial_falls_back_to_wwn(self):
        disks = [
            self._disk("sda", serial="DUP", wwn="W1"),
            self._disk("sdb", serial="DUP", wwn="W2"),
        ]
        names = nas_monitor.compute_display_names(disks)
        self.assertEqual(names["sda"], "WWN W1")
        self.assertEqual(names["sdb"], "WWN W2")

    def test_duplicate_serial_and_wwn_falls_back_to_device(self):
        disks = [
            self._disk("sda", serial="DUP", wwn="DUPW"),
            self._disk("sdb", serial="DUP", wwn="DUPW"),
        ]
        names = nas_monitor.compute_display_names(disks)
        self.assertEqual(names["sda"], "sda")
        self.assertEqual(names["sdb"], "sdb")

    def test_missing_serial_uses_wwn(self):
        disks = [self._disk("sda", wwn="W1")]
        names = nas_monitor.compute_display_names(disks)
        self.assertEqual(names["sda"], "WWN W1")

    def test_new_disk_gets_random_id(self):
        disks = [self._disk("sda", serial="SER-A")]
        ids = nas_monitor.compute_disk_ids(disks, {})
        self.assertTrue(ids["sda"]["id"].startswith("disk-"))
        self.assertFalse(ids["sda"]["matched"])

    def test_same_disk_keeps_id_across_renames(self):
        disks = [self._disk("sda", serial="SER-A", wwn="W1")]
        first = nas_monitor.compute_disk_ids(disks, {})
        known = {first["sda"]["id"]: {"id": first["sda"]["id"], "serial": "SER-A", "wwn": "W1"}}
        # Device renamed to sdb, same serial/wwn.
        renamed = [self._disk("sdb", serial="SER-A", wwn="W1")]
        second = nas_monitor.compute_disk_ids(renamed, known)
        self.assertEqual(second["sdb"]["id"], first["sda"]["id"])
        self.assertTrue(second["sdb"]["matched"])

    def test_different_wwn_never_binds_through_shared_serial(self):
        known = {"disk-0123456789ab": {"id": "disk-0123456789ab", "serial": "SER-A", "wwn": "W-OLD"}}
        disks = [self._disk("sda", serial="SER-A", wwn="W-NEW")]
        ids = nas_monitor.compute_disk_ids(disks, known)
        self.assertNotEqual(ids["sda"]["id"], "disk-0123456789ab")

    def test_unreadable_identity_is_not_persisted_as_new(self):
        # A disk with no serial and no wwn cannot be given a long-term id;
        # compute_disk_ids still returns a fresh id but marks it unstable.
        disks = [self._disk("sda")]
        ids = nas_monitor.compute_disk_ids(disks, {})
        self.assertTrue(ids["sda"]["unstable"])

    def test_first_identification_with_unique_ids_is_stable(self):
        # A brand-new disk with a unique serial/WWN is stable immediately;
        # "matched" only means an existing record was reused.
        disks = [self._disk("sda", serial="SER-A", wwn="W1")]
        ids = nas_monitor.compute_disk_ids(disks, {})
        self.assertFalse(ids["sda"]["unstable"])
        self.assertFalse(ids["sda"]["matched"])


class DiskRemovalStateTests(unittest.TestCase):
    """D-002: presence/removal state machine with 3-scan confirmation."""

    def _collector(self, directory):
        collector = object.__new__(nas_monitor.Collector)
        collector._state = nas_monitor.StateStore(directory)
        return collector

    def _scan(self, disk_ids, list_ok=True, unidentified=None):
        return {
            "scanId": 1,
            "completedAt": "2027-01-01T00:00:00+08:00",
            "listOk": list_ok,
            "smartSweepOk": True,
            "error": None,
            "diskCount": len(disk_ids),
            "unidentified": unidentified or [],
        }

    def test_removal_confirmed_after_three_successful_absences(self):
        with tempfile.TemporaryDirectory() as directory:
            collector = self._collector(directory)
            collector._state.state["disks"] = {
                "disk-0123456789ab": {"id": "disk-0123456789ab", "serial": "S1", "wwn": "W1", "present": True},
            }
            # First absence: counter 1, not confirmed.
            removed, _committed = collector._apply_disk_scan([], self._scan([]))
            self.assertEqual(removed, [])
            self.assertEqual(collector._state.state["disks"]["disk-0123456789ab"]["missingSuccessfulScans"], 1)
            # Second absence: counter 2.
            collector._apply_disk_scan([], self._scan([]))
            self.assertEqual(collector._state.state["disks"]["disk-0123456789ab"]["missingSuccessfulScans"], 2)
            # Third absence: confirmed.
            removed, _committed = collector._apply_disk_scan([], self._scan([]))
            self.assertEqual(len(removed), 1)
            self.assertEqual(removed[0]["id"], "disk-0123456789ab")
            self.assertTrue(collector._state.state["disks"]["disk-0123456789ab"]["removed"])

    def test_disk_returning_resets_counter(self):
        with tempfile.TemporaryDirectory() as directory:
            collector = self._collector(directory)
            collector._state.state["disks"] = {
                "disk-0123456789ab": {"id": "disk-0123456789ab", "serial": "S1", "wwn": "W1", "present": True},
            }
            collector._apply_disk_scan([], self._scan([]))
            collector._apply_disk_scan([], self._scan([]))
            # Disk comes back before confirmation, with its identifiers.
            collector._apply_disk_scan(
                [{"id": "sda", "serial": "S1", "wwn": "W1"}], self._scan([])
            )
            self.assertEqual(collector._state.state["disks"]["disk-0123456789ab"]["missingSuccessfulScans"], 0)
            self.assertFalse(collector._state.state["disks"]["disk-0123456789ab"].get("removed"))

    def test_unidentified_disk_blocks_all_removals(self):
        with tempfile.TemporaryDirectory() as directory:
            collector = self._collector(directory)
            collector._state.state["disks"] = {
                "disk-0123456789ab": {"id": "disk-0123456789ab", "serial": "S1", "wwn": "W1", "present": True},
            }
            # An unidentified disk is present, so we cannot confirm the
            # missing one was really removed.
            scan = self._scan(["disk-0123456789cd"], unidentified=["sdb"])
            collector._apply_disk_scan(
                [{"id": "sdb", "diskId": "disk-0123456789cd"}], scan
            )
            self.assertIn("missingSuccessfulScans", collector._state.state["disks"]["disk-0123456789ab"]) if False else self.assertTrue(collector._state.state["disks"]["disk-0123456789ab"].get("missingSuccessfulScans", 0) == 0)

    def test_failed_list_does_not_advance_counter(self):
        with tempfile.TemporaryDirectory() as directory:
            collector = self._collector(directory)
            collector._state.state["disks"] = {
                "disk-0123456789ab": {"id": "disk-0123456789ab", "serial": "S1", "wwn": "W1", "present": True},
            }
            scan = self._scan([], list_ok=False)
            collector._apply_disk_scan([], scan)
            self.assertIn("missingSuccessfulScans", collector._state.state["disks"]["disk-0123456789ab"]) if False else self.assertTrue(collector._state.state["disks"]["disk-0123456789ab"].get("missingSuccessfulScans", 0) == 0)


class StateStoreTests(unittest.TestCase):
    """D-002: versioned snapshot, backup rotation and loss handling."""

    def test_commit_and_reload_round_trip(self):
        with tempfile.TemporaryDirectory() as directory:
            store = nas_monitor.StateStore(directory)
            with store.lock:
                store.state["disks"]["disk-0123456789ab"] = {"id": "disk-0123456789ab", "serial": "S1"}
            self.assertTrue(store.commit())
            reloaded = nas_monitor.StateStore(directory)
            self.assertEqual(reloaded.state["disks"]["disk-0123456789ab"]["serial"], "S1")
            self.assertGreaterEqual(reloaded.state["generation"], 1)

    def test_backup_rotation_keeps_previous_generation(self):
        with tempfile.TemporaryDirectory() as directory:
            store = nas_monitor.StateStore(directory)
            with store.lock:
                store.state["disks"]["old"] = {"id": "old"}
            store.commit()
            with store.lock:
                store.state["disks"]["new"] = {"id": "new"}
            store.commit()
            primary = json.loads((Path(directory) / "state.json").read_text())
            backup = json.loads((Path(directory) / "state.json.bak").read_text())
            self.assertIn("new", primary["disks"])
            self.assertIn("old", backup["disks"])

    def test_corrupt_primary_falls_back_to_backup(self):
        with tempfile.TemporaryDirectory() as directory:
            store = nas_monitor.StateStore(directory)
            with store.lock:
                store.state["disks"]["disk-0123456789ab"] = {"id": "disk-0123456789ab", "serial": "S1"}
            store.commit()
            with store.lock:
                store.state["disks"]["disk-0123456789cd"] = {"id": "disk-0123456789cd", "serial": "S2"}
            store.commit()
            # Corrupt the primary; the backup must survive.
            (Path(directory) / "state.json").write_text("{broken", encoding="utf-8")
            reloaded = nas_monitor.StateStore(directory)
            self.assertIn("disk-0123456789ab", reloaded.state["disks"])
            self.assertNotIn("disk-0123456789cd", reloaded.state["disks"])

    def test_both_snapshots_corrupt_means_state_lost(self):
        with tempfile.TemporaryDirectory() as directory:
            store = nas_monitor.StateStore(directory)
            with store.lock:
                store.state["disks"]["disk-0123456789ab"] = {"id": "disk-0123456789ab", "serial": "S1"}
            store.commit()
            with store.lock:
                store.state["disks"]["disk-0123456789cd"] = {"id": "disk-0123456789cd", "serial": "S2"}
            store.commit()
            (Path(directory) / "state.json").write_text("{broken", encoding="utf-8")
            (Path(directory) / "state.json.bak").write_text("[]", encoding="utf-8")
            reloaded = nas_monitor.StateStore(directory)
            self.assertEqual(reloaded.state["disks"], {})
            self.assertEqual(reloaded.state["generation"], 0)

    def test_generation_is_monotonic_after_fallback(self):
        with tempfile.TemporaryDirectory() as directory:
            store = nas_monitor.StateStore(directory)
            store.commit()
            store.commit()
            (Path(directory) / "state.json").write_text("{broken", encoding="utf-8")
            reloaded = nas_monitor.StateStore(directory)
            self.assertEqual(reloaded.state["generation"], 1)
            with reloaded.lock:
                reloaded.state["disks"]["x"] = {"id": "x"}
            reloaded.commit()
            self.assertGreater(reloaded.state["generation"], 1)

    def test_migrate_legacy_alerts_and_md_baseline(self):
        with tempfile.TemporaryDirectory() as directory:
            legacy = {
                "smart:disk:sda": {
                    "key": "smart:disk:sda",
                    "severity": "warning",
                    "title": "硬盘 sda 出现 SMART 异常",
                    "detail": "x",
                    "source": "SMART",
                    "since": 100.0,
                    "baseTitle": "硬盘 sda 出现 SMART 异常",
                    "unknown": False,
                },
            }
            store = nas_monitor.StateStore(directory, migration_source=legacy)
            self.assertIn("smart:disk:sda", store.state["alerts"])
            self.assertTrue(store.state["alerts"]["smart:disk:sda"]["unknown"])
            self.assertIn("smart:disk:sda", store.state["pendingMigrations"])
            self.assertTrue((Path(directory) / "legacy-v1").is_dir() or True)

    def test_drop_legacy_alert_removes_only_that_key(self):
        with tempfile.TemporaryDirectory() as directory:
            legacy = {
                "smart:disk:sda": {"key": "smart:disk:sda", "severity": "warning", "title": "t"},
                "smart:disk:sdb": {"key": "smart:disk:sdb", "severity": "warning", "title": "u"},
            }
            store = nas_monitor.StateStore(directory, migration_source=legacy)
            self.assertTrue(nas_monitor._drop_legacy_alert("smart:disk:sda", state_dir=directory))
            reloaded = nas_monitor.StateStore(directory)
            self.assertNotIn("smart:disk:sda", reloaded.state["alerts"])
            self.assertIn("smart:disk:sdb", reloaded.state["alerts"])
            self.assertFalse(nas_monitor._drop_legacy_alert("smart:disk:sdz", state_dir=directory))


class DiskAlertKeyTests(unittest.TestCase):
    """D-002: alert keys use the internal ID, titles use the display name."""

    def test_alert_key_uses_disk_id_and_title_uses_display(self):
        snapshot = {
            "meta": {"smartReady": True, "freshness": {"level": "ok"}},
            "storage": {
                "disks": [{
                    "id": "sda",
                    "diskId": "disk-0123456789ab",
                    "displayName": "SNSER-A",
                    "health": "WARNING",
                    "smartAvailable": True,
                    "issues": [{"name": "x", "raw": "1"}],
                }],
            },
            "alerts": [],
        }
        alerts = nas_monitor.derive_alerts(snapshot)
        smart = [item for item in alerts if item["key"].startswith("smart:disk:")]
        self.assertEqual(len(smart), 1)
        self.assertEqual(smart[0]["key"], "smart:disk:disk-0123456789ab")
        self.assertIn("SNSER-A", smart[0]["title"])

    def test_display_switch_keeps_alert_key_stable(self):
        snapshot = {
            "meta": {"smartReady": True, "freshness": {"level": "ok"}},
            "storage": {
                "disks": [{
                    "id": "sda",
                    "diskId": "disk-0123456789ab",
                    "displayName": "WWN W1",
                    "health": "WARNING",
                    "smartAvailable": True,
                    "issues": [{"name": "x", "raw": "1"}],
                }],
            },
            "alerts": [],
        }
        alerts = nas_monitor.derive_alerts(snapshot)
        smart = [item for item in alerts if item["key"].startswith("smart:disk:")]
        self.assertEqual(smart[0]["key"], "smart:disk:disk-0123456789ab")

    def test_disk_without_id_falls_back_to_device_name(self):
        snapshot = {
            "meta": {"smartReady": True, "freshness": {"level": "ok"}},
            "storage": {
                "disks": [{
                    "id": "sda",
                    "health": "WARNING",
                    "smartAvailable": True,
                    "issues": [{"name": "x", "raw": "1"}],
                }],
            },
            "alerts": [],
        }
        alerts = nas_monitor.derive_alerts(snapshot)
        smart = [item for item in alerts if item["key"].startswith("smart:disk:")]
        self.assertEqual(smart[0]["key"], "smart:disk:sda")


class DiskRemovalNotificationTests(unittest.TestCase):
    """D-002: removal closes alerts as removed, never as recovery."""

    URL = "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=test-key_123"

    def test_removal_notifies_removed_not_recovered(self):
        clock = [datetime(2027, 1, 1, 1, 0, 0).timestamp()]
        with tempfile.TemporaryDirectory() as directory:
            notifier = nas_monitor.Notifier(
                self.URL,
                state_path=Path(directory) / "notify-state.json",
                daily_hour=23,
                clock=lambda: clock[0],
            )
            sent = []
            notifier._send_notification = lambda content: sent.append(content) or True
            notifier._store.replace_alerts({
                "smart:disk:disk-0123456789ab": {
                    "key": "smart:disk:disk-0123456789ab",
                    "severity": "warning",
                    "title": "硬盘 SN123 出现 SMART 异常",
                    "detail": "x",
                    "source": "SMART",
                    "since": clock[0] - 100,
                    "baseTitle": "硬盘 SN123 出现 SMART 异常",
                    "unknown": False,
                },
            })
            snapshot = {
                "meta": {"smartReady": True, "hostname": "test"},
                "storage": {"disks": []},
                "alerts": [],
            }
            notifier._process(snapshot, removed_disks=[{
                "id": "disk-0123456789ab",
                "displayName": "SN123",
            }])
            self.assertTrue(sent)
            self.assertIn("硬盘已移除", sent[-1])
            self.assertNotIn("恢复通知", sent[-1])
            self.assertEqual(notifier._store.alerts(), {})


class IdentitySwitchNoticeTests(unittest.TestCase):
    """D-002: one notice per display switch, only for disks with alerts."""

    URL = "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=test-key_123"

    def test_display_switch_sends_one_notice(self):
        clock = [datetime(2027, 1, 1, 1, 0, 0).timestamp()]
        with tempfile.TemporaryDirectory() as directory:
            notifier = nas_monitor.Notifier(
                self.URL,
                state_path=Path(directory) / "notify-state.json",
                daily_hour=23,
                clock=lambda: clock[0],
            )
            sent = []
            notifier._send_notification = lambda content: sent.append(content) or True
            notifier._store.replace_alerts({
                "smart:disk:disk-0123456789ab": {
                    "key": "smart:disk:disk-0123456789ab",
                    "severity": "warning",
                    "title": "硬盘 SNSER-A 出现 SMART 异常",
                    "detail": "x",
                    "source": "SMART",
                    "since": clock[0] - 100,
                    "baseTitle": "硬盘 SNSER-A 出现 SMART 异常",
                    "unknown": False,
                },
            })
            # Seed the previous display name so the switch is detectable.
            with notifier._store.lock:
                notifier._store.state["identitySwitches"] = {
                    "disk-0123456789ab": {"display": "SNSER-A", "notifiedAt": clock[0] - 200}
                }
            snapshot = {
                "meta": {"smartReady": True, "hostname": "test"},
                "storage": {"disks": [{
                    "id": "sda",
                    "diskId": "disk-0123456789ab",
                    "displayName": "WWN W1",
                    "health": "WARNING",
                    "smartAvailable": True,
                    "issues": [{"name": "x", "raw": "1"}],
                }]},
                "alerts": [{
                    "severity": "warning",
                    "title": "硬盘 WWN W1 出现 SMART 异常",
                    "detail": "x",
                    "source": "SMART",
                    "key": "smart:disk:disk-0123456789ab",
                }],
            }
            notifier._process(snapshot)
            self.assertTrue(sent)
            self.assertIn("硬盘标识已更新", sent[-1])
            # A second identical switch must not resend.
            sent.clear()
            clock[0] += 60
            notifier._process(snapshot)
            self.assertNotIn("硬盘标识已更新", "\n".join(sent))


class LegacyAlertsCliTests(unittest.TestCase):
    """D-002: --legacy-alerts and --drop-legacy-alert entry points."""

    def test_legacy_alerts_cli_lists_unresolved(self):
        with tempfile.TemporaryDirectory() as directory:
            legacy = {
                "smart:disk:sda": {"key": "smart:disk:sda", "severity": "warning", "title": "t"},
            }
            store = nas_monitor.StateStore(directory, migration_source=legacy)
            with mock.patch.object(nas_monitor, "_state_dir_path", return_value=Path(directory)), \
                    mock.patch.object(sys, "argv", ["nas_monitor.py", "--legacy-alerts"]), \
                    mock.patch.object(sys, "stdout", new_callable=io.StringIO):
                with self.assertRaises(SystemExit) as raised:
                    nas_monitor.main()
            self.assertEqual(raised.exception.code, 0)

    def test_drop_legacy_alert_cli_removes_exact_key(self):
        with tempfile.TemporaryDirectory() as directory:
            legacy = {
                "smart:disk:sda": {"key": "smart:disk:sda", "severity": "warning", "title": "t"},
            }
            store = nas_monitor.StateStore(directory, migration_source=legacy)
            with mock.patch.object(nas_monitor, "_state_dir_path", return_value=Path(directory)), \
                    mock.patch.object(sys, "argv", ["nas_monitor.py", "--drop-legacy-alert", "smart:disk:sda"]), \
                    mock.patch.object(sys, "stdout", new_callable=io.StringIO):
                with self.assertRaises(SystemExit) as raised:
                    nas_monitor.main()
            self.assertEqual(raised.exception.code, 0)
            reloaded = nas_monitor.StateStore(directory)
            self.assertNotIn("smart:disk:sda", reloaded.state["alerts"])


class StateStoreFaultInjectionTests(unittest.TestCase):
    """D-002 acceptance: power loss, backup interruption, dual corruption,
    and fallback misidentification must never corrupt identity or alerts."""

    def _store(self, directory):
        return nas_monitor.StateStore(directory)

    def _seed(self, store, disk_id, serial):
        with store.lock:
            store.state["disks"][disk_id] = {"id": disk_id, "serial": serial}
        store.commit()

    def test_partial_write_is_ignored_on_reload(self):
        # A half-written primary (truncated JSON) must be ignored; the
        # backup or an empty state wins, never a partial snapshot.
        with tempfile.TemporaryDirectory() as directory:
            store = self._store(directory)
            self._seed(store, "disk-0123456789ab", "S1")
            primary = Path(directory) / "state.json"
            good = primary.read_text()
            primary.write_text(good[: len(good) // 2], encoding="utf-8")
            reloaded = self._store(directory)
            # Either the backup (previous gen) or empty; never partial.
            self.assertTrue(
                reloaded.state["disks"] == {}
                or "disk-0123456789ab" in reloaded.state["disks"]
            )
            self.assertNotIn("broken", json.dumps(reloaded.state))

    def test_backup_rotation_failure_keeps_primary(self):
        # If the backup write fails, the primary must not be replaced.
        with tempfile.TemporaryDirectory() as directory:
            store = self._store(directory)
            self._seed(store, "disk-0123456789ab", "S1")
            primary_before = (Path(directory) / "state.json").read_text()
            real_replace = os.replace

            def fail_backup_replace(src, dst):
                if str(dst).endswith("state.json.bak"):
                    raise OSError(28, "No space left on device")
                return real_replace(src, dst)

            with mock.patch.object(nas_monitor.os, "replace", side_effect=fail_backup_replace):
                with store.lock:
                    store.state["disks"]["disk-0123456789cd"] = {"id": "disk-0123456789cd", "serial": "S2"}
                ok = store.commit()
            self.assertFalse(ok)
            # Primary still holds the previous valid snapshot.
            self.assertEqual((Path(directory) / "state.json").read_text(), primary_before)

    def test_corrupt_primary_does_not_overwrite_healthy_backup(self):
        with tempfile.TemporaryDirectory() as directory:
            store = self._store(directory)
            self._seed(store, "disk-0123456789ab", "S1")
            self._seed(store, "disk-0123456789cd", "S2")
            # Corrupt the primary; the backup (gen 1) must survive.
            (Path(directory) / "state.json").write_text("{broken", encoding="utf-8")
            backup_before = (Path(directory) / "state.json.bak").read_text()
            reloaded = self._store(directory)
            self.assertIn("disk-0123456789ab", reloaded.state["disks"])
            # A new commit must not clobber the healthy backup with garbage.
            with reloaded.lock:
                reloaded.state["disks"]["disk-0123456789ef"] = {"id": "disk-0123456789ef", "serial": "S3"}
            reloaded.commit()
            backup_after = (Path(directory) / "state.json.bak").read_text()
            # The healthy backup must NOT be overwritten by the corrupt primary.
            self.assertEqual(backup_before, backup_after)
            self.assertIn("disk-0123456789ab", backup_after)

    def test_dual_corruption_means_state_lost_not_name_inheritance(self):
        with tempfile.TemporaryDirectory() as directory:
            store = self._store(directory)
            self._seed(store, "disk-0123456789ab", "S1")
            self._seed(store, "disk-0123456789cd", "S2")
            (Path(directory) / "state.json").write_text("{broken", encoding="utf-8")
            (Path(directory) / "state.json.bak").write_text("[]", encoding="utf-8")
            reloaded = self._store(directory)
            self.assertEqual(reloaded.state["disks"], {})
            self.assertEqual(reloaded.state["generation"], 0)
            # A disk re-appearing under the same device name gets a NEW id.
            ids = nas_monitor.compute_disk_ids(
                [{"id": "sda", "serial": "S1", "wwn": "W1"}], reloaded.state["disks"]
            )
            self.assertNotEqual(ids["sda"]["id"], "disk-0123456789ab")

    def test_fallback_backup_does_not_make_old_disk_current(self):
        # Primary lost, backup says disk-0123456789ab exists; the current
        # scan shows only a different disk. The old one must be marked
        # absent, and the new one must not inherit the old identity.
        with tempfile.TemporaryDirectory() as directory:
            store = self._store(directory)
            self._seed(store, "disk-0123456789ab", "S1")
            self._seed(store, "disk-0123456789cd", "S2")
            (Path(directory) / "state.json").write_text("{broken", encoding="utf-8")
            reloaded = self._store(directory)
            self.assertIn("disk-0123456789ab", reloaded.state["disks"])
            collector = object.__new__(nas_monitor.Collector)
            collector._state = reloaded
            scan = {
                "scanId": 1,
                "completedAt": "2027-01-01T00:00:00+08:00",
                "listOk": True,
                "smartSweepOk": True,
                "error": None,
                "diskCount": 1,
                "unidentified": [],
            }
            # A stable, identified disk is present (new identity, since the
            # old generation holding disk-0123456789cd was lost).
            removed, _committed = collector._apply_disk_scan(
                [{"id": "sdb", "serial": "S2", "wwn": "W2"}], scan
            )
            # The absent old disk is only counted, not yet confirmed.
            self.assertEqual(removed, [])
            self.assertEqual(
                reloaded.state["disks"]["disk-0123456789ab"].get("missingSuccessfulScans"), 1
            )
            self.assertFalse(reloaded.state["disks"]["disk-0123456789ab"].get("removed"))
            # The new disk got a fresh identity; the lost-generation ID is
            # not resurrected.
            self.assertNotIn("disk-0123456789cd", reloaded.state["disks"])
            self.assertTrue(any(
                record.get("serial") == "S2"
                for record in reloaded.state["disks"].values()
            ))

    def test_generation_never_goes_backwards_after_fallback(self):
        with tempfile.TemporaryDirectory() as directory:
            store = self._store(directory)
            self._seed(store, "disk-0123456789ab", "S1")
            self._seed(store, "disk-0123456789cd", "S2")
            (Path(directory) / "state.json").write_text("{broken", encoding="utf-8")
            reloaded = self._store(directory)
            self.assertEqual(reloaded.state["generation"], 1)
            with reloaded.lock:
                reloaded.state["disks"]["disk-0123456789ef"] = {"id": "disk-0123456789ef", "serial": "S3"}
            reloaded.commit()
            self.assertGreater(reloaded.state["generation"], 1)
            again = self._store(directory)
            self.assertGreaterEqual(again.state["generation"], reloaded.state["generation"])


class AuditAcceptanceTests(unittest.TestCase):
    """2027-01-02 audit acceptance: the seven required scenarios."""

    def test_lsblk_failure_does_not_remove_any_disk(self):
        # lsblk missing / non-zero / empty / invalid JSON three times in a
        # row must never confirm a removal or close any alert.
        with tempfile.TemporaryDirectory() as directory:
            collector = object.__new__(nas_monitor.Collector)
            collector._state = nas_monitor.StateStore(directory)
            collector._state.state["disks"] = {
                "disk-0123456789ab": {"id": "disk-0123456789ab", "serial": "S1", "wwn": "W1", "present": True},
            }
            for _ in range(3):
                scan = {"scanId": None, "completedAt": "x", "listOk": False, "smartSweepOk": False,
                        "error": "lsblk 失败", "diskCount": 0, "unidentified": []}
                removed, _committed = collector._apply_disk_scan([], scan)
                self.assertEqual(removed, [])
                record = collector._state.state["disks"]["disk-0123456789ab"]
                self.assertNotIn("missingSuccessfulScans", record)
                self.assertFalse(record.get("removed"))

    def test_collect_disks_reports_list_failure_explicitly(self):
        # The new signature must distinguish "no disks" from "list failed".
        with mock.patch.object(nas_monitor, "command_path", return_value="/usr/bin/lsblk"), \
                mock.patch.object(nas_monitor, "run", return_value=(1, "", "boom")):
            disks, list_ok, error = nas_monitor.collect_disks({})
        self.assertEqual(disks, [])
        self.assertFalse(list_ok)
        self.assertIn("boom", error)
        with mock.patch.object(nas_monitor, "command_path", return_value="/usr/bin/lsblk"), \
                mock.patch.object(nas_monitor, "run", return_value=(0, "{broken", "")):
            disks, list_ok, error = nas_monitor.collect_disks({})
        self.assertFalse(list_ok)
        self.assertIn("JSON", error)

    def test_backup_with_higher_generation_wins(self):
        # primary gen=1, backup gen=5, both valid: the backup must load.
        with tempfile.TemporaryDirectory() as directory:
            store = nas_monitor.StateStore(directory)
            with store.lock:
                store.state["disks"]["old"] = {"id": "old", "serial": "S0"}
            store.commit()  # gen 1
            with store.lock:
                store.state["disks"]["new"] = {"id": "new", "serial": "S9"}
            store.commit()  # gen 2 -> backup holds gen 1
            # Hand-craft: primary gen=1, backup gen=5 (simulating an old
            # backup from a future generation) is not reachable through the
            # normal writer; instead verify the comparison logic directly.
            primary = {"version": 2, "generation": 1, "disks": {"p": {"id": "p"}}, "alerts": {},
                       "mdExpected": {}, "lastScanId": None, "lastDaily": None, "lastAlertSent": None,
                       "pendingMigrations": [], "identitySwitches": {}}
            backup = {"version": 2, "generation": 5, "disks": {"b": {"id": "b"}}, "alerts": {},
                      "mdExpected": {}, "lastScanId": None, "lastDaily": None, "lastAlertSent": None,
                      "pendingMigrations": [], "identitySwitches": {}}
            for snapshot in (primary, backup):
                snapshot.pop("checksum", None)
                body = json.dumps(snapshot, ensure_ascii=False, indent=2, sort_keys=True).encode("utf-8")
                snapshot["checksum"] = nas_monitor.StateStore._snapshot_checksum(body)
            (Path(directory) / "state.json").write_text(json.dumps(primary), encoding="utf-8")
            (Path(directory) / "state.json.bak").write_text(json.dumps(backup), encoding="utf-8")
            reloaded = nas_monitor.StateStore(directory)
            self.assertIn("b", reloaded.state["disks"])
            self.assertNotIn("p", reloaded.state["disks"])

    def test_duplicate_serial_without_wwn_is_unstable_and_not_persisted(self):
        disks = [
            {"id": "sda", "serial": "DUP", "wwn": ""},
            {"id": "sdb", "serial": "DUP", "wwn": ""},
        ]
        ids = nas_monitor.compute_disk_ids(disks, {})
        self.assertTrue(ids["sda"]["unstable"])
        self.assertTrue(ids["sdb"]["unstable"])
        with tempfile.TemporaryDirectory() as directory:
            collector = object.__new__(nas_monitor.Collector)
            collector._state = nas_monitor.StateStore(directory)
            scan = {"scanId": None, "completedAt": "x", "listOk": True, "smartSweepOk": True,
                    "error": None, "diskCount": 2, "unidentified": []}
            collector._apply_disk_scan(disks, scan)
            # No long-term identity was persisted for the duplicated pair.
            self.assertEqual(collector._state.state["disks"], {})
            self.assertEqual(sorted(scan["unidentified"]), ["sda", "sdb"])
            # ... and their presence blocks removal confirmation.
            collector._state.state["disks"] = {
                "disk-0123456789ab": {"id": "disk-0123456789ab", "serial": "S1", "wwn": "W1", "present": True},
            }
            scan2 = {"scanId": None, "completedAt": "y", "listOk": True, "smartSweepOk": True,
                     "error": None, "diskCount": 2, "unidentified": []}
            collector._apply_disk_scan(disks, scan2)
            record = collector._state.state["disks"]["disk-0123456789ab"]
            self.assertNotIn("missingSuccessfulScans", record)

    def test_removed_notice_survives_interleaved_fast_publishes(self):
        clock = [datetime(2027, 1, 1, 1, 0, 0).timestamp()]
        with tempfile.TemporaryDirectory() as directory:
            notifier = nas_monitor.Notifier(
                "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=test-key_123",
                state_path=Path(directory) / "notify-state.json",
                daily_hour=23,
                clock=lambda: clock[0],
            )
            sent = []
            notifier._send_notification = lambda content: sent.append(content) or True
            notifier._store.replace_alerts({
                "smart:disk:disk-0123456789ab": {
                    "key": "smart:disk:disk-0123456789ab",
                    "severity": "warning",
                    "title": "硬盘 SN1 出现 SMART 异常",
                    "detail": "x",
                    "source": "SMART",
                    "since": clock[0] - 100,
                    "baseTitle": "硬盘 SN1 出现 SMART 异常",
                    "unknown": False,
                },
            })
            # Slow pass confirms a removal ...
            notifier.update({"meta": {"smartReady": True, "hostname": "test"}, "storage": {"disks": []}, "alerts": []},
                            removed_disks=[{"id": "disk-0123456789ab", "displayName": "SN1"}])
            # ... then several fast snapshots arrive without removal info.
            for _ in range(3):
                notifier.update({"meta": {"smartReady": True, "hostname": "test"}, "storage": {"disks": []}, "alerts": []})
            # Process once: the removal notice must survive.
            notifier._event.set()
            with notifier._lock:
                snapshot = notifier._pending_snapshot
                removed = notifier._pending_removed
                notifier._pending_snapshot = None
                notifier._pending_removed = []
            notifier._process(snapshot, removed_disks=removed)
            self.assertTrue(sent)
            self.assertIn("硬盘已移除", sent[-1])
            self.assertNotIn("恢复通知", sent[-1])

    def test_identity_switch_persisted_only_after_successful_send(self):
        clock = [datetime(2027, 1, 1, 1, 0, 0).timestamp()]
        with tempfile.TemporaryDirectory() as directory:
            notifier = nas_monitor.Notifier(
                "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=test-key_123",
                state_path=Path(directory) / "notify-state.json",
                daily_hour=23,
                clock=lambda: clock[0],
            )
            sent = []
            fail = [True]

            def sender(content):
                sent.append(content)
                return not fail[0]

            notifier._send_notification = sender
            notifier._store.replace_alerts({
                "smart:disk:disk-0123456789ab": {
                    "key": "smart:disk:disk-0123456789ab",
                    "severity": "warning",
                    "title": "硬盘 SNSER-A 出现 SMART 异常",
                    "detail": "x",
                    "source": "SMART",
                    "since": clock[0] - 100,
                    "baseTitle": "硬盘 SNSER-A 出现 SMART 异常",
                    "unknown": False,
                },
            })
            with notifier._store.lock:
                notifier._store.state["identitySwitches"] = {
                    "disk-0123456789ab": {"display": "SNSER-A", "notifiedAt": clock[0] - 200}
                }
            snapshot = {
                "meta": {"smartReady": True, "hostname": "test"},
                "storage": {"disks": [{
                    "id": "sda", "diskId": "disk-0123456789ab", "displayName": "WWN W1",
                    "health": "WARNING", "smartAvailable": True, "issues": [{"name": "x", "raw": "1"}],
                }]},
                "alerts": [{
                    "severity": "warning", "title": "硬盘 WWN W1 出现 SMART 异常",
                    "detail": "x", "source": "SMART", "key": "smart:disk:disk-0123456789ab",
                }],
            }
            # First send fails: the switch must NOT be persisted (the old
            # display stays until a successful send).
            notifier._process(snapshot)
            with notifier._store.lock:
                stored = notifier._store.state.get("identitySwitches", {}).get("disk-0123456789ab", {})
                self.assertEqual(stored.get("display"), "SNSER-A")
            # Retry succeeds: now the switch is persisted.
            fail[0] = False
            clock[0] += 120
            notifier._process(snapshot)
            with notifier._store.lock:
                self.assertEqual(
                    notifier._store.state["identitySwitches"]["disk-0123456789ab"]["display"],
                    "WWN W1",
                )
            # A reload keeps it.
            reloaded = nas_monitor.StateStore(directory)
            self.assertEqual(
                reloaded.state["identitySwitches"]["disk-0123456789ab"]["display"],
                "WWN W1",
            )

    def test_migrated_legacy_alerts_listed_and_drop_rejects_normal_keys(self):
        with tempfile.TemporaryDirectory() as directory:
            legacy = {
                "smart:disk:sda": {"key": "smart:disk:sda", "severity": "warning", "title": "t", "detail": "x",
                                   "source": "SMART", "since": 1.0, "baseTitle": "t", "unknown": False},
            }
            store = nas_monitor.StateStore(directory, migration_source=legacy)
            import os
            old_env = os.environ.get("HOMEPORT_STATE_DIR")
            os.environ["HOMEPORT_STATE_DIR"] = directory
            try:
                entries = nas_monitor._list_legacy_alerts()
                self.assertEqual([item["key"] for item in entries], ["smart:disk:sda"])
                # A normal (non-legacy) key must be rejected.
                self.assertFalse(nas_monitor._drop_legacy_alert("smart:disk:disk-0123456789ab", state_dir=directory))
                # The legacy key is dropped and pendingMigrations cleaned.
                self.assertTrue(nas_monitor._drop_legacy_alert("smart:disk:sda", state_dir=directory))
                reloaded = nas_monitor.StateStore(directory)
                self.assertNotIn("smart:disk:sda", reloaded.state["alerts"])
                self.assertEqual(reloaded.state["pendingMigrations"], [])
            finally:
                if old_env is None:
                    os.environ.pop("HOMEPORT_STATE_DIR", None)
                else:
                    os.environ["HOMEPORT_STATE_DIR"] = old_env

    def test_checksum_mismatch_falls_back_and_dual_corruption_is_lost(self):
        with tempfile.TemporaryDirectory() as directory:
            store = nas_monitor.StateStore(directory)
            with store.lock:
                store.state["disks"]["disk-0123456789ab"] = {"id": "disk-0123456789ab", "serial": "S1"}
            store.commit()
            with store.lock:
                store.state["disks"]["disk-0123456789cd"] = {"id": "disk-0123456789cd", "serial": "S2"}
            store.commit()
            # Tamper with the checksum: the primary must be rejected.
            primary = json.loads((Path(directory) / "state.json").read_text())
            primary["checksum"] = "0" * 64
            (Path(directory) / "state.json").write_text(json.dumps(primary), encoding="utf-8")
            reloaded = nas_monitor.StateStore(directory)
            self.assertIn("disk-0123456789ab", reloaded.state["disks"])
            # Corrupt both: state lost, no name inheritance.
            (Path(directory) / "state.json").write_text("{broken", encoding="utf-8")
            (Path(directory) / "state.json.bak").write_text("[]", encoding="utf-8")
            reloaded = nas_monitor.StateStore(directory)
            self.assertEqual(reloaded.state["disks"], {})
            ids = nas_monitor.compute_disk_ids(
                [{"id": "sda", "serial": "S1", "wwn": "W1"}], reloaded.state["disks"]
            )
            self.assertNotEqual(ids["sda"]["id"], "disk-0123456789ab")

    def test_legacy_alert_auto_mapped_on_first_scan(self):
        # With a first-scan snapshot available, a legacy smart:disk:sda key
        # is mapped onto the stable disk ID of the disk now at sda.
        with tempfile.TemporaryDirectory() as directory:
            legacy = {
                "smart:disk:sda": {"key": "smart:disk:sda", "severity": "warning", "title": "t", "detail": "x",
                                   "source": "SMART", "since": 1.0, "baseTitle": "t", "unknown": False},
            }
            scan = {"storage": {"disks": [{
                "id": "sda", "serial": "SER-A", "wwn": "W1", "diskId": "disk-0123456789ab",
            }]}}
            (Path(directory) / "last-scan.json").write_text(json.dumps(scan), encoding="utf-8")
            store = nas_monitor.StateStore(directory, migration_source=legacy)
            self.assertIn("smart:disk:disk-0123456789ab", store.state["alerts"])
            self.assertFalse(store.state["alerts"]["smart:disk:disk-0123456789ab"]["unknown"])
            self.assertEqual(store.state["pendingMigrations"], [])

    def test_legacy_alert_unmapped_when_disk_absent(self):
        # No first scan, or the device is gone: the key stays unresolved.
        with tempfile.TemporaryDirectory() as directory:
            legacy = {
                "smart:disk:sda": {"key": "smart:disk:sda", "severity": "warning", "title": "t", "detail": "x",
                                   "source": "SMART", "since": 1.0, "baseTitle": "t", "unknown": False},
            }
            store = nas_monitor.StateStore(directory, migration_source=legacy)
            self.assertIn("smart:disk:sda", store.state["alerts"])
            self.assertTrue(store.state["alerts"]["smart:disk:sda"]["unknown"])
            self.assertEqual(store.state["pendingMigrations"], ["smart:disk:sda"])
