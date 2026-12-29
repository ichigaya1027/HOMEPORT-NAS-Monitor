#!/usr/bin/env python3
"""Regression tests for static audit findings from v1.2.10 onward."""

from __future__ import annotations

import http.server
import socket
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
        }]
        merged = nas_monitor.merge_pools(fast_pools, slow_pools)
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["health"], "ONLINE")
        self.assertEqual(merged[0]["capacity"], 42)
        self.assertEqual(merged[0]["readBps"], 123)
        self.assertEqual(merged[0]["writeBps"], 456)
        self.assertEqual(merged[0]["errors"], "No known data errors")
        self.assertEqual(merged[0]["datasets"], [{"name": "tank/photos"}])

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
                "https://example.invalid/webhook",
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
            self.assertIn("smart:disk:sda", notifier._state["alerts"])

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
            self.assertEqual(notifier._state["alerts"], {})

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

    def test_zfs_fallback_subtracts_pool_slop(self):
        # Without dataset details, the pool-level slop (1/32) is removed.
        pools = [{"name": "tank", "sizeBytes": 3200, "allocBytes": 400, "freeBytes": 2800, "health": "ONLINE"}]
        result = self._scan([], pools=pools, stats={})
        self.assertEqual(result["totalBytes"], 3100)
        self.assertEqual(result["freeBytes"], 2700)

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
