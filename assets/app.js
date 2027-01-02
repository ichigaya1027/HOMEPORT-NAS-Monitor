/* HOMEPORT NAS Monitor — dashboard logic */
(function () {
  "use strict";

  const $ = function (selector, root) {
    return (root || document).querySelector(selector);
  };
  const $$ = function (selector, root) {
    return Array.from((root || document).querySelectorAll(selector));
  };

  const DEFAULT_REFRESH = 5;
  const WEEKDAYS = ["周日", "周一", "周二", "周三", "周四", "周五", "周六"];
  const DISK_HEALTH = {
    PASSED: { label: "正常", cls: "is-good" },
    WARNING: { label: "注意", cls: "is-warning" },
    FAILED: { label: "故障", cls: "is-critical" },
    UNKNOWN: { label: "未知", cls: "is-unknown" }
  };
  const SERVICE_STATE = {
    running: { label: "运行", cls: "" },
    stopped: { label: "停止", cls: "is-stopped" },
    paused: { label: "暂停", cls: "is-paused" },
    unknown: { label: "未知", cls: "is-paused" }
  };
  const SOURCE_LABELS = {
    SMART: "SMART",
    ZFS: "ZFS",
    THERMAL: "温度",
    MEMORY: "内存",
    UPS: "UPS",
    SYSTEM: "系统",
    STORAGE: "阵列",
    VOLTAGE: "电压",
    OPTICAL: "光模块"
  };

  const params = new URLSearchParams(window.location.search);
  const forcedDemo = params.get("demo") === "1" || params.get("demo") === "true";

  const state = {
    snapshot: null,
    mode: "loading",
    demoReason: null,
    refreshSeconds: DEFAULT_REFRESH,
    countdown: DEFAULT_REFRESH,
    polling: false,
    fetching: false,
    receivedAt: 0,
    lastSync: null,
    selectedPool: null,
    expandedDisks: new Set(),
    diskSignature: "",
    chartId: 0,
    toastTimer: null,
    clockTimer: null,
    resizeTimer: null,
    offlineTicks: 0,
    alertSignature: ""
  };

  /* ------------------------------------------------------------------ */
  /* formatting helpers                                                 */
  /* ------------------------------------------------------------------ */

  function clamp(value, min, max) {
    return Math.min(max, Math.max(min, value));
  }

  function snapshotFreshness() {
    const freshness = state.snapshot && state.snapshot.meta ? state.snapshot.meta.freshness : null;
    return freshness && typeof freshness === "object" ? freshness : null;
  }

  function dataAgeSeconds(useSlow) {
    const freshness = snapshotFreshness();
    const fallback = Math.max(0, Math.round((Date.now() - state.receivedAt) / 1000));
    if (!freshness) return fallback;
    const stamp = useSlow ? freshness.slowAt : (freshness.fastAt || (state.snapshot.meta && state.snapshot.meta.generatedAt));
    const parsed = stamp ? Date.parse(stamp) : NaN;
    if (!Number.isFinite(parsed)) return fallback;
    return Math.max(0, Math.round((Date.now() - parsed) / 1000));
  }

  function number(value, fallback) {
    if (value === null || value === undefined || value === "") return fallback === undefined ? null : fallback;
    const parsed = typeof value === "number" ? value : Number(value);
    return Number.isFinite(parsed) ? parsed : (fallback === undefined ? null : fallback);
  }

  function escapeHtml(value) {
    return String(value === null || value === undefined ? "" : value).replace(/[&<>"']/g, function (char) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[char];
    });
  }

  function icon(name, extraClass) {
    return '<svg class="icon ' + (extraClass || "") + '" aria-hidden="true"><use href="#i-' + name + '"></use></svg>';
  }

  function formatBytes(bytes, digits) {
    const value = number(bytes);
    if (value === null) return "—";
    if (value === 0) return "0 B";
    const units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    let index = 0;
    let next = Math.abs(value);
    while (next >= 1024 && index < units.length - 1) {
      next /= 1024;
      index += 1;
    }
    const places = digits !== undefined ? digits : (next >= 100 ? 1 : next >= 10 ? 1 : 2);
    return next.toFixed(index === 0 ? 0 : places) + " " + units[index];
  }

  function formatCapacityPair(usedBytes, totalBytes) {
    const used = number(usedBytes);
    const total = number(totalBytes);
    if (used === null || total === null || total <= 0) return "—";
    const units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    let index = 0;
    let totalNext = total;
    while (totalNext >= 1024 && index < units.length - 1) {
      totalNext /= 1024;
      index += 1;
    }
    const places = totalNext >= 100 ? 1 : totalNext >= 10 ? 1 : 2;
    const divisor = 1024 ** index;
    return (used / divisor).toFixed(places) + " / " + totalNext.toFixed(places) + " " + units[index];
  }

  function formatRate(bytesPerSecond) {
    const value = number(bytesPerSecond);
    if (value === null) return "—";
    const abs = Math.abs(value);
    if (abs < 1024) return Math.round(value) + " B/s";
    if (abs < 1024 * 1024) return (value / 1024).toFixed(1) + " KiB/s";
    if (abs < 1024 * 1024 * 1024) return (value / 1024 / 1024).toFixed(value >= 10 * 1024 * 1024 ? 0 : 1) + " MiB/s";
    return (value / 1024 / 1024 / 1024).toFixed(2) + " GiB/s";
  }

  function formatPercent(value, digits) {
    const parsed = number(value);
    if (parsed === null) return "—";
    return parsed.toFixed(digits === undefined ? 1 : digits);
  }

  function formatUptime(seconds) {
    const parsed = number(seconds);
    if (parsed === null || parsed < 0) return "—";
    const days = Math.floor(parsed / 86400);
    const hours = Math.floor((parsed % 86400) / 3600);
    const minutes = Math.floor((parsed % 3600) / 60);
    if (days > 0) return days + " 天 " + String(hours).padStart(2, "0") + " 小时";
    if (hours > 0) return hours + " 小时 " + String(minutes).padStart(2, "0") + " 分";
    return Math.max(1, minutes) + " 分钟";
  }

  function formatTime(iso) {
    const date = iso ? new Date(iso) : new Date();
    if (Number.isNaN(date.getTime())) return "—";
    return String(date.getHours()).padStart(2, "0") + ":" + String(date.getMinutes()).padStart(2, "0") + ":" + String(date.getSeconds()).padStart(2, "0");
  }

  function formatShortDate(iso) {
    const date = iso ? new Date(iso) : null;
    if (!date || Number.isNaN(date.getTime())) return "—";
    return (date.getMonth() + 1) + "月" + date.getDate() + "日 " + String(date.getHours()).padStart(2, "0") + ":" + String(date.getMinutes()).padStart(2, "0");
  }

  function formatHours(hours) {
    const value = number(hours);
    if (value === null) return "—";
    return value.toLocaleString("zh-CN") + " h";
  }

  function formatSpeed(mbps) {
    const value = number(mbps);
    if (value === null) return "—";
    if (value >= 1000) return (value / 1000).toFixed(value % 1000 === 0 ? 0 : 1) + " GbE";
    return Math.round(value) + " Mbps";
  }

  function formatWatts(value) {
    const parsed = number(value);
    if (parsed === null) return "—";
    return parsed.toFixed(1) + " W";
  }

  function severityRank(severity) {
    if (severity === "critical") return 3;
    if (severity === "warning") return 2;
    if (severity === "info") return 1;
    return 0;
  }

  function highestSeverity(alerts) {
    let rank = 0;
    let result = "ok";
    (alerts || []).forEach(function (alert) {
      const current = severityRank(alert.severity);
      if (current > rank) {
        rank = current;
        result = alert.severity;
      }
    });
    return result;
  }

  function setText(id, text) {
    const element = document.getElementById(id);
    if (element) element.textContent = text;
  }

  function setWidth(id, percent) {
    const element = document.getElementById(id);
    if (!element) return;
    const value = clamp(number(percent, 0) || 0, 0, 100);
    element.style.width = value.toFixed(1) + "%";
  }

  function setGauge(id, percent) {
    const element = document.getElementById(id);
    if (!element) return;
    const value = clamp(number(percent, 0) || 0, 0, 100);
    const circumference = 2 * Math.PI * 50;
    element.style.strokeDashoffset = String(circumference * (1 - value / 100));
  }

  function gaugeClass(id, percent, warnAt, criticalAt) {
    const element = document.getElementById(id);
    if (!element) return;
    element.classList.remove("is-warning", "is-critical");
    if (number(percent, 0) >= criticalAt) element.classList.add("is-critical");
    else if (number(percent, 0) >= warnAt) element.classList.add("is-warning");
  }

  const TEMP_LIMITS = {
    cpu: [80, 90],
    gpu: [80, 88],
    hdd: [46, 53],
    ssd: [60, 70],
    nvme: [70, 80],
    dimm: [80, 85]
  };

  function severityClass(severity) {
    if (severity === "critical") return "is-critical";
    if (severity === "warning") return "is-warning";
    return "";
  }

  function tempClass(kind, value, severity) {
    if (severity) return severityClass(severity);
    const limits = TEMP_LIMITS[kind];
    if (!limits) return "";
    const v = number(value);
    if (v === null) return "";
    if (v >= limits[1]) return "is-critical";
    if (v >= limits[0]) return "is-warning";
    return "";
  }

  function diskTempClass(type, value, severity) {
    if (severity) {
      if (severity === "critical") return "is-hot";
      if (severity === "warning") return "is-warm";
      return "";
    }
    const kind = type === "NVMe" ? "nvme" : type === "HDD" ? "hdd" : type === "SSD" ? "ssd" : null;
    if (!kind) return "";
    const cls = tempClass(kind, value);
    return cls === "is-critical" ? "is-hot" : cls === "is-warning" ? "is-warm" : "";
  }

  function voltageClass(value, nominal) {    const v = number(value);
    const n = number(nominal);
    if (v === null || n === null || n <= 0) return "";
    const deviation = Math.abs(v - n) / n;
    if (deviation >= 0.10) return "is-critical";
    if (deviation >= 0.05) return "is-warning";
    return "";
  }

  function poolHealthClass(health) {
    const value = String(health || "").toUpperCase();
    if (value === "ONLINE") return "is-online";
    if (value === "DEGRADED" || value === "OFFLINE" || value === "REMOVED") return "is-warning";
    if (value === "FAULTED" || value === "UNAVAIL") return "is-critical";
    return "";
  }

  function poolHealthLabel(health) {
    const value = String(health || "").toUpperCase();
    return {
      ONLINE: "在线",
      DEGRADED: "降级",
      OFFLINE: "离线",
      FAULTED: "故障",
      UNAVAIL: "不可用",
      REMOVED: "已移除"
    }[value] || health || "未知";
  }

  function statusDotClass(severity) {
    if (severity === "critical") return "is-critical";
    if (severity === "warning") return "is-warning";
    if (severity === "offline") return "is-offline";
    return "";
  }

  /* ------------------------------------------------------------------ */
  /* clock                                                              */
  /* ------------------------------------------------------------------ */

  function updateClock() {
    const now = new Date();
    const hh = String(now.getHours()).padStart(2, "0");
    const mm = String(now.getMinutes()).padStart(2, "0");
    const ss = String(now.getSeconds()).padStart(2, "0");
    const clockTime = $("#clockTime");
    if (clockTime) {
      clockTime.innerHTML = hh + ":" + mm + '<span class="clock-seconds">:' + ss + "</span>";
    }
    setText("clockDate", now.getFullYear() + "年" + (now.getMonth() + 1) + "月" + now.getDate() + "日 " + WEEKDAYS[now.getDay()]);
    const offsetMinutes = -now.getTimezoneOffset();
    const sign = offsetMinutes >= 0 ? "+" : "-";
    const offsetHours = Math.floor(Math.abs(offsetMinutes) / 60);
    const offsetRest = Math.abs(offsetMinutes) % 60;
    const zone = "UTC" + sign + String(offsetHours).padStart(2, "0") + (offsetRest ? ":" + String(offsetRest).padStart(2, "0") : "");
    setText("clockZone", zone);
    const zoneElement = $("#clockZone");
    if (zoneElement) {
      zoneElement.title = Intl.DateTimeFormat().resolvedOptions().timeZone || "本地时区";
    }
  }

  function loopClock() {
    updateClock();
    const delay = 1000 - (Date.now() % 1000);
    state.clockTimer = window.setTimeout(loopClock, delay);
  }

  /* ------------------------------------------------------------------ */
  /* theme                                                              */
  /* ------------------------------------------------------------------ */

  function applyTheme(theme, persist) {
    const next = theme === "light" ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    const themeColor = document.querySelector('meta[name="theme-color"]');
    if (themeColor) themeColor.setAttribute("content", next === "light" ? "#edf2f8" : "#080d15");
    const button = $("#themeBtn");
    if (button) button.setAttribute("aria-pressed", next === "light" ? "true" : "false");
    if (persist === false) return;
    try {
      localStorage.setItem("homeport-theme", next);
    } catch (error) {
      /* storage can be unavailable in private mode */
    }
  }

  function initTheme() {
    const requested = params.get("theme");
    if (requested === "light" || requested === "dark") {
      applyTheme(requested, false);
      return;
    }
    let stored = null;
    try {
      stored = localStorage.getItem("homeport-theme");
    } catch (error) {
      stored = null;
    }
    if (stored === "light" || stored === "dark") {
      applyTheme(stored);
      return;
    }
    const prefersLight = window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches;
    applyTheme(prefersLight ? "light" : "dark", false);
  }

  function toggleTheme() {
    const current = document.documentElement.dataset.theme;
    applyTheme(current === "light" ? "dark" : "light");
  }

  /* ------------------------------------------------------------------ */
  /* data fetching                                                      */
  /* ------------------------------------------------------------------ */

  function normalizeSnapshot(raw) {
    const snapshot = raw && typeof raw === "object" ? raw : {};
    snapshot.meta = Object.assign({
      hostname: "nas",
      displayName: "NAS",
      generatedAt: new Date().toISOString(),
      uptimeSeconds: null,
      source: "live",
      collectorMs: null,
      refreshSeconds: DEFAULT_REFRESH
    }, snapshot.meta || {});
    snapshot.system = snapshot.system || {};
    snapshot.system.cpu = snapshot.system.cpu || {};
    snapshot.system.memory = snapshot.system.memory || {};
    snapshot.system.gpu = snapshot.system.gpu || null;
    snapshot.system.network = snapshot.system.network || null;
    snapshot.storage = snapshot.storage || {};
    snapshot.storage.pools = Array.isArray(snapshot.storage.pools) ? snapshot.storage.pools : [];
    snapshot.storage.disks = Array.isArray(snapshot.storage.disks) ? snapshot.storage.disks : [];
    snapshot.storage.arc = snapshot.storage.arc || {};
    snapshot.storage.usage = snapshot.storage.usage || {};
    snapshot.storage.usageStatus = snapshot.storage.usageStatus || {};
    snapshot.storage.usage.objects = Array.isArray(snapshot.storage.usage.objects) ? snapshot.storage.usage.objects : [];
    snapshot.storage.usage.excluded = Array.isArray(snapshot.storage.usage.excluded) ? snapshot.storage.usage.excluded : [];
    snapshot.storage.usage.duplicates = Array.isArray(snapshot.storage.usage.duplicates) ? snapshot.storage.usage.duplicates : [];
    snapshot.storage.usage.diagnostics = Array.isArray(snapshot.storage.usage.diagnostics) ? snapshot.storage.usage.diagnostics : [];
    snapshot.storage.pools.forEach(function (pool) {
      pool.datasets = Array.isArray(pool.datasets) ? pool.datasets : [];
      pool.scan = pool.scan || null;
      pool.readBps = number(pool.readBps);
      pool.writeBps = number(pool.writeBps);
    });
    snapshot.thermal = snapshot.thermal || {};
    snapshot.thermal.sensors = Array.isArray(snapshot.thermal.sensors) ? snapshot.thermal.sensors : [];
    snapshot.thermal.fans = Array.isArray(snapshot.thermal.fans) ? snapshot.thermal.fans : [];
    snapshot.power = snapshot.power || {};
    snapshot.services = Array.isArray(snapshot.services) ? snapshot.services : [];
    snapshot.alerts = Array.isArray(snapshot.alerts) ? snapshot.alerts : [];
    snapshot.history = snapshot.history || {};
    ["cpu", "memory", "arc", "arcSize", "arcMax", "rx", "tx"].forEach(function (key) {
      snapshot.history[key] = Array.isArray(snapshot.history[key]) ? snapshot.history[key].filter(function (v) { return number(v) !== null; }).slice(-60) : [];
    });

    const cpu = snapshot.system.cpu;
    if (!Array.isArray(cpu.perCore)) cpu.perCore = [];
    if (!Array.isArray(cpu.load)) cpu.load = [];

    const memory = snapshot.system.memory;
    if (number(memory.percent) === null && number(memory.totalBytes) && number(memory.usedBytes) !== null) {
      memory.percent = number(memory.usedBytes) / number(memory.totalBytes) * 100;
    }

    const thermal = snapshot.thermal;
    const derivedTemps = [];
    if (number(cpu.temperature) !== null) derivedTemps.push(number(cpu.temperature));
    if (snapshot.system.gpu && number(snapshot.system.gpu.temperature) !== null) derivedTemps.push(number(snapshot.system.gpu.temperature));
    snapshot.storage.disks.forEach(function (disk) {
      if (number(disk.temperature) !== null) derivedTemps.push(number(disk.temperature));
    });
    if (number(thermal.max) === null && derivedTemps.length) thermal.max = Math.max.apply(null, derivedTemps);

    if (!snapshot.storage.smartSummary) {
      const summary = { checked: 0, passed: 0, warnings: 0, failed: 0, unknown: 0, unavailable: 0, standby: 0 };
      snapshot.storage.disks.forEach(function (disk) {
        if (disk.standby === true) {
          summary.standby += 1;
          return;
        }
        if (disk.smartAvailable === false) summary.unavailable += 1;
        else summary.checked += 1;
        if (disk.health === "PASSED") summary.passed += 1;
        else if (disk.health === "WARNING") summary.warnings += 1;
        else if (disk.health === "FAILED") summary.failed += 1;
        else summary.unknown += 1;
      });
      snapshot.storage.smartSummary = summary;
    }

    if (!snapshot.alerts.length) {
      const alerts = [];
      snapshot.storage.disks.forEach(function (disk) {
        if (disk.health === "FAILED") {
          alerts.push({
            severity: "critical",
            title: (disk.displayName || disk.id) + " SMART 检测失败",
            detail: "硬盘可能即将失效，请立即备份数据并更换。",
            source: "SMART"
          });
        } else if (disk.health === "WARNING" && disk.issues && disk.issues.length) {
          alerts.push({
            severity: "warning",
            title: "硬盘 " + (disk.displayName || disk.id) + " 出现 SMART 异常",
            detail: disk.issues.map(function (issue) { return issue.name + " = " + issue.raw; }).join("，"),
            source: "SMART"
          });
        }
      });
      snapshot.storage.pools.forEach(function (pool) {
        if (String(pool.health).toUpperCase() !== "ONLINE") {
          alerts.push({
            severity: String(pool.health).toUpperCase() === "DEGRADED" ? "warning" : "critical",
            title: "存储池 " + pool.name + " 状态 " + pool.health,
            detail: pool.errors || "请检查 zpool status。",
            source: "ZFS"
          });
        }
      });
      snapshot.alerts = alerts;
    }

    return snapshot;
  }

  function useDemo(reason) {
    if (!window.HOMEPORT_DEMO) return;
    state.mode = "demo";
    state.demoReason = reason || "offline";
    state.snapshot = normalizeSnapshot(window.HOMEPORT_DEMO.snapshot());
    state.receivedAt = Date.now();
    state.lastSync = new Date();
    state.refreshSeconds = state.snapshot.meta.refreshSeconds || DEFAULT_REFRESH;
    state.countdown = state.refreshSeconds;
    renderAll();
    updateModeBanner();
  }

  function updateModeBanner() {
    const banner = $("#modeBanner");
    const text = $("#modeBannerText");
    const retry = $("#retryBtn");
    if (!banner || !text || !retry) return;
    const mode = state.mode;
    if (mode === "demo") {
      banner.hidden = false;
      if (state.demoReason === "forced" || state.demoReason === "file") {
        text.textContent = "演示模式：当前使用内置示例数据，可预览全部监控项。";
        retry.hidden = true;
      } else {
        text.textContent = "未连接到 NAS 采集服务，当前显示演示数据。";
        retry.hidden = false;
      }
      return;
    }
    if (mode === "stale") {
      const age = dataAgeSeconds(false);
      banner.hidden = false;
      text.textContent = "采集数据已过期（最后成功 " + age + " 秒前），页面保留最后一次数据，正在自动重试。";
      retry.hidden = false;
      setText("heroSourcePill", "实时数据 · 已过期");
      setText("footerSource", "实时采集 API（已过期）");
      return;
    }
    if (mode === "degraded") {
      const age = dataAgeSeconds(true);
      const freshness = snapshotFreshness();
      const slowAgeText = freshness && freshness.slowAt ? "最后成功 " + age + " 秒前" : "尚无成功采集";
      const host = freshness && freshness.slowError ? "，最近一次失败：" + String(freshness.slowError).slice(0, 80) : "";
      banner.hidden = false;
      text.textContent = "SMART / ZFS 数据已过期（" + slowAgeText + host + "），CPU 与内存仍为实时。";
      retry.hidden = false;
      setText("heroSourcePill", "实时数据 · SMART 已过期");
      setText("footerSource", "实时采集 API（SMART 已过期）");
      return;
    }
    if (mode === "warming") {
      banner.hidden = false;
      text.textContent = "采集器正在预热，CPU / 内存已就绪，SMART 与 ZFS 稍后补齐。";
      retry.hidden = false;
      setText("heroSourcePill", "采集器预热中");
      setText("footerSource", "等待首轮采集");
      return;
    }
    if (mode === "error") {
      banner.hidden = false;
      text.textContent = "无法连接采集服务，且没有可用的演示数据。请检查 nas-monitor 服务或网络。";
      retry.hidden = false;
      setText("heroSourcePill", "无法连接");
      setText("footerSource", "采集中断");
      return;
    }
    banner.hidden = true;
  }

  async function refreshData(manual) {
    if (state.fetching) {
      if (manual) showToast("正在刷新，请稍候");
      return;
    }
    if (forcedDemo) {
      useDemo("forced");
      if (manual) showToast("演示数据已更新");
      return;
    }

    if (!manual && state.mode === "demo" && (state.demoReason === "forced" || state.demoReason === "file")) {
      useDemo(state.demoReason);
      return;
    }

    if (!manual && state.mode === "demo" && state.demoReason === "offline") {
      state.offlineTicks += 1;
      if (state.offlineTicks % 6 !== 0) {
        useDemo("offline");
        return;
      }
    }

    state.fetching = true;
    setRefreshing(true);
    const controller = new AbortController();
    const timeout = window.setTimeout(function () { controller.abort(); }, 6000);
    try {
      const response = await fetch("/api/status", {
        cache: "no-store",
        headers: { Accept: "application/json" },
        signal: controller.signal
      });
      if (!response.ok) {
        let errorPayload = null;
        try {
          errorPayload = await response.json();
        } catch (error) {
          errorPayload = null;
        }
        if (response.status === 503 && errorPayload && String(errorPayload.error || "").indexOf("warming") >= 0) {
          if (state.mode === "demo") {
            state.demoReason = "offline";
          } else {
            state.mode = state.snapshot ? "stale" : "warming";
            state.demoReason = null;
          }
          updateModeBanner();
          updateCountdown();
          if (manual) showToast("采集器正在预热，稍后自动重试");
          return;
        }
        throw new Error("HTTP " + response.status);
      }
      const payload = await response.json();
      if (!payload || !payload.meta) throw new Error("invalid payload");
      state.demoReason = null;
      state.offlineTicks = 0;
      state.snapshot = normalizeSnapshot(payload);
      state.receivedAt = Date.now();
      const freshness = snapshotFreshness();
      if (freshness && freshness.level === "stale") state.mode = "stale";
      else if (freshness && freshness.level === "degraded") state.mode = "degraded";
      else if (freshness && freshness.level === "warming") state.mode = "warming";
      else state.mode = "live";
      state.lastSync = new Date(state.snapshot.meta.generatedAt || Date.now());
      state.refreshSeconds = clamp(number(state.snapshot.meta.refreshSeconds, DEFAULT_REFRESH) || DEFAULT_REFRESH, 2, 60);
      state.countdown = state.refreshSeconds;
      renderAll();
      updateModeBanner();
      if (manual) showToast((state.mode === "stale" || state.mode === "degraded" ? "已刷新（数据未完全更新） · " : "已刷新 · ") + formatTime(state.lastSync));
    } catch (error) {
      if (state.mode === "live" || state.mode === "degraded" || state.mode === "stale" || (state.mode === "warming" && state.snapshot)) {
        state.mode = "stale";
        if (manual) showToast("刷新失败，保留最后一份实时数据");
      } else if (state.mode === "demo") {
        useDemo("offline");
        if (manual) showToast("仍然无法连接，继续显示演示数据");
      } else if (window.HOMEPORT_DEMO) {
        useDemo("offline");
        if (manual) showToast("连接失败，已切换到演示数据");
      } else {
        state.mode = "error";
        if (manual) showToast("连接失败，请检查服务状态");
      }
      updateModeBanner();
      updateCountdown();
    } finally {
      window.clearTimeout(timeout);
      state.fetching = false;
      setRefreshing(false);
    }
  }

  function setRefreshing(active) {
    const button = $("#refreshBtn");
    if (button) {
      button.classList.toggle("is-spinning", Boolean(active));
      button.disabled = Boolean(active);
    }
    const retry = $("#retryBtn");
    if (retry) retry.disabled = Boolean(active);
  }

  function startPolling() {
    window.setInterval(function () {
      updateCountdown();
      if (document.hidden) return;
      state.countdown -= 1;
      if (state.countdown <= 0) {
        state.countdown = state.refreshSeconds;
        refreshData(false);
      }
    }, 1000);

    document.addEventListener("visibilitychange", function () {
      if (!document.hidden) {
        state.countdown = state.refreshSeconds;
        if (state.snapshot && Date.now() - state.receivedAt > state.refreshSeconds * 2000) {
          refreshData(false);
        }
      }
    });
  }

  function updateCountdown() {
    const element = $("#sideNote");
    if (!element) return;
    const seconds = Math.max(0, state.countdown);
    if (state.mode === "loading") {
      element.textContent = "正在连接采集服务…";
    } else if (state.mode === "warming") {
      element.textContent = "采集器预热中 · " + seconds + "s 后重试";
    } else if (state.mode === "stale") {
      element.textContent = "数据已 " + dataAgeSeconds(false) + " 秒未更新 · " + seconds + "s 后重试";
    } else if (state.mode === "degraded") {
      const slowFreshness = snapshotFreshness();
      element.textContent = (slowFreshness && slowFreshness.slowAt ? "SMART / ZFS 已 " + dataAgeSeconds(true) + " 秒未更新" : "SMART / ZFS 尚无成功采集") + " · " + seconds + "s 后重试";
    } else if (state.mode === "error") {
      element.textContent = "连接失败 · " + seconds + "s 后重试";
    } else if (state.mode === "demo") {
      element.textContent = "演示数据每 " + state.refreshSeconds + " 秒更新 · " + seconds + "s 后刷新";
    } else {
      element.textContent = "数据每 " + state.refreshSeconds + " 秒自动刷新 · " + seconds + "s 后更新";
    }
    const button = $("#refreshBtn");
    if (button) {
      button.title = "立即刷新（" + seconds + " 秒后自动刷新）";
    }
  }

  /* ------------------------------------------------------------------ */
  /* render: header / hero / alerts                                     */
  /* ------------------------------------------------------------------ */

  function renderAll() {
    const snapshot = state.snapshot;
    if (!snapshot) return;
    renderHeader();
    renderHero();
    renderAlerts();
    renderPerformance();
    renderConfig();
    renderZfs();
    renderUsage();
    renderThermal();
    renderDisks();
    renderNetwork();
    renderMd();
    renderServices();
    renderDocker();
    renderFooter();
    updateCountdown();
  }

  function renderHeader() {
    const meta = state.snapshot.meta;
    const severity = highestSeverity(state.snapshot.alerts);
    setText("hostName", meta.hostname || "NAS");
    const system = state.snapshot.system;
    const network = system.network;
    setText("hostMeta", [system.os || "Linux", network && network.ip].filter(Boolean).join(" · "));
    const freshness = snapshotFreshness();
    const effectiveSeverity = severity !== "critical" && severity !== "warning" && freshness && freshness.level !== "ok" ? "warning" : severity;
    const dot = $("#headerStatusDot");
    if (dot) dot.className = "status-dot " + statusDotClass(effectiveSeverity);
  }

  function renderHero() {
    const snapshot = state.snapshot;
    const meta = snapshot.meta;
    const cpu = snapshot.system.cpu;
    const memory = snapshot.system.memory;
    const arc = snapshot.storage.arc;
    const thermal = snapshot.thermal;
    const severity = highestSeverity(snapshot.alerts);
    const alertCount = snapshot.alerts.filter(function (alert) { return alert.severity !== "info"; }).length;

    const freshness = snapshotFreshness();
    const freshnessLevel = freshness ? freshness.level : "ok";
    let title = "所有系统运行正常";
    if (state.mode === "loading") title = "正在读取系统状态";
    else if (severity === "critical") title = "系统异常，请立即检查";
    else if (severity === "warning") title = alertCount + " 项需要关注";
    else if (state.mode === "warming") title = "正在读取 SMART / ZFS 数据";
    else if (freshnessLevel === "stale") title = "监控数据已过期";
    else if (freshnessLevel === "degraded") title = "SMART / ZFS 数据已过期";
    else if (severity === "info") title = "系统运行中，部分数据不可用";
    const titleElement = $("#heroTitle");
    if (titleElement) {
      titleElement.innerHTML = escapeHtml(title) + '<span class="title-dot">.</span>';
    }

    const received = state.lastSync || new Date(meta.generatedAt || Date.now());
    setText("heroSubtitle", (meta.hostname || "NAS") + " · 已连续运行 " + formatUptime(meta.uptimeSeconds) + " · 最近同步 " + formatTime(received));

    const statusPill = $("#heroStatusPill");
    if (statusPill) {
      let effective = severity;
      if (severity !== "critical" && severity !== "warning" && (freshnessLevel === "stale" || freshnessLevel === "degraded")) effective = "warning";
      if (freshnessLevel === "warming" && severity !== "critical" && severity !== "warning") effective = "info";
      statusPill.className = "pill " + (effective === "critical" ? "pill--critical" : effective === "warning" ? "pill--warning" : effective === "info" ? "pill--info" : "pill--good");
      statusPill.textContent = effective === "critical" ? "存在异常" : effective === "warning" ? (severity === "critical" || severity === "warning" ? "需要关注" : "数据过期") : effective === "info" ? (freshnessLevel === "warming" ? "预热中" : "数据不完整") : "运行正常";
    }
    const sourcePill = $("#heroSourcePill");
    if (sourcePill) {
      const primaryPool = snapshot.storage.pools[0];
      sourcePill.className = "pill pill--ghost";
      sourcePill.textContent = state.mode === "stale" ? "实时数据 · 已过期"
        : state.mode === "degraded" ? "实时数据 · SMART 已过期"
        : state.mode === "warming" ? "采集器预热中"
        : state.mode === "demo" ? "演示数据"
        : primaryPool ? "ZFS " + poolHealthLabel(primaryPool.health) : "实时数据";
    }

    const cpuUsage = number(cpu.usage);
    const memPercent = number(memory.percent);
    const maxTemp = number(thermal.max);
    const storageUsage = snapshot.storage.usage || {};
    const storageTotal = number(storageUsage.totalBytes);
    const storageUsed = number(storageUsage.usedBytes);
    const storagePercent = number(storageUsage.usedPercent);
    setText("kpiCpu", formatPercent(cpuUsage));
    setText("kpiMem", formatPercent(memPercent));
    setText("kpiStorage", formatCapacityPair(storageUsed, storageTotal));
    setText("kpiTemp", maxTemp === null ? "—" : String(Math.round(maxTemp)));
    setWidth("kpiCpuBar", cpuUsage);
    setWidth("kpiMemBar", memPercent);
    setWidth("kpiStorageBar", storagePercent || 0);
    setWidth("kpiTempBar", maxTemp === null ? 0 : clamp(maxTemp, 0, 100));

    const cpuDetail = [];
    if (number(cpu.cores)) cpuDetail.push(cpu.cores + "C / " + (number(cpu.threads, cpu.cores) || cpu.cores) + "T");
    if (number(cpu.currentGhz)) cpuDetail.push(number(cpu.currentGhz).toFixed(2) + " GHz");
    if (number(cpu.temperature)) cpuDetail.push(cpu.temperature + "°C");
    setText("kpiCpuSub", cpuDetail.join(" · ") || "等待 CPU 信息");

    setText("kpiMemSub", formatBytes(memory.usedBytes) + " / " + formatBytes(memory.totalBytes) + (number(memory.arcBytes) ? " · ARC " + formatBytes(memory.arcBytes) : ""));
    setText("kpiStoragePercent", storagePercent === null ? "—" : formatPercent(storagePercent) + "%");
    setText("kpiStorageFree", storageTotal > 0 ? formatBytes(storageUsage.freeBytes) : "—");

    const tempParts = [];
    if (number(cpu.temperature) !== null) tempParts.push("CPU " + cpu.temperature + "°");
    const dimmTemps = (snapshot.thermal.sensors || []).filter(function (sensor) { return sensor.kind === "dimm" && number(sensor.value) !== null; }).map(function (sensor) { return number(sensor.value); });
    if (dimmTemps.length) tempParts.push("内存 " + Math.max.apply(null, dimmTemps) + "°");
    setText("kpiTempSub", tempParts.join(" · ") || "无温度传感器");
  }

  function announceAlerts(alerts) {
    const signature = alerts.length ? alerts.map(function (alert) { return alert.severity + "|" + alert.title; }).join("；") : "ok";
    if (signature === state.alertSignature) return;
    state.alertSignature = signature;
    const announcer = $("#alertAnnouncer");
    if (!announcer) return;
    const notable = alerts.slice(0, 2);
    announcer.textContent = notable.length
      ? notable.map(function (alert) {
          const label = alert.severity === "critical" ? "严重" : alert.severity === "warning" ? "注意" : "提示";
          return label + "：" + alert.title;
        }).join("；")
      : "所有关键检查项通过";
  }

  function renderAlerts() {
    const container = $("#alertPanel");
    if (!container) return;
    const alerts = state.snapshot.alerts.slice().sort(function (a, b) {
      return severityRank(b.severity) - severityRank(a.severity);
    });
    announceAlerts(alerts);
    if (!alerts.length) {
      container.innerHTML =
        '<div class="alert-panel">' +
          '<div class="alert-ok">' +
            icon("check") +
            '<strong>所有关键检查项通过</strong>' +
            '<span>坏道 · SMART · ZFS · 温度 · 容量</span>' +
            '<span>同步于 ' + escapeHtml(formatTime(state.lastSync)) + "</span>" +
          "</div>" +
        "</div>";
      return;
    }

    const severity = highestSeverity(alerts);
    const panelClass = severity === "critical" ? "alert-panel alert-panel--critical" : severity === "warning" ? "alert-panel alert-panel--warning" : "alert-panel";
    const headIcon = severity === "info" ? "info" : "alert";
    const visible = alerts.slice(0, 4);
    const rows = visible.map(function (alert) {
      const level = alert.severity === "critical" ? "critical" : alert.severity === "info" ? "info" : "warning";
      return (
        '<div class="alert-row alert-row--' + level + '">' +
          '<span class="alert-icon">' + icon(level === "info" ? "info" : "alert") + "</span>" +
          '<div class="alert-row-copy">' +
            '<div class="alert-title">' + escapeHtml(alert.title || "系统提示") + "</div>" +
            '<div class="alert-detail">' + escapeHtml(alert.detail || "") + "</div>" +
          "</div>" +
          '<span class="alert-source">' + escapeHtml(SOURCE_LABELS[alert.source] || alert.source || "系统") + "</span>" +
        "</div>"
      );
    }).join("");

    const headLabel = severity === "critical" ? "发现需要立即处理的异常" : severity === "warning" ? "发现需要关注的项目" : "系统提示";
    container.innerHTML =
      '<div class="' + panelClass + '">' +
        '<div class="alert-panel-head ' + (severity === "warning" || severity === "critical" ? "" : severity === "info" ? "is-info" : "is-ok") + '">' +
          icon(headIcon) +
          "<span>" + escapeHtml(headLabel) + "</span>" +
          '<span class="alert-count">' + alerts.length + " 项</span>" +
        "</div>" +
        '<div class="alert-rows">' + rows + "</div>" +
      "</div>";
  }

  /* ------------------------------------------------------------------ */
  /* render: performance                                                */
  /* ------------------------------------------------------------------ */

  function renderPerformance() {
    const cpu = state.snapshot.system.cpu;
    const memory = state.snapshot.system.memory;
    const cpuUsage = number(cpu.usage);
    const memPercent = number(memory.percent);

    setText("cpuUsage", formatPercent(cpuUsage));
    setText("memUsage", formatPercent(memPercent));
    setGauge("cpuGaugeArc", cpuUsage);
    setGauge("memGaugeArc", memPercent);
    gaugeClass("cpuGaugeArc", cpuUsage, 80, 92);
    gaugeClass("memGaugeArc", memPercent, 90, 95);

    const cpuCaption = [];
    if (number(cpu.temperature) !== null) cpuCaption.push(cpu.temperature + "°C");
    if (number(cpu.cores)) cpuCaption.push(cpu.cores + "C / " + (number(cpu.threads, cpu.cores) || cpu.cores) + "T");
    setText("cpuGaugeSub", cpuCaption.join(" · ") || "CPU 负载");
    setText("memGaugeSub", formatBytes(memory.usedBytes) + " / " + formatBytes(memory.totalBytes));

    const load = Array.isArray(cpu.load) ? cpu.load : [];
    setText("loadAvg", load.length ? load.slice(0, 3).map(function (v) { return number(v, 0).toFixed(2); }).join(" / ") : "—");
    setText("cpuFreq", number(cpu.currentGhz) !== null ? number(cpu.currentGhz).toFixed(2) + " GHz" : number(cpu.maxGhz) !== null ? "最高 " + number(cpu.maxGhz).toFixed(1) + " GHz" : "—");
    setText("processCount", number(cpu.processes) !== null ? number(cpu.processes).toLocaleString("zh-CN") : "—");
    const swapUsed = number(memory.swapUsedBytes);
    const swapTotal = number(memory.swapTotalBytes);
    setText("swapUse", swapTotal ? (swapUsed ? formatBytes(swapUsed) : "未使用") + " / " + formatBytes(swapTotal) : "未启用");

    const status = $("#perfState");
    if (status) {
      const level = cpuUsage >= 92 ? "is-critical" : cpuUsage >= 80 ? "is-warning" : "is-good";
      status.className = "state-pill " + level;
      status.textContent = cpuUsage >= 92 ? "高负载" : cpuUsage >= 80 ? "负载偏高" : "运行正常";
    }

    const perCore = Array.isArray(cpu.perCore) ? cpu.perCore : [];
    const coreGrid = $("#coreGrid");
    if (coreGrid) {
      if (perCore.length) {
        coreGrid.innerHTML = perCore.map(function (value, index) {
          const usage = clamp(number(value, 0), 0, 100);
          const level = usage >= 85 ? "is-hot" : usage >= 65 ? "is-high" : usage >= 35 ? "is-mid" : "";
          return '<span class="core ' + level + '" title="核心 ' + (index + 1) + " · " + usage.toFixed(0) + '%"><i style="height:' + usage.toFixed(1) + '%"></i></span>';
        }).join("");
        const average = perCore.reduce(function (sum, value) { return sum + (number(value, 0) || 0); }, 0) / perCore.length;
        setText("coreMeta", perCore.length + " 线程 · 平均 " + average.toFixed(1) + "%");
      } else {
        coreGrid.innerHTML = '<p class="disk-unavailable">采集器未提供核心级负载。</p>';
        setText("coreMeta", "—");
      }
    }

    const history = state.snapshot.history;
    const cpuHistory = history.cpu;
    const memHistory = history.memory;
    renderLineChart($("#perfChart"), [
      { values: cpuHistory, color: "var(--accent)", fill: true },
      { values: memHistory, color: "var(--blue)", fill: false }
    ], { min: 0, max: 100, grid: [0.25, 0.5, 0.75], label: "CPU 与内存使用率趋势" });
  }

  /* ------------------------------------------------------------------ */
  /* render: machine configuration                                      */
  /* ------------------------------------------------------------------ */

  function renderConfig() {
    const system = state.snapshot.system;
    const cpu = system.cpu;
    const memory = system.memory;
    const gpu = system.gpu;
    const network = system.network;
    const disks = state.snapshot.storage.disks;

    const rows = [];
    rows.push({
      label: "处理器",
      icon: "cpu",
      value: cpu.model || "—",
      sub: [
        number(cpu.cores) ? cpu.cores + " 核 / " + (number(cpu.threads, cpu.cores) || cpu.cores) + " 线程" : null,
        number(cpu.maxGhz) ? number(cpu.maxGhz).toFixed(1) + " GHz 加速" : null
      ].filter(Boolean).join(" · ") || "—"
    });
    if (gpu) {
      rows.push({
        label: "显卡",
        icon: "chip",
        value: gpu.name || "GPU",
        sub: [
          gpu.vendor || null,
          number(gpu.memoryTotalBytes) ? formatBytes(gpu.memoryTotalBytes) + " 显存" : null,
          number(gpu.usage) !== null ? "占用 " + gpu.usage + "%" : null,
          gpu.driver ? "驱动 " + gpu.driver : null
        ].filter(Boolean).join(" · ") || "—"
      });
    }
    rows.push({
      label: "内存",
      icon: "memory",
      value: [formatBytes(memory.totalBytes), memory.type].filter(Boolean).join(" "),
      sub: memory.modules ? memory.modules + " 条 · 可用 " + formatBytes(memory.availableBytes) : "可用 " + formatBytes(memory.availableBytes)
    });
    rows.push({
      label: "主板",
      icon: "server",
      value: system.board || "—",
      sub: system.bios || system.boardVendor || "—"
    });
    rows.push({
      label: "系统",
      icon: "server",
      value: system.os || "Linux",
      sub: [system.kernel || null, system.arch || null].filter(Boolean).join(" · ") || "—"
    });
    const diskModels = [];
    disks.forEach(function (disk) {
      const model = String(disk.model || "").trim();
      if (model && model.toLowerCase() !== "unknown" && diskModels.indexOf(model) === -1) {
        diskModels.push(model);
      }
    });
    rows.push({
      label: "硬盘",
      icon: "drive",
      value: disks.length ? disks.length + " 块硬盘" : "未检测到硬盘",
      sub: disks.length ? (diskModels.join(" · ") || "型号未知") : "—"
    });
    rows.push({
      label: "网络",
      icon: "network",
      value: network && network.iface ? network.iface + " · " + formatSpeed(network.speedMbps) : "—",
      sub: network && network.ip ? network.ip : "—"
    });

    const list = $("#configList");
    if (list) {
      list.innerHTML = rows.map(function (row) {
        return (
          '<div class="config-row">' +
            '<span class="config-label">' + icon(row.icon) + escapeHtml(row.label) + "</span>" +
            '<div class="config-value"><strong title="' + escapeHtml(row.value) + '">' + escapeHtml(row.value) + "</strong><small>" + escapeHtml(row.sub) + "</small></div>" +
          "</div>"
        );
      }).join("");
    }
    const collector = number(state.snapshot.meta.collectorMs);
    const slow = number(state.snapshot.meta.slowMs);
    const modeLabel = state.mode === "live" ? "实时数据" : state.mode === "stale" ? "数据已过期" : state.mode === "degraded" ? "SMART / ZFS 已过期" : state.mode === "warming" ? "预热中" : "演示数据";
    setText("configFoot", "采集 " + (collector !== null ? collector + " ms" : "—") + (slow !== null ? " · SMART " + slow + " ms" : "") + " · " + modeLabel);
  }

  /* ------------------------------------------------------------------ */
  /* render: ZFS                                                        */
  /* ------------------------------------------------------------------ */

  function renderZfs() {
    const pools = state.snapshot.storage.pools;
    const arc = state.snapshot.storage.arc;
    const tabs = $("#poolTabs");

    if (tabs) {
      if (pools.length > 1) {
        if (!pools.some(function (pool) { return pool.name === state.selectedPool; })) {
          state.selectedPool = pools[0].name;
        }
        tabs.innerHTML = pools.map(function (pool) {
          const active = pool.name === state.selectedPool;
          return '<button class="pool-tab ' + (active ? "is-active" : "") + '" type="button" role="tab" aria-selected="' + active + '" aria-controls="poolPanel" tabindex="' + (active ? "0" : "-1") + '" data-pool="' + escapeHtml(pool.name) + '">' + escapeHtml(pool.name) + "</button>";
        }).join("");
      } else {
        state.selectedPool = pools[0] ? pools[0].name : null;
        tabs.innerHTML = "";
      }
    }

    const pool = pools.find(function (item) { return item.name === state.selectedPool; }) || pools[0] || null;
    if (!pool) {
      setText("poolName", "未检测到 ZFS");
      setText("poolRaidLevel", "—");
      const badge = $("#poolHealthBadge");
      if (badge) {
        badge.className = "health-badge";
        badge.textContent = "N/A";
      }
      setText("poolFrag", "—");
      setText("poolDedup", "—");
      setText("poolReadBps", "—");
      setText("poolWriteBps", "—");
      setText("scrubStatus", "—");
      const errors = $("#poolErrors");
      if (errors) errors.innerHTML = icon("info") + "<span>采集器未返回 ZFS 存储池信息。</span>";
      const datasets = $("#datasetRows");
      if (datasets) datasets.innerHTML = '<p class="disk-unavailable">未检测到可用的 ZFS 数据集。</p>';
    } else {
      setText("poolName", pool.name);
      setText("poolRaidLevel", pool.raidLevel || "未知");
      const badge = $("#poolHealthBadge");
      if (badge) {
        badge.className = "health-badge " + poolHealthClass(pool.health);
        badge.textContent = poolHealthLabel(pool.health);
        badge.title = "ZFS 状态：" + (pool.health || "UNKNOWN");
      }
      setText("poolFrag", number(pool.fragmentation) === null ? "—" : formatPercent(pool.fragmentation, 0) + "%");
      setText("poolDedup", number(pool.dedupRatio) === null ? "—" : number(pool.dedupRatio).toFixed(2) + "x");
      setText("poolReadBps", formatRate(pool.readBps));
      setText("poolWriteBps", formatRate(pool.writeBps));
      setText("scrubStatus", scrubText(pool.scan));

      const scanErrors = pool.scan && number(pool.scan.errors) ? number(pool.scan.errors) : 0;
      const errorText = pool.errors || "暂无错误信息";
      const poolOnline = String(pool.health || "").toUpperCase() === "ONLINE";
      const clean = poolOnline && /no known data errors|no errors/i.test(errorText) && scanErrors === 0;
      const note = $("#poolErrors");
      if (note) {
        note.className = "inline-note" + (clean ? "" : " is-warning");
        const statusText = pool.status || pool.action || "";
        const noteText = clean
          ? "无已知数据错误 · 上次数据校验通过"
          : scanErrors > 0
            ? "上次数据校验发现 " + scanErrors + " 个错误"
            : (statusText || errorText);
        note.innerHTML = icon(clean ? "shield" : "alert") + "<span>" + escapeHtml(noteText) + "</span>";
      }

      const datasets = $("#datasetRows");
      if (datasets) {
        const sorted = pool.datasets.slice().sort(function (a, b) { return (number(b.usedBytes, 0) || 0) - (number(a.usedBytes, 0) || 0); }).slice(0, 6);
        if (sorted.length) {
          datasets.innerHTML = sorted.map(function (dataset) {
            return (
              '<div class="dataset-row">' +
                '<div class="dataset-name"><strong title="' + escapeHtml(dataset.name) + '">' + escapeHtml(dataset.name) + "</strong><span>" + escapeHtml(dataset.mountpoint || "—") + "</span></div>" +
                '<span class="dataset-size">' + escapeHtml(formatBytes(dataset.usedBytes)) + "</span>" +
                '<span class="dataset-comp">' + escapeHtml(dataset.compression || "—") + "</span>" +
              "</div>"
            );
          }).join("");
        } else {
          datasets.innerHTML = '<p class="disk-unavailable">' + (state.snapshot.meta.smartReady === false ? "正在读取 ZFS 数据集…" : "该存储池暂无可展示的数据集。") + "</p>";
        }
      }
    }

    const arcHit = number(arc.hitRate);
    setText("arcHit", arcHit === null ? "—" : formatPercent(arcHit));
    setGauge("arcGaugeArc", arcHit || 0);
    setText("arcSize", formatBytes(arc.sizeBytes));
    setText("arcMax", formatBytes(arc.maxBytes));
    setText("arcDataHit", number(arc.dataHitRate) === null ? "—" : formatPercent(arc.dataHitRate) + "%");
    setText("arcMetaHit", number(arc.metadataHitRate) === null ? "—" : formatPercent(arc.metadataHitRate) + "%");

    renderArcTrend();
  }

  function renderArcTrend() {
    const history = state.snapshot.history;
    const arc = state.snapshot.storage.arc;
    const hitValues = history.arc;
    const sizeValues = history.arcSize;
    const maxValues = history.arcMax;
    const hitNow = hitValues.length ? hitValues[hitValues.length - 1] : number(arc.hitRate);
    const sizeNow = sizeValues.length ? sizeValues[sizeValues.length - 1] : number(arc.sizeBytes);
    const maxNow = maxValues.length ? maxValues[maxValues.length - 1] : number(arc.maxBytes);
    setText("arcHitNow", hitNow === null ? "—" : formatPercent(hitNow) + "%");
    setText("arcUsedLimit", formatBytes(sizeNow) + " / " + formatBytes(maxNow));
    const minutes = Math.max(1, Math.round(state.refreshSeconds));
    setText("arcTrendWindow", "近 " + minutes + " 分钟");

    renderLineChart($("#arcHitChart"), [
      { values: hitValues, color: "var(--violet)", fill: true }
    ], { min: 0, max: 100, grid: [0.25, 0.5, 0.75], label: "ARC 命中率趋势" });

    const sizeMax = Math.max(number(maxNow, 0) || 0, sizeValues.reduce(function (top, value) { return Math.max(top, number(value, 0) || 0); }, 0));
    renderLineChart($("#arcSizeChart"), [
      { values: sizeValues, color: "var(--blue)", fill: true }
    ], { min: 0, max: sizeMax || 1, grid: [0.5], label: "ARC 缓存占用趋势" });
  }

  function scrubText(scan) {
    if (!scan) return "未记录";
    const stateText = String(scan.state || "").toUpperCase();
    const typeLabel = String(scan.type || "").toLowerCase() === "resilver" ? "重建" : "数据校验";
    if (stateText.indexOf("PROGRESS") >= 0 || stateText.indexOf("SCANNING") >= 0) {
      return typeLabel + " 进行中" + (number(scan.progress) !== null ? " · " + formatPercent(scan.progress, 0) + "%" : "");
    }
    if (scan.endedAt) {
      const errors = number(scan.errors, 0) || 0;
      return formatShortDate(scan.endedAt) + " · " + errors + " 错误";
    }
    return typeLabel + " 完成";
  }

  /* ------------------------------------------------------------------ */
  /* render: generic storage objects                                    */
  /* ------------------------------------------------------------------ */

  function renderUsage() {
    const usage = state.snapshot.storage.usage || {};
    const usageStatus = state.snapshot.storage.usageStatus || {};
    const objects = Array.isArray(usage.objects) ? usage.objects : [];
    const list = $("#usageList");
    if (!list) return;
    const status = String(usageStatus.status || "ok");
    let meta = objects.length ? objects.length + " 个对象" : "—";
    if (status === "error") {
      meta += objects.length ? " · 扫描失败，显示上次有效数据" : " · 扫描失败";
    } else if (status === "warming") {
      meta = objects.length ? meta + " · 扫描中" : "扫描中…";
    }
    setText("usageMeta", meta);
    const statusEl = $("#usageStatus");
    if (statusEl) {
      if (status === "error") {
        const last = usageStatus.lastSuccessAt ? "，上次成功 " + formatTime(usageStatus.lastSuccessAt) : "，暂无有效数据";
        statusEl.textContent = "存储扫描失败" + last +
          (usageStatus.error ? "：" + usageStatus.error : "");
        statusEl.hidden = false;
      } else if (status === "warming") {
        statusEl.textContent = "首次存储扫描尚未完成，稍后自动刷新。";
        statusEl.hidden = false;
      } else if (usageStatus.stale) {
        statusEl.textContent = "存储数据可能已过期" +
          (usageStatus.ageSeconds !== null && usageStatus.ageSeconds !== undefined
            ? "（" + Math.round(usageStatus.ageSeconds) + " 秒前更新）" : "");
        statusEl.hidden = false;
      } else {
        statusEl.textContent = "";
        statusEl.hidden = true;
      }
    }

    if (!objects.length) {
      list.innerHTML = '<p class="disk-unavailable">' +
        (usage.diagnostics && usage.diagnostics.length
          ? "暂无可展示的存储对象；扫描诊断：" + escapeHtml(usage.diagnostics[0].detail || usage.diagnostics[0].code || "未知")
          : "暂无可展示的存储对象。") +
        "</p>";
      return;
    }

    list.innerHTML = objects.map(function (item) {
      const fsType = String(item.fsType || item.kind || "");
      const label = item.typeLabel || (fsType ? fsType.toUpperCase() : "未知");
      const name = item.displayName || item.name || item.mountpoint || "存储对象";
      const targets = Array.isArray(item.mountpoints) ? item.mountpoints : (item.mountpoint ? [item.mountpoint] : []);
      const mountText = targets.length
        ? targets.slice(0, 2).join(" · ") + (targets.length > 2 ? " · 另 " + (targets.length - 2) + " 个挂载点" : "")
        : (item.kind === "zfs" ? "ZFS 池" : "未挂载");
      const layers = Array.isArray(item.layers) ? item.layers.filter(Boolean) : [];
      const layerText = layers.length > 1 ? layers.join(" → ") : (layers[0] || mountText);
      const used = number(item.usedBytes);
      const total = number(item.totalBytes);
      const available = number(item.availableBytes, total !== null && used !== null ? total - used : null);
      const percent = number(item.usedPercent, used !== null && total ? used / total * 100 : null);
      const level = percent !== null && percent >= 95 ? "is-critical" : percent !== null && percent >= 85 ? "is-warning" : "";
      return (
        '<div class="usage-row">' +
          '<div class="usage-main">' +
            '<div class="usage-name"><span>' + escapeHtml(name) + "</span></div>" +
            '<div class="usage-sub">' + escapeHtml(mountText) + "</div>" +
          "</div>" +
          '<span class="usage-type">' + escapeHtml(label) + "</span>" +
          '<div class="usage-capacity">' +
            '<div class="usage-pair"><span>' + escapeHtml(formatCapacityPair(used, total)) + "</span>" +
              '<span>可用 <strong>' + escapeHtml(formatBytes(available)) + "</strong></span></div>" +
            '<div class="usage-track"><span class="' + level + '" style="width:' + clamp(percent || 0, 0, 100).toFixed(1) + '%"></span></div>' +
          "</div>" +
          '<span class="usage-percent">' + (percent === null ? "—" : escapeHtml(formatPercent(percent)) + "%") + "</span>" +
          '<div class="usage-sub usage-layers">' + escapeHtml(layerText) + "</div>" +
        "</div>"
      );
    }).join("");
  }

  /* ------------------------------------------------------------------ */
  /* render: thermal                                                    */
  /* ------------------------------------------------------------------ */

  function renderThermal() {
    const thermal = state.snapshot.thermal;
    const sensors = thermal.sensors.slice();
    const max = number(thermal.max);
    setText("thermalMax", max === null ? "—" : String(Math.round(max)));

    let level = "";
    let levelKnown = false;
    sensors.forEach(function (sensor) {
      const sensorLevel = tempClass(sensor.kind, sensor.value, sensor.severity);
      if (sensorLevel || sensor.severity || TEMP_LIMITS[sensor.kind]) levelKnown = true;
      if (sensorLevel === "is-critical") level = "critical";
      else if (sensorLevel === "is-warning" && level !== "critical") level = "warning";
    });
    if (levelKnown && !level) level = "good";
    if (!levelKnown) {
      const cpuSeverity = tempClass("cpu", state.snapshot.system.cpu.temperature, state.snapshot.system.cpu.tempSeverity);
      if (cpuSeverity) {
        levelKnown = true;
        level = cpuSeverity === "is-critical" ? "critical" : cpuSeverity === "is-warning" ? "warning" : "good";
      }
    }
    const badge = $("#thermalBadge");
    if (badge) {
      badge.className = "state-pill " + (level === "critical" ? "is-critical" : level === "warning" ? "is-warning" : level === "good" ? "is-good" : "");
      badge.textContent = !sensors.length ? "无数据" : !levelKnown ? "温度未知" : level === "critical" ? "温度过高" : level === "warning" ? "温度偏高" : "温度正常";
    }

    const cpuTemp = number(state.snapshot.system.cpu.temperature);
    const gpu = state.snapshot.system.gpu;
    const gpuTemp = gpu && gpu.discrete === true ? number(gpu.temperature) : null;
    const dimmTemps = (thermal.sensors || []).filter(function (sensor) { return sensor.kind === "dimm" && number(sensor.value) !== null; }).map(function (sensor) { return number(sensor.value); });
    const hint = [];
    if (cpuTemp !== null) hint.push("CPU " + Math.round(cpuTemp) + "°C");
    if (gpuTemp !== null) hint.push("独立显卡 " + Math.round(gpuTemp) + "°C");
    if (dimmTemps.length) hint.push("内存 " + Math.max.apply(null, dimmTemps) + "°C");
    setText("thermalHint", hint.length ? hint.join(" · ") : "等待传感器数据");

    const sensorList = $("#sensorRows");
    if (sensorList) {
      if (sensors.length) {
        sensorList.innerHTML = sensors.map(function (sensor) {
          const value = number(sensor.value);
          const maxValue = number(sensor.max, 100) || 100;
          const pct = value === null ? 0 : clamp(value / maxValue * 100, 0, 100);
          const cls = tempClass(sensor.kind, value, sensor.severity);
          const dotClass = cls === "is-critical" ? "is-red" : cls === "is-warning" ? "is-amber" : sensor.kind === "gpu" || sensor.kind === "dimm" ? "is-blue" : "";
          return (
            '<div class="sensor-row">' +
              '<span class="sensor-name"><i class="sensor-dot ' + dotClass + '"></i>' + escapeHtml(sensor.label) + "</span>" +
              '<span class="sensor-reading">' + (value === null ? "—" : Math.round(value)) + "<small>°C</small></span>" +
              '<span class="sensor-bar"><span class="' + cls + '" style="width:' + pct.toFixed(1) + '%"></span></span>' +
            "</div>"
          );
        }).join("");
      } else {
        sensorList.innerHTML = '<p class="disk-unavailable">未检测到温度传感器。请确认 hwmon 驱动已加载。</p>';
      }
    }

    const fans = thermal.fans;
    const fanList = $("#fanRows");
    setText("fanCount", fans.length ? fans.length + " 路" : "未检测到");
    if (fanList) {
      fanList.innerHTML = fans.length ? fans.map(function (fan) {
        return '<div class="fan-row">' + icon("fan") + "<span>" + escapeHtml(fan.label) + "</span><strong>" + (number(fan.rpm) === null ? "—" : Math.round(fan.rpm).toLocaleString("zh-CN") + " RPM") + "</strong></div>";
      }).join("") : '<p class="disk-unavailable">未检测到风扇转速传感器。</p>';
    }

    const voltages = Array.isArray(thermal.voltages) ? thermal.voltages : [];
    const voltageSection = $("#voltageSection");
    if (voltageSection) {
      voltageSection.hidden = !voltages.length;
      if (voltages.length) {
        setText("voltageMeta", voltages.length + " 路");
        const voltageRows = $("#voltageRows");
        if (voltageRows) {
          voltageRows.innerHTML = voltages.map(function (voltage) {
            const cls = voltageClass(voltage.value, voltage.nominal);
            const value = number(voltage.value);
            return '<div class="voltage-item ' + cls + '"><span>' + escapeHtml(voltage.label) + "</span><strong>" + (value === null ? "—" : value.toFixed(2) + " V") + "</strong></div>";
          }).join("");
        }
      }
    }

    const power = state.snapshot.power || {};
    const powerGrid = $("#powerGrid");
    if (powerGrid) powerGrid.classList.toggle("is-no-gpu", !gpu);
    $$(".gpu-power-item").forEach(function (item) { item.hidden = !gpu; });
    const cpuPower = number(power.cpuPackageWatts);
    setText("cpuPower", cpuPower === null ? "—" : cpuPower.toFixed(1) + " W");
    const gpuPower = gpu ? number(gpu.powerWatts) : null;
    setText("gpuPower", gpuPower === null ? "—" : gpuPower.toFixed(1) + " W");
    const gpuUsage = gpu ? number(gpu.usage) : null;
    setText("gpuUsage", gpuUsage === null ? "—" : gpuUsage.toFixed(0) + "%");
    const encoder = gpu ? number(gpu.encoderUsage) : null;
    const decoder = gpu ? number(gpu.decoderUsage) : null;
    setText("gpuCodec", encoder === null && decoder === null ? "—" : "编码 " + (encoder === null ? "—" : encoder + "%") + " / 解码 " + (decoder === null ? "—" : decoder + "%"));

    const ups = state.snapshot.power && state.snapshot.power.ups;
    const upsStrip = $("#upsStrip");
    if (upsStrip) {
      if (ups) {
        upsStrip.hidden = false;
        setText("upsModel", ups.model || "UPS");
        const online = String(ups.status || "").toLowerCase() === "online";
        setText("upsStatus", online ? "市电供电" : "电池供电");
        const upsStatus = $("#upsStatus");
        if (upsStatus) upsStatus.style.color = online ? "" : "var(--amber)";
        setText("upsLoad", "负载 " + (number(ups.loadPercent) === null ? "—" : formatPercent(ups.loadPercent, 0) + "%"));
        setText("upsRuntime", "续航 " + (number(ups.runtimeMinutes) === null ? "—" : Math.round(ups.runtimeMinutes) + " 分"));
      } else {
        upsStrip.hidden = true;
      }
    }
  }

  /* ------------------------------------------------------------------ */
  /* render: disks                                                      */
  /* ------------------------------------------------------------------ */

  function renderDisks() {
    const disks = state.snapshot.storage.disks;
    const summary = state.snapshot.storage.smartSummary || {};
    const checked = number(summary.checked, disks.length) || 0;
    const passed = number(summary.passed, 0) || 0;
    const warnings = number(summary.warnings, 0) || 0;
    const failed = number(summary.failed, 0) || 0;
    const unknown = number(summary.unknown, 0) || 0;
    const unavailable = number(summary.unavailable, 0) || 0;
    const standby = number(summary.standby, 0) || 0;

    const warming = state.snapshot.meta.smartReady === false;
    const summaryEl = $("#smartSummary");
    if (summaryEl) {
      const parts = [warming && !disks.length ? '<span class="pill pill--ghost">SMART 检测中</span>' : '<span class="pill pill--ghost">' + checked + " 块已检测</span>"];
      if (standby) parts.push('<span class="pill pill--ghost">' + standby + " 待机</span>");
      if (passed) parts.push('<span class="pill pill--good">' + passed + " 正常</span>");
      if (warnings) parts.push('<span class="pill pill--warning">' + warnings + " 关注</span>");
      if (failed) parts.push('<span class="pill pill--critical">' + failed + " 故障</span>");
      if (unknown) parts.push('<span class="pill pill--warning">' + unknown + " 未知</span>");
      if (unavailable) parts.push('<span class="pill pill--ghost">' + unavailable + " 不可用</span>");
      summaryEl.innerHTML = parts.join("");
    }

    const issueDisks = disks.filter(function (disk) { return disk.issues && disk.issues.length; });
    const failedDisks = disks.filter(function (disk) { return disk.health === "FAILED"; });
    const banner = $("#smartBanner");
    if (banner) {
      if (issueDisks.length || failedDisks.length) {
        const critical = failedDisks.length > 0;
        const disk = failedDisks[0] || issueDisks[0];
        const items = (disk.issues || []).slice(0, 2).map(function (issue) {
          return (issue.code ? issue.code + " " : "") + issue.name + " = " + issue.raw;
        }).join(" · ");
        banner.hidden = false;
        banner.className = "smart-banner" + (critical ? " is-critical" : "");
        banner.innerHTML = icon("alert") + "<div><strong>" + escapeHtml(disk.displayName || disk.id) + (critical ? " 存在严重 SMART 异常" : " 发现 SMART 异常") + "</strong><span>" + escapeHtml(items || "请展开硬盘详情查看关键属性。") + "</span></div>";
      } else {
        banner.hidden = true;
        banner.innerHTML = "";
      }
    }

    // Cover every displayed field, including raw SMART values, self-test
    // results and history entries; counting arrays can miss value-only updates.
    const signature = state.mode + "|" + JSON.stringify(disks);
    const focusedDisk = document.activeElement && document.activeElement.getAttribute && document.activeElement.getAttribute("data-disk-id");
    const list = $("#diskList");
    if (!list) return;

    if (signature === state.diskSignature && list.dataset.rendered === "1") return;
    state.diskSignature = signature;

    const html = disks.length ? disks.map(function (disk) {
      const health = DISK_HEALTH[disk.health] || DISK_HEALTH.UNKNOWN;
      const isStandby = disk.standby === true;
      const smartUnavailable = disk.smartAvailable === false && !isStandby;
      const expanded = state.expandedDisks.has(disk.id);
      const detailId = "disk-detail-" + String(disk.id).replace(/[^a-zA-Z0-9_-]/g, "-");
      const temp = number(disk.temperature);
      const typeIcon = disk.type === "NVMe" ? "chip" : "drive";
      const historyCount = Array.isArray(disk.history) ? disk.history.length : 0;
      const smartTitle = isStandby
        ? "硬盘处于待机，未唤醒；本次未读取 SMART"
        : smartUnavailable
        ? "SMART 数据不可用"
        : disk.health === "PASSED"
          ? (historyCount ? "关键指标正常，" + historyCount + " 条历史记录见详情" : "关键 SMART 指标正常")
          : disk.health === "UNKNOWN"
            ? "SMART 健康状态未知，请展开查看"
            : "关键 SMART 指标异常，请展开查看";
      return (
        '<div class="disk-wrap" role="listitem" data-disk-wrap="' + escapeHtml(disk.id) + '">' +
          '<button class="disk-row" type="button" data-disk-id="' + escapeHtml(disk.id) + '" aria-expanded="' + expanded + '" aria-controls="' + escapeHtml(detailId) + '">' +
            '<span class="disk-model">' +
              '<span class="disk-type-icon">' + icon(typeIcon) + "</span>" +
              '<span class="disk-model-copy"><strong>' + escapeHtml(disk.displayName || disk.id) + " · " + escapeHtml(disk.model || "Unknown") + "</strong><span>" + escapeHtml((disk.serial || "SN —") + " · " + formatBytes(disk.sizeBytes)) + "</span></span>" +
            "</span>" +
            '<span class="disk-role">' + escapeHtml(disk.role || "—") + "<em>" + escapeHtml(disk.pool || "—") + "</em></span>" +
            '<span class="disk-temp ' + diskTempClass(disk.type, temp, disk.tempSeverity) + '">' + (temp === null ? "—" : Math.round(temp) + "°C") + "</span>" +
            '<span class="disk-hours">' + escapeHtml(formatHours(disk.powerOnHours)) + "</span>" +
            '<span class="disk-smart ' + (isStandby ? "is-standby" : smartUnavailable ? "is-unknown" : health.cls) + '" title="' + escapeHtml(smartTitle) + '">' + (isStandby ? "待机" : smartUnavailable ? "不可用" : health.label) + "</span>" +
            '<span class="disk-chevron">' + icon("chevron") + "</span>" +
          "</button>" +
          '<div class="disk-detail" id="' + escapeHtml(detailId) + '" ' + (expanded ? "" : "hidden") + ">" + diskDetailHtml(disk) + "</div>" +
        "</div>"
      );
    }).join("") : '<p class="disk-unavailable">' + (warming ? "正在检测硬盘与 SMART 数据…" : "采集器未返回硬盘信息。请确认 lsblk 与 smartctl 可用。") + "</p>";

    list.innerHTML = html;
    list.dataset.rendered = "1";

    if (focusedDisk) {
      const row = $$(".disk-row", list).find(function (button) { return button.getAttribute("data-disk-id") === focusedDisk; });
      if (row) row.focus({ preventScroll: true });
    }
  }

  function smartCodeBadge(code) {
    if (!code) return "";
    return '<span class="smart-code">' + escapeHtml(code) + "</span>";
  }

  function diskDetailHtml(disk) {
    const isStandby = disk.standby === true;
    if (disk.smartAvailable === false) {
      const message = isStandby
        ? "硬盘处于待机（未唤醒），本次未读取 SMART；下一次采样或磁盘活动后会自动恢复，无需处理。"
        : "SMART 数据不可用：" + escapeHtml(disk.smartError || "需要 root 权限或 smartctl 未安装。");
      return '<div class="disk-detail-inner"><p class="disk-unavailable">' + message + "</p></div>";
    }
    const standbyNote = isStandby
      ? '<div class="disk-unavailable" style="padding:0 0 10px">硬盘处于待机（未唤醒），以下为上次成功采集的 SMART 数据。</div>'
      : "";
    const attrs = (Array.isArray(disk.attributes) ? disk.attributes : []).filter(function (attr) {
      return attr.id !== 196 && attr.id !== 199;
    });
    const issues = Array.isArray(disk.issues) ? disk.issues : [];
    const healthUnknown = disk.health === "UNKNOWN";
    const history = Array.isArray(disk.history) ? disk.history : [];
    const meta = [
      ["序列号", disk.serial || "—"],
      ["WWN", disk.wwn || "—"],
      ["内部标识", disk.diskId || "—"],
      ["固件", disk.firmware || "—"],
      ["接口", disk.interface || disk.type || "—"],
      ["容量", formatBytes(disk.sizeBytes)],
      ["自检", disk.lastSelfTest || "—"],
      ["错误日志", number(disk.errorCount) === null ? "—" : String(disk.errorCount)]
    ];
    const spare = number(disk.sparePercent);
    if (spare !== null) {
      const threshold = number(disk.spareThresholdPercent);
      const delta = number(disk.spareDelta);
      meta.push([
        "备用空间",
        spare + "%" + (threshold !== null ? " / 阈值 " + threshold + "%" : "") + (delta ? "（" + (delta > 0 ? "+" : "") + delta + "%）" : "")
      ]);
    }
    const wear = number(disk.wearPercent);
    if (wear !== null) {
      const delta = number(disk.wearDelta);
      meta.push(["寿命消耗", wear + "%" + (delta ? "（" + (delta > 0 ? "+" : "") + delta + "%）" : "")]);
    }

    const attrHtml = attrs.length ? attrs.slice(0, 12).map(function (attr) {
      const status = attr.status === "critical" ? "critical" : attr.status === "warning" ? "warning" : attr.status === "info" ? "info" : "ok";
      const isTemperature = attr.id === 194 || attr.id === 190 || attr.id === "temperature";
      const note = isTemperature ? "当前温度" : number(attr.threshold) !== null ? "阈值 " + attr.threshold : (attr.value !== null && attr.value !== undefined ? "值 " + attr.value : "原始值");
      const display = attr.display !== undefined && attr.display !== null ? attr.display : formatRaw(attr.raw);
      return (
        '<div class="attr is-' + status + '">' +
          '<span class="attr-name" title="' + escapeHtml((attr.code ? attr.code + " " : "") + attr.name) + '">' + smartCodeBadge(attr.code) + escapeHtml(attr.name) + "</span>" +
          '<span class="attr-value">' + escapeHtml(display) + "<em>" + escapeHtml(note) + "</em></span>" +
        "</div>"
      );
    }).join("") : '<p class="disk-unavailable">没有可展示的关键 SMART 属性。</p>';

    const issueHtml = issues.length
      ? '<div class="disk-issues ' + (issues.some(function (issue) { return issue.severity === "critical"; }) ? "is-critical" : "") + '"><strong>' + icon("alert") + "关键 SMART 异常</strong><ul>" +
        issues.map(function (issue) {
          const threshold = number(issue.threshold);
          return "<li>" + smartCodeBadge(issue.code) + escapeHtml(issue.name) + " = <code>" + escapeHtml(formatRaw(issue.raw)) + "</code>" + (threshold !== null ? " / 阈值 " + threshold : "") + "</li>";
        }).join("") + "</ul></div>"
      : healthUnknown
        ? '<div class="disk-issues"><strong>' + icon("info") + 'SMART 健康状态未知</strong><span class="no-issue">未获取到整体健康结果，请检查下方属性或重新运行 SMART 读取。</span></div>' 
        : '<div class="disk-issues is-ok"><strong>' + icon("check") + '未发现关键 SMART 异常</strong><span class="no-issue">坏道、坏块、备用空间与寿命指标正常。</span></div>';

    const historyHtml = history.length
      ? '<div class="disk-history"><strong>' + icon("info") + "历史记录<span>不影响健康判定</span></strong><ul>" +
        history.map(function (item) {
          return "<li>" + smartCodeBadge(item.code) + escapeHtml(item.name) + " = <code>" + escapeHtml(formatRaw(item.raw)) + "</code>" + (item.note ? "（" + escapeHtml(item.note) + "）" : "") + "</li>";
        }).join("") + "</ul></div>"
      : "";

    return (
      '<div class="disk-detail-inner">' +
        standbyNote +
        (disk.smartError ? '<div class="disk-unavailable" style="padding:0 0 10px">' + escapeHtml(disk.smartError) + "</div>" : "") +
        '<div class="disk-detail-meta">' +
          meta.map(function (item) { return "<span>" + escapeHtml(item[0]) + ' <strong>' + escapeHtml(item[1]) + "</strong></span>"; }).join("") +
        "</div>" +
        '<div class="attr-grid">' + attrHtml + "</div>" +
        issueHtml +
        historyHtml +
      "</div>"
    );
  }

  function formatRaw(value) {
    const parsed = number(value);
    if (parsed === null) return value === undefined || value === null ? "—" : String(value);
    return parsed.toLocaleString("zh-CN");
  }

  function toggleDisk(diskId) {
    if (state.expandedDisks.has(diskId)) state.expandedDisks.delete(diskId);
    else state.expandedDisks.add(diskId);
    const row = $$(".disk-row").find(function (button) { return button.getAttribute("data-disk-id") === diskId; });
    if (!row) return;
    const expanded = state.expandedDisks.has(diskId);
    row.setAttribute("aria-expanded", String(expanded));
    const detail = document.getElementById(row.getAttribute("aria-controls"));
    if (detail) detail.hidden = !expanded;
  }

  /* ------------------------------------------------------------------ */
  /* render: network / services / footer                                */
  /* ------------------------------------------------------------------ */

  function renderNetwork() {
    const network = state.snapshot.system.network;
    const rx = network ? number(network.rxBps, 0) : null;
    const tx = network ? number(network.txBps, 0) : null;
    setText("netDown", formatRate(rx));
    setText("netUp", formatRate(tx));
    setText("netIface", network && network.iface ? network.iface : "—");
    setText("netIp", network && network.ip ? network.ip : "—");
    setText("netSpeed", network ? formatSpeed(network.speedMbps) : "—");

    const optical = network && network.optical;
    const opticalRow = $("#opticalRow");
    if (opticalRow) {
      opticalRow.hidden = !optical;
      if (optical) {
        const otemp = number(optical.temperature);
        const otx = number(optical.txPowerDbm);
        const orx = number(optical.rxPowerDbm);
        setText("opticalTemp", otemp === null ? "温度 —" : "温度 " + otemp.toFixed(1) + "°C");
        setText("opticalTx", "TX " + (otx === null ? "—" : otx.toFixed(1) + " dBm"));
        setText("opticalRx", "RX " + (orx === null ? "—" : orx.toFixed(1) + " dBm"));
        let opticalLevel = "";
        if (orx !== null && orx < -18) opticalLevel = "critical";
        else if (otemp !== null && otemp >= 75) opticalLevel = "critical";
        else if (orx !== null && orx < -14) opticalLevel = "warning";
        else if (otemp !== null && otemp >= 65) opticalLevel = "warning";
        opticalRow.className = "optical-row" + (opticalLevel ? " is-" + opticalLevel : "");
      }
    }

    const networkState = $("#networkState");
    if (networkState) {
      const up = network && network.iface ? String(network.operstate || "up").toLowerCase() === "up" : null;
      networkState.className = "state-pill " + (up === null ? "" : up ? "is-good" : "is-critical");
      networkState.textContent = up === null ? "未知" : up ? "已连接" : "链路断开";
    }

    const history = state.snapshot.history;
    const rxHistory = history.rx;
    const txHistory = history.tx;
    const peak = Math.max.apply(null, rxHistory.concat(txHistory).concat([1]));
    renderLineChart($("#netChart"), [
      { values: rxHistory, color: "var(--accent)", fill: true },
      { values: txHistory, color: "var(--blue)", fill: false }
    ], { min: 0, max: peak * 1.18, grid: [0.5], label: "网络上下行吞吐趋势" });
  }

  function renderMd() {
    const systemDisk = state.snapshot.storage.systemDisk || {};
    const arrays = Array.isArray(state.snapshot.storage.mdArrays) ? state.snapshot.storage.mdArrays : [];
    const section = $("#mdSection");
    if (!section) return;
    section.hidden = false;
    const root = systemDisk.root || {};
    const rootAvailable = number(root.availableBytes);
    const rootTotal = number(root.totalBytes);
    setText("mdMeta", rootAvailable !== null && rootTotal !== null
      ? "剩余 " + formatBytes(rootAvailable) + " / 总量 " + formatBytes(rootTotal)
      : "—");
    const list = $("#mdList");
    if (!list) return;
    if (!systemDisk.kind || systemDisk.kind === "unknown") {
      list.innerHTML = '<p class="disk-unavailable">' + (state.snapshot.storage.usageStatus && state.snapshot.storage.usageStatus.status === "warming"
        ? "正在识别系统盘…"
        : "无法识别系统盘。") + "</p>";
      return;
    }
    if (systemDisk.kind === "md") {
      const name = String(systemDisk.name || "");
      const array = arrays.find(function (item) { return item.name === name; });
      if (!array) {
        list.innerHTML = '<div class="md-row"><span class="md-name">' + escapeHtml(name || "md") + '</span><span class="md-detail">系统盘阵列</span><span class="md-pill is-unknown">未知</span></div>';
        return;
      }
      const health = String(array.health || "").toUpperCase();
      let cls = "is-unknown";
      let label = "未知";
      if (health === "FAILED") {
        cls = "is-critical";
        label = "故障";
      } else if (health === "DEGRADED") {
        cls = "is-warning";
        label = "降级";
      } else if (array.noRedundancy) {
        cls = "is-warning";
        label = "无冗余";
      } else if (health === "ONLINE") {
        cls = "is-good";
        label = "正常";
      }
      const level = String(array.level || "").toUpperCase();
      const detail = level + " · " + (array.active === null || array.active === undefined ? "?" : array.active) + "/" + (array.total === null || array.total === undefined ? "?" : array.total);
      const sync = number(array.syncProgress);
      const suffix = sync !== null && sync < 100 ? " · 重建 " + sync.toFixed(0) + "%" : "";
      list.innerHTML = '<div class="md-row"><span class="md-name">' + escapeHtml(array.name || "md") + '</span><span class="md-detail">' + escapeHtml(detail + suffix) + '</span><span class="md-pill ' + cls + '">' + label + "</span></div>";
      return;
    }
    const disks = Array.isArray(state.snapshot.storage.disks) ? state.snapshot.storage.disks : [];
    const disk = disks.find(function (item) { return item.id === systemDisk.name; });
    const diskHealth = (disk && DISK_HEALTH[disk.health]) || { label: "未知", cls: "is-unknown" };
    list.innerHTML = '<div class="md-row"><span class="md-name">' + escapeHtml(systemDisk.name || "—") + '</span><span class="md-detail">单盘</span><span class="md-pill ' + diskHealth.cls + '">' + diskHealth.label + "</span></div>";
  }

  function renderDocker() {
    const docker = state.snapshot.storage.docker || {};
    const section = $("#dockerSection");
    if (!section) return;
    const containers = Array.isArray(docker.containers) ? docker.containers : [];
    section.hidden = !docker.available;
    if (!docker.available) return;
    const running = containers.filter(function (item) { return item.state === "running"; }).length;
    setText("dockerMeta", running + " / " + containers.length + " 运行");
    const list = $("#dockerList");
    if (!list) return;
    if (!containers.length) {
      list.innerHTML = '<p class="disk-unavailable">当前没有容器。</p>';
      return;
    }
    list.innerHTML = containers.map(function (item) {
      const containerState = String(item.state || "unknown");
      const label = { running: "运行", exited: "已停止", paused: "暂停", restarting: "重启", created: "已创建", dead: "停止" }[containerState] || containerState;
      const dot = containerState === "running" ? "" : containerState === "paused" || containerState === "restarting" ? "is-paused" : "is-stopped";
      return '<div class="docker-row"><span class="docker-dot ' + dot + '"></span><span class="docker-name">' + escapeHtml(item.name || "container") + '</span><span class="docker-pill ' + (containerState === "running" ? "is-running" : "") + '">' + escapeHtml(label) + "</span></div>";
    }).join("");
  }

  function renderServices() {
    const services = state.snapshot.services;
    const running = services.filter(function (service) { return service.state === "running"; }).length;
    setText("serviceMeta", services.length ? running + " / " + services.length + " 运行中" : "—");
    const list = $("#serviceList");
    if (!list) return;
    if (!services.length) {
      list.innerHTML = '<p class="disk-unavailable">采集器未配置服务监控。可在启动参数中设置 NAS_MONITOR_SERVICES。</p>';
      return;
    }
    list.innerHTML = services.map(function (service) {
      const info = SERVICE_STATE[service.state] || SERVICE_STATE.unknown;
      return (
        '<div class="service-row">' +
          '<span class="service-dot ' + (service.state === "running" ? "" : info.cls) + '"></span>' +
          '<span class="service-name">' + escapeHtml(service.name) + "</span>" +
          '<span class="service-detail">' + escapeHtml(service.detail || "") + "</span>" +
          '<span class="service-status ' + info.cls + '">' + info.label + "</span>" +
        "</div>"
      );
    }).join("");
  }

  function renderFooter() {
    const meta = state.snapshot.meta;
    const sourceLabel = state.mode === "live" ? "实时采集 API" : state.mode === "stale" ? "实时采集 API（已过期）" : state.mode === "degraded" ? "实时采集 API（SMART 已过期）" : state.mode === "demo" ? "演示数据" : "实时采集 API";
    setText("footerSource", sourceLabel);
    setText("lastUpdated", "最后同步 " + formatTime(state.lastSync));
    const minutes = Math.max(1, Math.round(state.refreshSeconds));
    setText("trendWindowLabel", "近 " + minutes + " 分钟趋势");
    setText("trendWindowNote", "负载 · 功耗 · " + minutes + " 分钟趋势");
    const collector = number(meta.collectorMs);
    const slow = number(meta.slowMs);
    setText("collectorMeta", (collector !== null ? "采集耗时 " + collector + " ms" : "采集耗时 —") + (slow !== null ? " · SMART " + slow + " ms" : "") + " · 每 " + state.refreshSeconds + " 秒刷新");
    updateCountdown();
  }

  /* ------------------------------------------------------------------ */
  /* charts                                                             */
  /* ------------------------------------------------------------------ */

  function renderLineChart(container, series, options) {
    if (!container) return;
    const opts = options || {};
    const allValues = series.reduce(function (acc, item) { return acc.concat(item.values); }, []).filter(function (v) { return number(v) !== null; });
    if (!allValues.length) {
      container.innerHTML = '<p class="disk-unavailable">暂无趋势数据。</p>';
      return;
    }
    const width = 640;
    const height = container.classList.contains("chart--net") ? 86 : 92;
    const padX = 2;
    const padTop = 8;
    const padBottom = 8;
    const count = Math.max.apply(null, series.map(function (item) { return item.values.length; }).concat([2]));
    const min = number(opts.min, Math.min.apply(null, allValues)) || 0;
    const max = Math.max(number(opts.max, Math.max.apply(null, allValues)) || 1, min + 1);
    const x = function (index) { return padX + index * (width - padX * 2) / Math.max(1, count - 1); };
    const y = function (value) { return padTop + (1 - (value - min) / (max - min)) * (height - padTop - padBottom); };
    const chartId = "chart-" + (state.chartId += 1);
    const grid = Array.isArray(opts.grid) ? opts.grid : [];

    const gridLines = grid.map(function (ratio) {
      const yy = y(min + (max - min) * ratio);
      return '<line x1="0" y1="' + yy.toFixed(2) + '" x2="' + width + '" y2="' + yy.toFixed(2) + '" stroke="currentColor" stroke-opacity="0.12" stroke-width="1" vector-effect="non-scaling-stroke" stroke-dasharray="3 5"></line>';
    }).join("");

    const seriesHtml = series.map(function (item, index) {
      const values = item.values.map(function (value) { return number(value, min) || min; });
      const points = values.map(function (value, pointIndex) { return { x: x(pointIndex), y: y(value) }; });
      const path = smoothPath(points);
      const area = item.fill ? '<path d="' + path + " L " + x(values.length - 1).toFixed(2) + " " + (height - padBottom) + " L " + x(0).toFixed(2) + " " + (height - padBottom) + ' Z" fill="url(#' + chartId + "-" + index + ')" opacity="0.9"></path>' : "";
      const gradient = item.fill ? '<linearGradient id="' + chartId + "-" + index + '" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="' + item.color + '" stop-opacity="0.24"></stop><stop offset="100%" stop-color="' + item.color + '" stop-opacity="0"></stop></linearGradient>' : "";
      return { gradient: gradient, area: area, line: '<path d="' + path + '" fill="none" stroke="' + item.color + '" stroke-width="1.55" stroke-linecap="round" stroke-linejoin="round" vector-effect="non-scaling-stroke"></path>' };
    });

    const gradients = seriesHtml.map(function (item) { return item.gradient; }).join("");
    const areas = seriesHtml.map(function (item) { return item.area; }).join("");
    const lines = seriesHtml.map(function (item) { return item.line; }).join("");
    const markers = series.map(function (item) {
      if (item.values.length !== 1) return "";
      const value = number(item.values[0], min) || min;
      return '<circle cx="' + (width / 2).toFixed(2) + '" cy="' + y(value).toFixed(2) + '" r="2.8" fill="' + item.color + '"></circle>';
    }).join("");

    container.setAttribute("role", "img");
    container.setAttribute("aria-label", opts.label || "趋势图");
    container.innerHTML =
      '<svg viewBox="0 0 ' + width + " " + height + '" preserveAspectRatio="none" aria-hidden="true">' +
        "<defs>" + gradients + "</defs>" +
        '<g class="chart-grid">' + gridLines + "</g>" +
        areas + lines + markers +
      "</svg>";
  }

  function smoothPath(points) {
    if (!points.length) return "";
    if (points.length === 1) return "M " + points[0].x.toFixed(2) + " " + points[0].y.toFixed(2);
    let path = "M " + points[0].x.toFixed(2) + " " + points[0].y.toFixed(2);
    for (let i = 0; i < points.length - 1; i += 1) {
      const p0 = points[i - 1] || points[i];
      const p1 = points[i];
      const p2 = points[i + 1];
      const p3 = points[i + 2] || p2;
      const cp1x = p1.x + (p2.x - p0.x) / 6;
      const cp1y = p1.y + (p2.y - p0.y) / 6;
      const cp2x = p2.x - (p3.x - p1.x) / 6;
      const cp2y = p2.y - (p3.y - p1.y) / 6;
      path += " C " + cp1x.toFixed(2) + " " + cp1y.toFixed(2) + ", " + cp2x.toFixed(2) + " " + cp2y.toFixed(2) + ", " + p2.x.toFixed(2) + " " + p2.y.toFixed(2);
    }
    return path;
  }

  /* ------------------------------------------------------------------ */
  /* toast / events / init                                              */
  /* ------------------------------------------------------------------ */

  function showToast(message) {
    const toast = $("#toast");
    if (!toast) return;
    window.clearTimeout(state.toastTimer);
    toast.textContent = message;
    toast.classList.add("is-visible");
    state.toastTimer = window.setTimeout(function () {
      toast.classList.remove("is-visible");
    }, 2200);
  }

  function bindEvents() {
    const refreshButton = $("#refreshBtn");
    if (refreshButton) {
      refreshButton.addEventListener("click", function () {
        state.countdown = state.refreshSeconds;
        if (state.mode === "demo" && (state.demoReason === "forced" || state.demoReason === "file")) {
          useDemo(state.demoReason);
          showToast("演示数据已更新");
          return;
        }
        refreshData(true);
      });
    }

    const retryButton = $("#retryBtn");
    if (retryButton) {
      retryButton.addEventListener("click", function () {
        state.countdown = state.refreshSeconds;
        refreshData(true);
      });
    }

    const themeButton = $("#themeBtn");
    if (themeButton) themeButton.addEventListener("click", toggleTheme);

    const diskList = $("#diskList");
    if (diskList) {
      diskList.addEventListener("click", function (event) {
        const row = event.target.closest(".disk-row");
        if (!row) return;
        toggleDisk(row.getAttribute("data-disk-id"));
      });
    }

    const poolTabs = $("#poolTabs");
    if (poolTabs) {
      poolTabs.addEventListener("click", function (event) {
        const tab = event.target.closest(".pool-tab");
        if (!tab) return;
        state.selectedPool = tab.getAttribute("data-pool");
        renderZfs();
      });
      poolTabs.addEventListener("keydown", function (event) {
        if (event.key !== "ArrowLeft" && event.key !== "ArrowRight") return;
        const tabs = $$(".pool-tab", poolTabs);
        if (!tabs.length) return;
        event.preventDefault();
        const current = tabs.findIndex(function (tab) { return tab.classList.contains("is-active"); });
        const step = event.key === "ArrowRight" ? 1 : -1;
        const next = (current + step + tabs.length) % tabs.length;
        state.selectedPool = tabs[next].getAttribute("data-pool");
        renderZfs();
        const active = $$(".pool-tab", poolTabs).find(function (tab) { return tab.classList.contains("is-active"); });
        if (active) active.focus();
      });
    }

    window.addEventListener("resize", function () {
      window.clearTimeout(state.resizeTimer);
      state.resizeTimer = window.setTimeout(function () {
        if (state.snapshot) {
          renderLineChart($("#perfChart"), [
            { values: state.snapshot.history.cpu, color: "var(--accent)", fill: true },
            { values: state.snapshot.history.memory, color: "var(--blue)", fill: false }
          ], { min: 0, max: 100, grid: [0.25, 0.5, 0.75], label: "CPU 与内存使用率趋势" });
          renderArcTrend();
          renderNetwork();
        }
      }, 150);
    });
  }

  function init() {
    initTheme();
    loopClock();
    bindEvents();
    startPolling();
    if (forcedDemo) {
      if (!window.HOMEPORT_DEMO) {
        state.mode = "error";
        updateModeBanner();
        updateCountdown();
        return;
      }
      state.mode = "demo";
      state.demoReason = "forced";
      state.snapshot = normalizeSnapshot(window.HOMEPORT_DEMO.snapshot());
      state.receivedAt = Date.now();
      state.lastSync = new Date();
      state.refreshSeconds = state.snapshot.meta.refreshSeconds || DEFAULT_REFRESH;
      state.countdown = state.refreshSeconds;
      renderAll();
      updateModeBanner();
      return;
    }
    if (window.location.protocol === "file:") {
      useDemo("file");
      return;
    }
    refreshData(false);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
