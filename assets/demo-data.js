/*
 * HOMEPORT demo dataset.
 * Used when the API is unreachable or when the page is opened with ?demo=1.
 * The shape mirrors GET /api/status from server/nas_monitor.py.
 */
(function () {
  "use strict";

  const GiB = 1024 ** 3;
  const TiB = 1024 ** 4;
  const startedAt = Date.now();
  const baseUptime = 13 * 86400 + 1 * 3600 + 26 * 60 + 18;

  const state = {
    cpu: 23.4,
    mem: 38.2,
    arc: 97.8,
    arcSize: 24 * 1024 ** 3,
    cpuTemp: 52,
    gpuTemp: 47,
    nvmeTemp: 46,
    rx: 2.42e6,
    tx: 8.4e5,
    zfsRead: 1.35e7,
    zfsWrite: 3.8e6,
    gpuUsage: 18,
    load1: 1.82
  };

  const history = {
    cpu: [],
    memory: [],
    arc: [],
    arcSize: [],
    arcMax: [],
    rx: [],
    tx: []
  };

  for (let i = 47; i >= 0; i -= 1) {
    const wave = Math.sin(i / 5.4) * 5.2 + Math.sin(i / 2.3) * 1.5;
    history.cpu.push(round(clamp(23.4 + wave + (Math.random() - 0.5) * 3.2, 9, 46), 1));
    history.memory.push(round(clamp(38.2 + Math.sin(i / 7.1) * 1.9 + (Math.random() - 0.5) * 0.7, 33, 43), 1));
    history.arc.push(round(clamp(97.8 + Math.sin(i / 9) * 0.25 + (Math.random() - 0.5) * 0.12, 97.1, 98.4), 1));
    history.arcSize.push(round(clamp(24 + Math.sin(i / 8) * 0.9 + (Math.random() - 0.5) * 0.3, 22.5, 25.5) * GiB, 0));
    history.arcMax.push(32 * GiB);
    history.rx.push(round(clamp(2.42e6 + Math.sin(i / 4.6) * 8.4e5 + (Math.random() - 0.5) * 2.2e5, 2.2e5, 4.8e6), 0));
    history.tx.push(round(clamp(8.4e5 + Math.sin(i / 5.7 + 1.4) * 3.2e5 + (Math.random() - 0.5) * 1.1e5, 8e4, 1.8e6), 0));
  }

  const SMART_NAMES = {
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
    media_errors: "介质与数据完整性错误",
    available_spare: "可用备用空间",
    percentage_used: "寿命消耗",
    critical_warning: "NVMe 严重警告",
    num_err_log_entries: "错误日志条目",
    error_log_entries: "错误日志条目",
    unsafe_shutdowns: "异常断电次数",
    power_on_hours: "通电时间",
    temperature: "温度"
  };

  const NVME_CODES = {
    critical_warning: "01",
    temperature: "02",
    available_spare: "03",
    available_spare_threshold: "04",
    percentage_used: "05",
    media_errors: "0E",
    num_err_log_entries: "0F",
    error_log_entries: "0F"
  };

  function smartCode(id) {
    if (typeof id === "string") return NVME_CODES[id] || null;
    return typeof id === "number" ? id.toString(16).toUpperCase().padStart(2, "0") : null;
  }

  const diskSeeds = [
    {
      id: "sda", model: "ST16000NE000-2RW103", serial: "ZL2K8Q4P", firmware: "SN02",
      type: "HDD", size: 16 * TiB, temp: 35, hours: 15420, role: "RAIDZ2 · 数据盘 1",
      pool: "vault", health: "PASSED", smartPassed: true, errorCount: 0,
      attrs: [
        [5, "Reallocated_Sector_Ct", 100, 100, 10, 0],
        [9, "Power_On_Hours", 83, 83, 0, 15420],
        [12, "Power_Cycle_Count", 98, 98, 20, 41],
        [187, "Reported_Uncorrect", 100, 100, 0, 0],
        [194, "Temperature_Celsius", 65, 56, 0, 35],
        [197, "Current_Pending_Sector", 100, 100, 0, 0],
        [198, "Offline_Uncorrectable", 100, 100, 0, 0],
        [199, "UDMA_CRC_Error_Count", 200, 200, 0, 0]
      ]
    },
    {
      id: "sdb", model: "ST16000NE000-2RW103", serial: "ZL2K9T1M", firmware: "SN02",
      type: "HDD", size: 16 * TiB, temp: 36, hours: 15420, role: "RAIDZ2 · 数据盘 2",
      pool: "vault", health: "PASSED", smartPassed: true, errorCount: 0,
      attrs: [
        [5, "Reallocated_Sector_Ct", 100, 100, 10, 0],
        [9, "Power_On_Hours", 83, 83, 0, 15420],
        [12, "Power_Cycle_Count", 98, 98, 20, 42],
        [187, "Reported_Uncorrect", 100, 100, 0, 0],
        [194, "Temperature_Celsius", 64, 55, 0, 36],
        [197, "Current_Pending_Sector", 100, 100, 0, 0],
        [198, "Offline_Uncorrectable", 100, 100, 0, 0],
        [199, "UDMA_CRC_Error_Count", 200, 200, 0, 0]
      ]
    },
    {
      id: "sdc", model: "ST16000NE000-2RW103", serial: "ZL2KA82X", firmware: "SN02",
      type: "HDD", size: 16 * TiB, temp: 41, hours: 15420, role: "RAIDZ2 · 数据盘 3",
      pool: "vault", health: "WARNING", smartPassed: true, errorCount: 2,
      attrs: [
        [5, "Reallocated_Sector_Ct", 92, 92, 10, 8, "warning"],
        [9, "Power_On_Hours", 83, 83, 0, 15420],
        [12, "Power_Cycle_Count", 98, 98, 20, 44],
        [187, "Reported_Uncorrect", 100, 100, 0, 0],
        [194, "Temperature_Celsius", 59, 51, 0, 41],
        [197, "Current_Pending_Sector", 98, 98, 0, 2, "warning"],
        [198, "Offline_Uncorrectable", 100, 100, 0, 0],
        [199, "UDMA_CRC_Error_Count", 200, 200, 0, 0]
      ],
      issues: [
        { id: 5, code: "05", name: "重分配扇区", raw: 8, threshold: 10, severity: "warning", message: "检测到重分配扇区（坏道）" },
        { id: 197, code: "C5", name: "待映射扇区", raw: 2, threshold: 0, severity: "warning", message: "检测到待映射扇区（疑似坏道）" }
      ],
      history: [
        { id: "error_log", code: null, name: "ATA 错误日志", raw: 2, note: "历史错误条目，不等同于当前坏块" }
      ]
    },
    {
      id: "sdd", model: "ST16000NE000-2RW103", serial: "ZL2KB19C", firmware: "SN02",
      type: "HDD", size: 16 * TiB, temp: 37, hours: 15388, role: "RAIDZ2 · 数据盘 4",
      pool: "vault", health: "PASSED", smartPassed: true, errorCount: 0,
      attrs: [
        [5, "Reallocated_Sector_Ct", 100, 100, 10, 0],
        [9, "Power_On_Hours", 83, 83, 0, 15388],
        [12, "Power_Cycle_Count", 98, 98, 20, 41],
        [187, "Reported_Uncorrect", 100, 100, 0, 0],
        [194, "Temperature_Celsius", 63, 55, 0, 37],
        [197, "Current_Pending_Sector", 100, 100, 0, 0],
        [198, "Offline_Uncorrectable", 100, 100, 0, 0],
        [199, "UDMA_CRC_Error_Count", 200, 200, 0, 0]
      ]
    },
    {
      id: "sde", model: "ST16000NE000-2RW103", serial: "ZL2KC55D", firmware: "SN02",
      type: "HDD", size: 16 * TiB, temp: 34, hours: 15420, role: "RAIDZ2 · 数据盘 5",
      pool: "vault", health: "PASSED", smartPassed: true, errorCount: 0,
      attrs: [
        [5, "Reallocated_Sector_Ct", 100, 100, 10, 0],
        [9, "Power_On_Hours", 83, 83, 0, 15420],
        [12, "Power_Cycle_Count", 98, 98, 20, 40],
        [187, "Reported_Uncorrect", 100, 100, 0, 0],
        [194, "Temperature_Celsius", 66, 57, 0, 34],
        [197, "Current_Pending_Sector", 100, 100, 0, 0],
        [198, "Offline_Uncorrectable", 100, 100, 0, 0],
        [199, "UDMA_CRC_Error_Count", 200, 200, 0, 0]
      ]
    },
    {
      id: "sdf", model: "ST16000NE000-2RW103", serial: "ZL2KD70F", firmware: "SN02",
      type: "HDD", size: 16 * TiB, temp: 39, hours: 15419, role: "RAIDZ2 · 数据盘 6",
      pool: "vault", health: "PASSED", smartPassed: true, errorCount: 0,
      attrs: [
        [5, "Reallocated_Sector_Ct", 100, 100, 10, 0],
        [9, "Power_On_Hours", 83, 83, 0, 15419],
        [12, "Power_Cycle_Count", 98, 98, 20, 39],
        [187, "Reported_Uncorrect", 100, 100, 0, 0],
        [194, "Temperature_Celsius", 61, 53, 0, 39],
        [197, "Current_Pending_Sector", 100, 100, 0, 0],
        [198, "Offline_Uncorrectable", 100, 100, 0, 0],
        [199, "UDMA_CRC_Error_Count", 200, 200, 0, 0]
      ]
    },
    {
      id: "sdg", model: "INTEL SSDSC2KB960G8", serial: "PHYS12340001", firmware: "XCV10132",
      type: "SSD", size: 960 * 1024 ** 3, temp: 31, hours: 21040, role: "md0 · 阵列成员 1",
      pool: "md0", health: "PASSED", smartPassed: true, errorCount: 0,
      sparePercent: 100, spareThresholdPercent: 10, wearPercent: 4,
      attrs: [
        [5, "Reallocated_Sector_Ct", 100, 100, 10, 0],
        [9, "Power_On_Hours", 90, 90, 0, 21040],
        [194, "Temperature_Celsius", 69, 60, 0, 31],
        [231, "SSD_Life_Left", 96, 96, 10, 96],
        [232, "Available_Reservd_Space", 100, 100, 10, 0],
        [233, "Media_Wearout_Indicator", 96, 96, 10, 96],
        [197, "Current_Pending_Sector", 100, 100, 0, 0],
        [199, "UDMA_CRC_Error_Count", 200, 200, 0, 0]
      ]
    },
    {
      id: "sdh", model: "INTEL SSDSC2KB960G8", serial: "PHYS12340002", firmware: "XCV10132",
      type: "SSD", size: 960 * 1024 ** 3, temp: 32, hours: 21040, role: "md0 · 阵列成员 2",
      pool: "md0", health: "PASSED", smartPassed: true, errorCount: 0,
      sparePercent: 100, spareThresholdPercent: 10, wearPercent: 5,
      attrs: [
        [5, "Reallocated_Sector_Ct", 100, 100, 10, 0],
        [9, "Power_On_Hours", 90, 90, 0, 21040],
        [194, "Temperature_Celsius", 68, 60, 0, 32],
        [231, "SSD_Life_Left", 95, 95, 10, 95],
        [232, "Available_Reservd_Space", 100, 100, 10, 0],
        [233, "Media_Wearout_Indicator", 95, 95, 10, 95],
        [197, "Current_Pending_Sector", 100, 100, 0, 0],
        [199, "UDMA_CRC_Error_Count", 200, 200, 0, 0]
      ]
    },
    {
      id: "nvme0n1", model: "Samsung SSD 980 PRO 2TB", serial: "S6B0NL0T412345",
      firmware: "5B2QGXA7", type: "NVMe", size: 2 * TiB, temp: 46, hours: 9870,
      role: "L2ARC · 读缓存", pool: "vault", health: "PASSED", smartPassed: true,
      errorCount: 0, interface: "PCIe 4.0 x4",
      sparePercent: 100, spareThresholdPercent: 10, wearPercent: 3, criticalWarning: 0,
      history: [
        { id: "unsafe_shutdowns", code: null, name: "异常断电次数", raw: 12, note: "非关键历史记录" }
      ],
      attrs: [
        ["media_errors", "介质与数据完整性错误", 0, 0, 0, 0],
        ["available_spare", "可用备用空间", 100, 100, 10, 100],
        ["percentage_used", "寿命消耗", 0, 0, 90, 3],
        ["critical_warning", "NVMe 严重警告", 0, 0, 0, 0],
        ["num_err_log_entries", "错误日志条目", 0, 0, 0, 0],
        ["unsafe_shutdowns", "异常断电次数", 0, 0, 0, 12],
        ["power_on_hours", "通电时间", 0, 0, 0, 9870],
        ["temperature", "温度", 0, 0, 0, 46]
      ]
    },
    {
      id: "nvme1n1", model: "Samsung SSD 980 PRO 1TB", serial: "S5G0NL0T654321",
      firmware: "5B2QGXA7", type: "NVMe", size: 1 * TiB, temp: 44, hours: 11200,
      role: "系统盘", pool: "—", health: "PASSED", smartPassed: true,
      errorCount: 0, interface: "PCIe 4.0 x4",
      sparePercent: 100, spareThresholdPercent: 10, wearPercent: 5, criticalWarning: 0,
      history: [
        { id: "unsafe_shutdowns", code: null, name: "异常断电次数", raw: 18, note: "非关键历史记录" }
      ],
      attrs: [
        ["media_errors", "介质与数据完整性错误", 0, 0, 0, 0],
        ["available_spare", "可用备用空间", 100, 100, 10, 100],
        ["percentage_used", "寿命消耗", 0, 0, 90, 5],
        ["critical_warning", "NVMe 严重警告", 0, 0, 0, 0],
        ["num_err_log_entries", "错误日志条目", 0, 0, 0, 0],
        ["unsafe_shutdowns", "异常断电次数", 0, 0, 0, 18],
        ["power_on_hours", "通电时间", 0, 0, 0, 11200],
        ["temperature", "温度", 0, 0, 0, 44]
      ]
    }
  ];

  function clamp(value, min, max) {
    return Math.min(max, Math.max(min, value));
  }

  function round(value, digits) {
    const factor = 10 ** (digits || 0);
    return Math.round(value * factor) / factor;
  }

  function walk(value, amount, min, max) {
    return clamp(value + (Math.random() - 0.5) * amount, min, max);
  }

  function makeDisks() {
    return diskSeeds.map(function (seed) {
      const tempJitter = Math.round(walk(0, 1.2, -1, 1));
      const attrs = seed.attrs.map(function (a) {
        const isNvme = typeof a[0] === "string";
        const obj = {
          id: a[0],
          code: smartCode(a[0]),
          name: SMART_NAMES[a[0]] || a[1],
          value: isNvme ? null : a[2],
          worst: isNvme ? null : a[3],
          threshold: a[4] !== undefined ? a[4] : null,
          raw: a[5],
          status: a[6] || "ok",
          display: a[0] === 231 || a[0] === 232 || a[0] === 233
            ? a[2] + "%"
            : a[0] === "available_spare" || a[0] === "percentage_used"
              ? a[5] + "%"
              : null
        };
        if (obj.id === 194 || obj.id === "temperature") {
          obj.raw = seed.temp + tempJitter;
        }
        return obj;
      });
      return {
        id: seed.id,
        device: "/dev/" + seed.id,
        model: seed.model,
        serial: seed.serial,
        wwn: seed.wwn || "0x5000c500" + seed.id,
        diskId: "disk-demo-" + seed.id,
        displayName: "SN" + seed.serial,
        identityStable: true,
        firmware: seed.firmware,
        interface: seed.interface || "SATA 6 Gb/s",
        type: seed.type,
        sizeBytes: seed.size,
        temperature: seed.temp + tempJitter,
        rotationRpm: seed.type === "HDD" ? 7200 : null,
        role: seed.role,
        pool: seed.pool,
        health: seed.health,
        smartPassed: seed.smartPassed,
        smartAvailable: true,
        powerOnHours: seed.hours,
        lastSelfTest: "2026-11-29 03:12",
        errorCount: seed.errorCount,
        attributes: attrs,
        issues: (seed.issues || []).map(function (issue) {
          const copy = Object.assign({}, issue);
          copy.code = issue.code !== undefined ? issue.code : smartCode(issue.id);
          copy.name = SMART_NAMES[issue.id] || issue.name;
          return copy;
        }),
        history: (seed.history || []).map(function (item) {
          const copy = Object.assign({}, item);
          copy.code = item.code !== undefined ? item.code : smartCode(item.id);
          copy.name = SMART_NAMES[item.id] || item.name;
          return copy;
        }),
        sparePercent: seed.sparePercent !== undefined ? seed.sparePercent : null,
        spareThresholdPercent: seed.spareThresholdPercent !== undefined ? seed.spareThresholdPercent : null,
        spareDelta: null,
        wearPercent: seed.wearPercent !== undefined ? seed.wearPercent : null,
        wearDelta: null,
        criticalWarning: seed.criticalWarning !== undefined ? seed.criticalWarning : null
      };
    });
  }

  function buildSnapshot() {
    const now = new Date();
    const uptime = baseUptime + (Date.now() - startedAt) / 1000;
    const disks = makeDisks();
    const cpuTemp = Math.round(walk(state.cpuTemp, 2.4, 47, 59));
    const gpuTemp = Math.round(walk(state.gpuTemp, 1.4, 43, 53));
    const nvmeTemp = Math.max.apply(null, disks.filter(function (d) { return d.type === "NVMe"; }).map(function (d) { return d.temperature; }));

    state.cpu = round(walk(state.cpu, 5.6, 13, 42), 1);
    state.mem = round(walk(state.mem, 0.8, 35.8, 41.2), 1);
    state.arc = round(walk(state.arc, 0.18, 97.3, 98.3), 1);
    state.arcSize = Math.round(walk(state.arcSize, 1.2 * 1024 ** 3, 22.5 * 1024 ** 3, 25.5 * 1024 ** 3));
    state.rx = round(walk(state.rx, 5.4e5, 2.4e5, 4.7e6), 0);
    state.tx = round(walk(state.tx, 2.4e5, 8e4, 1.8e6), 0);
    state.zfsRead = round(walk(state.zfsRead, 3.2e6, 2e5, 4.8e7), 0);
    state.zfsWrite = round(walk(state.zfsWrite, 1.4e6, 1e5, 1.8e7), 0);
    state.gpuUsage = round(walk(state.gpuUsage, 8, 7, 34), 0);
    state.load1 = round(clamp(state.cpu / 13.1 + (Math.random() - 0.5) * 0.2, 0.6, 4.2), 2);

    history.cpu.push(state.cpu);
    history.memory.push(state.mem);
    history.arc.push(state.arc);
    history.arcSize.push(state.arcSize);
    history.arcMax.push(32 * GiB);
    history.rx.push(state.rx);
    history.tx.push(state.tx);
    Object.keys(history).forEach(function (key) {
      if (history[key].length > 60) history[key].shift();
    });

    const totalMem = 64 * GiB;
    const usedMem = Math.round(totalMem * state.mem / 100);
    const arcBytes = state.arcSize;
    const poolSize = 64 * TiB;
    const poolAlloc = 48.9 * TiB;
    const poolFree = poolSize - poolAlloc;
    const poolCapacity = poolAlloc / poolSize * 100;
    const demoMdRoles = { md0: "storage" };
    const demoSystemDisk = {
      kind: "disk",
      name: "nvme1n1",
      mdName: null,
      diskName: "nvme1n1",
      rootDevice: "nvme1n1p2",
      chain: ["nvme1n1p2", "nvme1n1"],
      root: {
        mountPoint: "/",
        fsType: "ext4",
        source: "/dev/nvme1n1p2",
        totalBytes: 64 * GiB,
        usedBytes: 24 * GiB,
        availableBytes: 40 * GiB,
        usedPercent: 37.5
      }
    };

    const perCore = [];
    for (let i = 0; i < 32; i += 1) {
      const coreWave = Math.sin(i * 0.74) * 9 + Math.sin(i * 0.23 + 1.2) * 6;
      perCore.push(round(clamp(state.cpu + coreWave + (Math.random() - 0.5) * 8, 1, 94), 1));
    }

    const datasets = [
      { name: "vault/media", usedBytes: 26.4 * TiB, availBytes: poolFree, mountpoint: "/mnt/vault/media", compression: "lz4" },
      { name: "vault/backups", usedBytes: 8.6 * TiB, availBytes: poolFree, mountpoint: "/mnt/vault/backups", compression: "zstd-3" },
      { name: "vault/photos", usedBytes: 4.2 * TiB, availBytes: poolFree, mountpoint: "/mnt/vault/photos", compression: "lz4" },
      { name: "vault/archive", usedBytes: 3.9 * TiB, availBytes: poolFree, mountpoint: "/mnt/vault/archive", compression: "zstd-3" },
      { name: "vault/docker", usedBytes: 2.7 * TiB, availBytes: poolFree, mountpoint: "/mnt/vault/docker", compression: "lz4" },
      { name: "vault/home", usedBytes: 1.8 * TiB, availBytes: poolFree, mountpoint: "/mnt/vault/home", compression: "lz4" }
    ];

    const scrubEnd = new Date(Date.now() - 11 * 86400e3 - 4.2 * 3600e3);
    const alerts = [
      {
        severity: "warning",
        title: "硬盘 sdc 出现重分配扇区",
        detail: "05 重分配扇区 = 8，C5 待映射扇区 = 2。建议立即校验备份并计划更换硬盘。",
        source: "SMART",
        target: "disk:sdc"
      }
    ];

    return {
      meta: {
        hostname: "atlas-nas",
        displayName: "ATLAS",
        generatedAt: now.toISOString(),
        uptimeSeconds: Math.round(uptime),
        source: "demo",
        collectorMs: 18,
        refreshSeconds: 5,
        ip: "192.168.10.20",
        version: "1.2.14",
        smartReady: true
      },
      system: {
        os: "Debian GNU/Linux 12 (bookworm)",
        kernel: "6.1.0-28-amd64",
        arch: "x86_64",
        board: "ASUS Pro WS X570-ACE",
        boardVendor: "ASUSTeK COMPUTER INC.",
        bios: "5003 · 2024-01-18",
        zfsVersion: "zfs-2.2.6-1~bpo12+1",
        cpu: {
          model: "AMD Ryzen 9 5950X 16-Core Processor",
          cores: 16,
          threads: 32,
          baseGhz: 3.4,
          maxGhz: 4.9,
          currentGhz: 4.35,
          usage: state.cpu,
          user: round(state.cpu * 0.61, 1),
          system: round(state.cpu * 0.24, 1),
          iowait: 1.2,
          load: [state.load1, round(state.load1 * 0.84, 2), round(state.load1 * 0.67, 2)],
          temperature: cpuTemp,
          perCore: perCore,
          processes: 284
        },
        memory: {
          totalBytes: totalMem,
          usedBytes: usedMem,
          availableBytes: totalMem - usedMem,
          cachedBytes: 18.4 * GiB,
          buffersBytes: 0.6 * GiB,
          swapTotalBytes: 8 * GiB,
          swapUsedBytes: 0,
          arcBytes: arcBytes,
          percent: state.mem,
          type: "DDR4 ECC 3200",
          modules: 4
        },
        gpu: {
          name: "NVIDIA Quadro P400",
          vendor: "NVIDIA",
          discrete: true,
          driver: "550.127.05",
          temperature: gpuTemp,
          usage: state.gpuUsage,
          memoryUsedBytes: 0.8 * GiB,
          memoryTotalBytes: 2 * GiB,
          powerWatts: 30.8,
          encoderUsage: 12,
          decoderUsage: 4
        },
        network: {
          iface: "bond0",
          ip: "192.168.10.20",
          speedMbps: 25000,
          rxBps: state.rx,
          txBps: state.tx,
          operstate: "up",
          optical: {
            temperature: 42.5,
            voltage: 3.31,
            txPowerDbm: -2.1,
            rxPowerDbm: -3.2,
            vendor: "FS",
            partNumber: "SFP-25G-SR"
          }
        }
      },
      storage: {
        available: true,
        pools: [
          {
            name: "vault",
            health: "ONLINE",
            raidLevel: "RAIDZ2",
            sizeBytes: poolSize,
            allocBytes: poolAlloc,
            freeBytes: poolFree,
            capacity: round(poolCapacity, 1),
            fragmentation: 12,
            dedupRatio: 1.0,
            readBps: state.zfsRead,
            writeBps: state.zfsWrite,
            errors: "No known data errors",
            scan: {
              type: "scrub",
              state: "FINISHED",
              endedAt: scrubEnd.toISOString(),
              errors: 0,
              progress: 100
            },
            datasets: datasets
          }
        ],
        usage: {
          totalBytes: poolSize + 96 * TiB,
          usedBytes: poolAlloc + 48 * TiB,
          freeBytes: poolFree + 48 * TiB,
          availableBytes: poolFree + 48 * TiB,
          usedPercent: round((poolAlloc + 48 * TiB) / (poolSize + 96 * TiB) * 100, 1),
          objectCount: 2,
          objects: [
            {
              id: "zfs:vault", kind: "zfs", name: "vault", displayName: "vault",
              fsType: "zfs", typeLabel: "ZFS", mountpoint: "/mnt/vault",
              mountpoints: ["/mnt/vault", "/mnt/vault/media"], device: "zpool:vault",
              totalBytes: poolSize, usedBytes: poolAlloc, freeBytes: poolFree,
              availableBytes: poolFree, usedPercent: round(poolCapacity, 1),
              layers: ["ZFS"], identity: { type: "zfs-pool", name: "vault", id: "zfs:vault" }
            },
            {
              id: "ext4:dev:259:5", kind: "filesystem", name: "/mnt/data", displayName: "/mnt/data",
              fsType: "ext4", typeLabel: "ext4", mountpoint: "/mnt/data",
              mountpoints: ["/mnt/data"], device: "/dev/nvme1n1p1",
              totalBytes: 96 * TiB, usedBytes: 48 * TiB, freeBytes: 48 * TiB,
              availableBytes: 48 * TiB, usedPercent: 50,
              layers: ["MD RAID", "LVM", "ext4"],
              identity: { type: "block-filesystem", fsType: "ext4", majorMinor: "259:5", id: "ext4:dev:259:5" }
            }
          ],
          excluded: [],
          duplicates: [],
          diagnostics: [],
          mdRoles: demoMdRoles,
          systemDisk: demoSystemDisk
        },
        arc: {
          hitRate: state.arc,
          dataHitRate: 98.2,
          metadataHitRate: 96.4,
          sizeBytes: arcBytes,
          maxBytes: 32 * GiB,
          targetBytes: 32 * GiB,
          hits: 184293412,
          misses: 4148942,
          mruBytes: 15.2 * GiB,
          mfuBytes: 8.8 * GiB
        },
        disks: disks,
        smartSummary: {
          checked: 10,
          passed: 9,
          warnings: 1,
          failed: 0,
          unknown: 0,
          unavailable: 0,
          standby: 0
        },
        mdArrays: [
          {
            name: "md0",
            level: "raid1",
            state: "active",
            total: 2,
            active: 2,
            memberState: "UU",
            health: "ONLINE",
            syncProgress: null,
            syncAction: "idle",
            members: ["sdg", "sdh"],
            role: "storage",
            expectedMembers: 2,
            noRedundancy: false,
            shrinkAccepted: false
          }
        ],
        mdRoles: demoMdRoles,
        systemDisk: demoSystemDisk,
        docker: {
          available: true,
          error: null,
          containers: [
            { name: "plex", state: "running", status: "Up 3 days", image: "plexinc/pms-docker" },
            { name: "sonarr", state: "running", status: "Up 3 days", image: "linuxserver/sonarr" },
            { name: "radarr", state: "running", status: "Up 3 days", image: "linuxserver/radarr" },
            { name: "qbittorrent", state: "running", status: "Up 12 hours", image: "linuxserver/qbittorrent" },
            { name: "immich-server", state: "running", status: "Up 2 days", image: "ghcr.io/immich-app/immich-server" },
            { name: "watchtower", state: "exited", status: "Exited (0) 6 hours ago", image: "containrrr/watchtower" }
          ]
        }
      },
      thermal: {
        max: Math.max(cpuTemp, gpuTemp, nvmeTemp),
        sensors: [
          { label: "CPU 封装", value: cpuTemp, kind: "cpu", max: 90 },
          { label: "独立显卡", value: gpuTemp, kind: "gpu", max: 90 },
          { label: "内存 1", value: 38, kind: "dimm", max: 85 },
          { label: "内存 2", value: 39, kind: "dimm", max: 85 },
          { label: "NVMe 最高", value: nvmeTemp, kind: "nvme", max: 80 },
          { label: "主板", value: 38, kind: "board", max: 80 }
        ],
        fans: [
          { label: "CPU 风扇", rpm: 1240 },
          { label: "机箱风扇 1", rpm: 980 },
          { label: "机箱风扇 2", rpm: 975 }
        ],
        voltages: [
          { label: "+12V", value: 12.08, nominal: 12, source: "nct6775" },
          { label: "+5V", value: 5.02, nominal: 5, source: "nct6775" },
          { label: "+3.3V", value: 3.31, nominal: 3.3, source: "nct6775" },
          { label: "Vcore", value: 1.12, nominal: null, source: "nct6775" }
        ]
      },
      power: {
        cpuPackageWatts: 38.6,
        ups: {
          model: "APC Smart-UPS 1500",
          status: "online",
          batteryPercent: 100,
          loadPercent: 27,
          runtimeMinutes: 42
        }
      },
      services: [
        { name: "SMB", state: "running", detail: "6 个共享" },
        { name: "NFS", state: "running", detail: "3 个导出" },
        { name: "Docker", state: "running", detail: "14 个容器" },
        { name: "Plex", state: "running", detail: "2 个串流" },
        { name: "Tailscale", state: "running", detail: "已连接" }
      ],
      alerts: alerts,
      history: {
        cpu: history.cpu.slice(),
        memory: history.memory.slice(),
        arc: history.arc.slice(),
        arcSize: history.arcSize.slice(),
        arcMax: history.arcMax.slice(),
        rx: history.rx.slice(),
        tx: history.tx.slice()
      }
    };
  }

  window.HOMEPORT_DEMO = {
    snapshot: buildSnapshot
  };
})();
