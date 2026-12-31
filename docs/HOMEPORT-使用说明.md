# 文档信息

| 项目 | 内容 |
| --- | --- |
| 文档名称 | HOMEPORT NAS 状态中心使用与部署说明 |
| 适用版本 | v1.2.14 |
| 更新日期 | 2026-12-30 |
| 适用系统 | Debian 12（bookworm）/ Debian 13（trixie） |
| 适用场景 | 自建 NAS、All-in-One、家庭实验室 |
| 访问方式 | 内网 Web、Tailscale 内网访问 |
| 监控模式 | 只读采集，无写入、无远程执行接口 |

> **说明**：当前测试机（Celeron 1037U、DDR3 非 ECC）的硬件配置与最终目标环境不同。测试机主要用于验证页面、SMART、服务账户、Docker 代理和降级逻辑；RECC 内存温度、主板电压、NVIDIA 独显、25G 光模块等模块需要在目标硬件上按实际驱动验证。

---

# 1. 项目概述

HOMEPORT 是一个面向 Debian NAS 的只读运行状态面板，把 CPU、内存、温度、ZFS、SMART、供电、阵列、网络、Docker 和机器配置集中在一页。

设计目标：

- 单页查看 NAS 关键状态，桌面和手机均可读
- 真实采集，缺数据时明确显示“—/不可用”，不编造数值
- 只读、最小权限，不提供开关机、删除、执行命令等写接口
- 无前端构建步骤、无 CDN、无云服务依赖
- 演示模式可在没有后端时预览全部模块
- 浅色/深色主题，自动刷新，日期时间每秒更新

核心监控：

- CPU / 内存 / 负载 / 频率 / 每核心使用率
- CPU、GPU、HDD、NVMe、RECC 内存、主板温度
- 主板 +3.3V / +5V / +12V / Vcore 电压
- CPU RAPL 封装功耗、GPU 功耗与占用、NVIDIA 编解码占用
- ZFS 池健康、容量、Scrub、数据集、ARC 命中率与占用趋势
- 每块硬盘的 SMART 关键属性、温度、通电时间、备用空间、历史记录
- 系统盘：单盘 / 系统 md 阵列类型与健康、根文件系统剩余 / 总量
- 25G 链路速率、光模块温度、TX/RX 光功率
- Docker 容器列表与运行状态
- 网络吞吐、服务状态、UPS、运行时间、机器配置

整机墙上总功耗没有实现；页面只显示 CPU、GPU 等局部功耗。

---

# 2. 界面说明

## 2.1 桌面端

<div class="figure">
  <img src="preview-desktop-top.png" alt="桌面端预览">
  <div class="caption">桌面端首屏：宽屏信息密度较高，适合长期打开</div>
</div>

## 2.2 手机端

<div class="figure figure--mobile">
  <img src="preview-mobile-top.png" alt="手机端预览">
  <div class="caption">手机端首屏：单列布局，硬盘详情可展开</div>
</div>

## 2.3 页面区域

| 区域 | 内容 |
| --- | --- |
| 顶栏 | 日期、时间（每秒更新）、时区、主机名、刷新、主题切换 |
| 总览 | CPU、内存、存储空间占用、最高温度 |
| 告警 | 按严重程度排序的 SMART、ZFS、温度、电压、阵列、光模块告警 |
| 处理器与内存 | 环形仪表、功耗、负载均值、频率、进程、交换空间、每核心负载、趋势图 |
| 机器配置 | CPU、显卡、内存、主板、Debian、内核、硬盘数量与型号、网卡、电压 |
| ZFS 存储池 | 健康、RAID 级别（条带 / 镜像 / RAIDZ1–3）、实时读写速度、碎片率、去重比、数据校验、数据集、ARC 命中率与占用趋势 |
| 存储空间 | 同级列出 ZFS 池与独立本地文件系统（ZFS / Btrfs / ext4 / XFS / F2FS 等），显示名称、类型、挂载点、已用 / 总量、可用容量、使用率和进度条 |
| 温度与散热 | CPU / 独立显卡 / NVMe / RECC / 主板温度、风扇、UPS；硬盘温度只在硬盘详情 |

> 硬盘温度仍保留在“硬盘健康”详情和温度告警中；温度与散热卡片不再重复显示“硬盘最高”。
| 硬盘健康 | 每块盘的 SMART 状态；点击展开关键属性、历史记录 |
| 系统盘 | 以 `/` 依赖链识别单盘或系统 md 阵列；仅显示类型与健康，右侧显示根文件系统剩余 / 总量 |
| 网络与服务 | 速率、光模块、系统服务、Docker 容器 |

---

# 3. 监控项与数据来源

| 监控项 | 数据来源 |
| --- | --- |
| CPU / 内存 / 负载 / 运行时间 | `/proc/stat`、`/proc/meminfo`、`/proc/loadavg`、`/proc/uptime` |
| CPU 频率 / 核心 | `/sys/devices/system/cpu` |
| CPU / GPU / 主板温度 | `/sys/class/hwmon` |
| RECC 内存温度 | `jc42` / `spd5118` 每条内存对应的 hwmon |
| 主板电压 | hwmon `in*_input`（nct6775、it87 等） |
| CPU 封装功耗 | `/sys/class/powercap/intel-rapl:0/energy_uj` |
| GPU | `nvidia-smi`，或 AMD / Intel DRM、hwmon |
| ZFS 池容量 / 健康 | `zpool list` |
| ZFS 池读写速度 | `/proc/spl/kstat/zfs/<pool>/iostats` 的 Arc / Direct 字节计数差分（OpenZFS 2.3+；旧版回退汇总 `objset-*` 的 `nread` / `nwritten`） |
| ZFS 数据校验 / 错误 / RAID 级别 | `zpool status -P` |
| ZFS 数据集 | `zfs list -Hp` |
| ARC 命中率 / 占用 | `/proc/spl/kstat/zfs/arcstats` 的 hits / misses 差分与 size / c_max |
| 存储空间汇总 | `/proc/self/mountinfo` + `statvfs` + `zpool list` + `zfs list` + `/sys/class/block`；每 30 秒在独立可终止子进程中扫描（`statvfs()` 阻塞不会拖住 5 秒快采链路），ZFS 命令结果复用后台采集缓存；按最终逻辑文件系统身份去重，沿 MD / LVM 依赖追踪底层设备，系统根/引导分区不计；总量为 `used + available`，不含文件系统保留空间；ZFS 无根数据集容量时不回退到 zpool 物理容量，扫描状态见 `storage.usageStatus` |
| 硬盘列表 | `lsblk -J -b` |
| SMART | `smartctl -a -j`，自动尝试 `-d sat` 等透传类型 |
| 系统盘 / md 阵列 | `/proc/mdstat`、`/sys/block/md*/md`、`/proc/self/mountinfo`、`/sys/class/block`（沿根文件系统依赖链识别系统盘） |
| 网络吞吐 / 链路 | `/proc/net/route`、`/sys/class/net`、`ip -j addr` |
| 光模块 | `ethtool -m <iface>` |
| 服务 | `systemctl show` |
| Docker | 本机只读 Docker 代理 `GET /containers/json?all=1` |
| UPS | `apcaccess status` |
| 机器配置 | `/etc/os-release`、DMI、`dmidecode` |

所有外部命令使用固定参数数组执行，不经过 shell。

---

# 4. 告警与健康判定

## 4.1 严重程度

| 级别 | 展示 | 典型场景 |
| --- | --- | --- |
| 严重 | 红色 | SMART 整体失败、NVMe 0E 非 0、RAID 故障、ZFS FAULTED、温度严重超限 |
| 警告 | 黄色 | 坏道、备用空间下降、RAID 降级、容量偏高、电压偏离 |
| 提示 | 蓝色 | 未检测到某类传感器、Docker 接口未配置等 |
| 正常 | 绿色 | 没有警告或严重项 |

## 4.2 SMART 重点规则

只把真正影响数据安全的项目计入健康判定：

| 类别 | 项目 | 规则 |
| --- | --- | --- |
| ATA 坏道 | `05`、`C5`、`C6`、`A0`、`B8`、`BB` | 原始值非 0 时告警 |
| NVMe 坏块 | `0E` Media and Data Integrity Errors | 非 0 时按严重异常处理 |
| NVMe 备用空间 | `03` Available Spare | 低于阈值或单次下降 ≥ 5% 时告警 |
| NVMe 寿命 | `05` Percentage Used | ≥ 90% 告警，≥ 100% 严重 |
| SATA SSD 寿命 | `E7`、`E9` | 剩余寿命偏低时告警 |
| 整体健康 | SMART overall-health | FAILED 时严重告警 |

以下项目只作为**历史记录**展示，不改变健康状态：

- `C4` 重分配事件数
- `C7` 接口 CRC 错误数
- ATA / NVMe 错误日志条数
- 异常断电次数

SATA 盘查询时使用 `smartctl -n standby`：待机盘不会被唤醒，页面状态显示“待机”，摘要单独计数并复用上一轮 SMART 结果；下一次磁盘活跃后再更新。

SMART 编号以两位十六进制显示，例如 `05`、`0E`、`B8`、`C5`、`C7`。

当 `smartctl` 返回空数据时，页面会显示“SMART 数据不可用”和具体原因，不会显示绿色的“未发现异常”。采集器会尝试 `-d sat`、`usbjmicron`、`usbsunplus` 等透传类型。

## 4.3 其他阈值

- CPU：80°C 警告，90°C 严重；GPU：80°C 警告，88°C 严重
- HDD：46°C 警告，53°C 严重
- SATA SSD：60°C 警告，70°C 严重
- NVMe：70°C 警告，80°C 严重
- RECC 内存：80°C 警告，85°C 严重
- 光模块：65°C 警告，75°C 严重；RX 低于 -14 dBm 警告，低于 -18 dBm 严重
- 主板电压：偏离标称值 5% 警告，10% 严重
- 内存占用：90% 警告，95% 严重
- ZFS 容量：85% 警告，95% 严重
- ZFS 池：非 ONLINE 告警；Scrub 有错误告警
- 系统盘 md：DEGRADED 警告，FAILED 严重；历史期望成员数被缩容时提示“无冗余”
- UPS：切换电池供电时警告

---

# 5. 系统架构

```text
浏览器（桌面 / 手机 / Tailscale）
        │ HTTP :8090
        ▼
Python 采集器 + 静态 Web 服务
  ├─ /proc /sys /sysfs
  ├─ smartctl / zpool / zfs / lsblk
  ├─ nvidia-smi / ethtool / sensors
  ├─ systemctl / apcaccess
  └─ GET 127.0.0.1:2377（Docker 只读代理）
                          │
                          ▼
                    /var/run/docker.sock
```

- 前端每 5 秒拉取一次 `/api/status`
- 快速指标 5 秒刷新；SMART、ZFS 详情、服务等慢指标默认 30 秒
- 趋势历史保留 60 个采样点；默认约 5 分钟，实际窗口随 `--interval` 变化
- 采集器只读，不提供写入接口
- Docker 代理以 `homeport-docker` 账户运行，只监听 127.0.0.1，只转发容器列表
- Docker socket 通过 ACL 授权给 `homeport-docker`，不使用 `docker` 组

---

# 6. 部署

## 6.1 环境要求

- Debian 12 或 Debian 13，x86_64
- Python 3.11+
- systemd
- 可选：`smartmontools`、`lm-sensors`、`ethtool`、`dmidecode`、`nvme-cli`、`apcupsd`
- 可选：ZFS、NVIDIA 驱动、Docker
- Docker 代理非 root 方案需要 `acl`（提供 `setfacl`）

安装依赖：

```bash
sudo apt update
sudo apt install -y git python3 smartmontools lm-sensors iproute2 util-linux dmidecode ethtool acl curl
```

ZFS 在 Debian 通常来自 `contrib`，需要启用 `contrib` 后安装 `zfsutils-linux` 和对应内核 headers。NVIDIA 驱动来自 `non-free` / `non-free-firmware`。

## 6.2 安装

方式一：从 GitHub 拉源码（推荐）

```bash
git clone https://github.com/ichigaya1027/HOMEPORT-NAS-Monitor.git
cd HOMEPORT-NAS-Monitor
# 普通 SATA / ZFS 机器：
sudo env INSTALL_DEPS=1 ./install.sh
# 有 NVMe 且需要 NVMe SMART：
sudo env INSTALL_DEPS=1 INSTALL_NVME_SMART=1 ./install.sh
```

首次安装且尚未配置 `/etc/nas-monitor/wecom-webhook` 时，脚本会询问一次企业微信
Webhook（不显示输入内容，可留空跳过）。

方式二：使用离线发布包

```bash
unzip HOMEPORT-NAS-Monitor-v1.2.14.zip
cd nas-monitor
# 后续 install.sh 命令与上面相同
```

`install.sh` 会：

- 创建不可登录系统账户 `homeport` 和 Docker 代理账户 `homeport-docker`
- 安装静态文件到 `/opt/nas-monitor`
- 设置 `root:root` 和只读权限
- 安装 `nas-monitor.service`、`homeport-docker-acl.service`、`homeport-docker-proxy.service`
- 检测 Docker socket 后给代理账户加 socket ACL，并启动只读代理
- 设置能力集、设备白名单和 systemd 沙箱
- 默认不授予 `CAP_SYS_ADMIN`、不开放 `/dev/mem`、磁盘设备只给读权限
- 设置 `INSTALL_DOCKER_PROXY=0` 可完全跳过 Docker 代理
- 有 NVMe 且需要 NVMe SMART 时，使用 `INSTALL_NVME_SMART=1` 生成能力 drop-in
- 可选配置企业微信机器人 Webhook：首次安装时交互输入，或通过 `NAS_MONITOR_WECOM_WEBHOOK_FILE` 提供地址文件
- 系统盘 md 缩容后如确认接受，可重新运行 `install.sh --accept-md-shrink md0` 写入期望成员数；`--forget-md-shrink md0` 恢复自动检查
- 校验 `NAS_MONITOR_DIR`：拒绝相对路径、`..`、`&`、`|`、`%`、反斜杠、空白和源码目录内部的路径，并用 `realpath -m` 规范化
- 部署后显式检查 Docker socket ACL；未生效会打印警告，不再静默继续

## 6.3 验证

```bash
systemctl status nas-monitor --no-pager
systemctl status homeport-docker-acl --no-pager
systemctl status homeport-docker-proxy --no-pager
systemctl show homeport-docker-proxy -p User -p Group -p CapabilityBoundingSet
systemctl show nas-monitor -p CapabilityBoundingSet -p AmbientCapabilities -p DeviceAllow
getfacl -p /run/docker.sock
curl --noproxy "*" -s http://127.0.0.1:8090/api/health
```

浏览器打开：

```text
http://<NAS-IP>:8090/
```

演示模式：

```text
http://<NAS-IP>:8090/?demo=1
```

## 6.4 升级

```bash
cd HOMEPORT-NAS-Monitor
sudo ./install.sh
```

不要只覆盖文件：v1.2.12 的 systemd 并发/文件句柄限制、账户、ACL 服务、能力集和设备组白名单需要同步更新。升级会自动创建 `homeport-docker` 账户并替换旧的 root Docker 代理单元。

系统盘 md 从多成员缩容后如需明确接受当前成员数，使用 `sudo ./install.sh --accept-md-shrink md0`；之后恢复自动冗余检查用 `sudo ./install.sh --forget-md-shrink md0`。接受参数只接受当前系统盘 md 且要求阵列完全在线。

---

# 7. 账户与权限

## 7.1 专用账户

安装脚本创建两个不可登录的系统账户（UID/GID 由 `useradd --system` 分配，以下为示例）：

```text
homeport:x:987:981:HOMEPORT NAS Monitor:/nonexistent:/usr/sbin/nologin
homeport-docker:x:986:980:HOMEPORT Docker read-only proxy:/nonexistent:/usr/sbin/nologin
```

两个账户共同点：

- 系统账户，无家目录
- shell 为 `/usr/sbin/nologin`
- 密码锁定
- 不加入 `docker`、`disk` 等高危组

差异：

- `homeport` 仅在组存在时加入 `video` / `render`，用于读取 GPU 设备
- `homeport-docker` 不加入任何附加组；只通过 `/run/docker.sock` 的 ACL 访问 Docker

> `docker` 组等价于 root。安装脚本会主动移除两个账户上遗留的 `docker` 组成员身份。

## 7.2 能力集

| 能力 | 用途 |
| --- | --- |
| `CAP_SYS_RAWIO` | SATA SMART、部分硬件访问 |
| `CAP_DAC_READ_SEARCH` | 读取 DMI、RAPL、i2c/hwmon 等 root-only 文件 |
| `CAP_NET_ADMIN` | `ethtool -m` 光模块诊断 |

默认**不授予** `CAP_SYS_ADMIN`。NVMe SMART 管理命令通常需要它，安装时使用 `INSTALL_NVME_SMART=1`：

```bash
sudo env INSTALL_NVME_SMART=1 ./install.sh
```

安装脚本会生成 `/etc/systemd/system/nas-monitor.service.d/10-nvme-smart.conf`，只在这个 drop-in 中加回 `CAP_SYS_ADMIN`。没有 NVMe 的机器不要开启。

## 7.3 设备白名单

systemd 的设备节点路径**不支持通配符**，所以使用设备组：

```text
DevicePolicy=closed
DeviceAllow=char-sg* rw
DeviceAllow=char-bsg* rw
DeviceAllow=char-i2c* rw
DeviceAllow=char-nvidia* rw
DeviceAllow=char-drm* rw
DeviceAllow=block-sd* r
DeviceAllow=block-blkext* r
DeviceAllow=block-md* r
DeviceAllow=block-device-mapper* r
DeviceAllow=/dev/zfs rw
```

- 不再开放 `/dev/mem`；Debian 12 的 dmidecode 3.4 会读 `/sys/firmware/dmi/tables/DMI`，实测内存信息正常。
- `block-sd*` / `block-blkext*` 只给 `r`；监控只执行 `smartctl -a` 等只读命令。
- `/dev/zfs` **必须保留 `rw`**：libzfs 初始化会以读写方式打开，改成 `r` 会直接报 `Failed to initialize the libzfs library`。监控自身只执行 `zpool status` / `zfs list` 等只读操作。

## 7.4 Docker 只读代理

监控账户和 Docker 代理账户都不加入 `docker` 组。v1.2.2 起代理以独立的 `homeport-docker` 账户运行：

- `homeport-docker-acl.service` 给 `/run/docker.sock` 增加 `u:homeport-docker:rw` ACL
- `homeport-docker-proxy.service` 以 `homeport-docker` 身份运行，`CapabilityBoundingSet` 为空
- ACL 服务使用最小沙箱（`ProtectSystem=full`、空能力集）并跟随 `docker.socket` / `docker.service` 重启
- 只监听 `127.0.0.1:2377`
- 默认只接受回环主机名的 `Host` 头（`127.0.0.1` / `localhost` / `::1`），其它返回 403；设置 `NAS_MONITOR_DOCKER_ALLOW_REMOTE=1` 时放宽
- 只允许 `GET /containers/json?all=1`
- 只返回容器名称和状态
- 拒绝 start / stop / exec / logs 等路径

ACL 在 Docker 重启后可能丢失，因此 ACL 服务设置了 `PartOf=docker.service`，并同时被 `docker.service` 拉起；正常重启 Docker 会自动重新授权。如果手动替换了 socket，执行：

```bash
sudo systemctl restart homeport-docker-acl
```

**安全边界说明**：能访问 Docker socket 仍等价于 Docker root。非 root 代理解决的是“代理进程不是 UID 0”，减少 Docker 之外的文件读取和信号权限；它不能阻止代理被利用后通过 Docker API 挂载宿主机。最彻底的做法是不启用 Docker 监控（`INSTALL_DOCKER_PROXY=0`）。

socket 的 ACL 不区分只读与读写，只应授权给 `homeport-docker`。**不要再用这个账户运行其他进程，也不要给它增加用户组或目录权限**；代理只提供容器列表接口，并限制并发连接。

不需要 Docker 监控时：

```bash
sudo env INSTALL_DOCKER_PROXY=0 ./install.sh
# 或
sudo systemctl disable --now homeport-docker-proxy homeport-docker-acl
```

---

# 8. 目标环境网络与硬件

## 8.1 推荐拓扑

```text
25G 单口 ── 主力机直连（独立子网，无默认网关）
板载 10G 口 1 ── 交换机 / br0 / 默认路由 / Docker / VM
板载 10G 口 2 ── 备用或 LACP
IPMI 管理口 ── 独立管理 VLAN
1G 口 ── 冷备，配置保留
```

| 网络 | 地址示例 | 说明 |
| --- | --- | --- |
| 25G 直连 | `10.25.0.1/30` | 不配 gateway；主力机 `10.25.0.2/30` |
| 10G 上联 | `192.168.101.100/24` | 默认路由、Docker、VM、Tailscale 业务 |
| 管理网 | `192.168.99.10/24` | IPMI；不暴露公网 |
| 1G 救援 | 独立管理网段 | 平时不插线，保留配置 |

## 8.2 驱动与兼容性

- CX4121A：Mellanox ConnectX-4 Lx，`mlx5_core` 内核驱动，无需 OFED
- 25G 单口卡：ConnectX-4 Lx 单口 SFP28，PCIe 3.0 x8
- 板载 10G：确认 SFP+ 控制器和模块兼容，Debian 一般使用 `ixgbe`
- P400：Pascal 架构，确认 Debian 13 当前 NVIDIA 驱动分支仍支持；如主线已停止支持 Pascal，锁定 535/550 分支
- 25G 直连不建议加入 Tailscale 或网桥；主力机只加直连路由
- 10G 上联用于 Docker/VM 桥接和远程业务访问

## 8.3 IPMI 与 Tailscale

- IPMI 放在独立管理 VLAN
- Tailscale 子网路由器不要只放在 NAS 上，否则 NAS 故障时 IPMI 也会失联
- 建议在管理 VLAN 放一个常开的 N100/树莓派，advertise `192.168.99.0/24`
- Headscale / DERP 中继放在 NAS 之外
- 不做公网端口映射；远程通过 Tailscale 访问

---

# 9. 运维

## 9.1 常用命令

```bash
systemctl status nas-monitor --no-pager
journalctl -u nas-monitor -f
systemctl restart nas-monitor
curl -s http://127.0.0.1:8090/api/status | python3 -m json.tool | head
sudo /usr/bin/python3 /opt/nas-monitor/server/nas_monitor.py --md-list
systemctl status homeport-docker-acl --no-pager
systemctl status homeport-docker-proxy --no-pager
getfacl -p /run/docker.sock
```

## 9.2 运行参数

```bash
sudo python3 server/nas_monitor.py \
  --host 0.0.0.0 \
  --port 8090 \
  --interval 5 \
  --smart-interval 30 \
  --storage-interval 30
```

| 参数 | 默认 | 说明 |
| --- | --- | --- |
| `--host` | `0.0.0.0` | 监听地址 |
| `--port` | `8090` | 监听端口 |
| `--interval` | `5` | CPU/内存/温度/网络刷新秒数 |
| `--smart-interval` | `30` | SMART/ZFS 详情/服务刷新秒数 |
| `--storage-interval` | `30` | 通用存储空间扫描刷新秒数（独立子进程，不与快采链路耦合） |
| `--max-clients` | `32` | 最大并发 HTTP 连接数，超限返回 503 |
| `--allowed-hosts` | 空（不校验） | 逗号分隔的 Host 头白名单；非白名单请求返回 403，也可用 `NAS_MONITOR_ALLOWED_HOSTS` |
| `--md-list` | `—` | 列出全部 md 阵列并标明系统盘 / 存储空间 / 无法判断后退出 |

## 9.3 企业微信机器人推送

企业微信群机器人可以接收监控告警和每日状态。Webhook 地址的 `key` 属于凭据，
不要写进仓库、脚本参数或聊天记录。

- 出现警告/严重告警时立即推送，内容沿用网页告警的具体项目与数值（包括硬盘 SMART 异常项）
- 异常持续时每 6 小时提醒一次，恢复时推送一条恢复通知
- 每天 08:00 推送一条系统状态；如果 8 点服务未运行，启动后会补发当天一条
- 级别为“提示”的信息项不推送
- SMART/ZFS 慢数据尚未就绪时，CPU/内存等快数据告警仍会立即推送，慢数据告警保持上次状态；每日状态会注明慢数据未就绪。长消息分片失败后从已发送位置续传，告警与每日状态使用独立退避

首次配置可在运行 `sudo ./install.sh` 时按提示输入（不显示输入内容，留空跳过）。
非交互或更换地址时，准备一个只含一行 Webhook URL 的 `600` 权限文件：

```bash
sudo env NAS_MONITOR_WECOM_WEBHOOK_FILE=/root/wecom-url.txt ./install.sh
```

地址最终保存在 `/etc/nas-monitor/wecom-webhook`（目录 `700 root:root`、文件 `600 root:root`），
文件中**只放一行 Webhook URL，不写 `HOMEPORT_WECOM_WEBHOOK=` 这样的变量名**。
systemd 用 `LoadCredential=` 把文件内容交给服务，不会进入进程环境变量，也不会被
写进 systemd 日志；升级会保留已有配置，不会进入项目目录、前端或 API。旧格式的
`/etc/nas-monitor/wecom.env` 会在重装时尝试迁移并清理。
写入新地址后安装脚本会发送一条测试消息；手动修改 `wecom-webhook` 后需要
`sudo systemctl restart nas-monitor`。测试消息也可单独发送：

```bash
sudo /usr/bin/python3 /opt/nas-monitor/server/nas_monitor.py --test-notify
```

推送计时和去重状态保存在 `/var/lib/nas-monitor/notify-state.json`（由 unit 的
`StateDirectory=nas-monitor` 提供），重启后仍延续 6 小时提醒和恢复判断。
如果 Webhook 地址泄露，删除企微群机器人并重新创建。

## 9.4 配置与排查

- 服务单元：`/etc/systemd/system/nas-monitor.service`
- Docker ACL 单元：`/etc/systemd/system/homeport-docker-acl.service`
- Docker 代理单元：`/etc/systemd/system/homeport-docker-proxy.service`
- 项目目录：`/opt/nas-monitor`
- 服务账户：`homeport`
- Docker 代理账户：`homeport-docker`
- Docker socket：`/run/docker.sock`（默认；ACL 授权给 `homeport-docker`）
- 前端资源带版本号，升级后刷新即可，不需要清缓存

---

# 10. 故障排查

## 10.1 SMART 显示“不可用”

1. 先用 root 确认硬件本身能读：

```bash
sudo smartctl -a /dev/sda
sudo smartctl -a -j /dev/sda
```

2. 检查服务权限和设备白名单：

```bash
systemctl show nas-monitor -p User -p AmbientCapabilities -p DevicePolicy -p DeviceAllow
```

3. 确认 `DeviceAllow` 使用设备组，而不是 `/dev/sd*` 这种路径通配符。systemd 的设备节点路径不支持通配符，错误配置会导致 `smartctl` 返回 `Operation not permitted`。

4. 若设备通过 USB/RAID 控制器，尝试 `-d sat`、`-d usbjmicron` 等；采集器会自动尝试。

## 10.2 没有温度 / 电压 / 内存温度

```bash
sudo apt install lm-sensors
sudo sensors-detect
sensors
```

- CPU：`coretemp` / `k10temp`
- 主板：`nct6775` / `it87`
- RECC 内存：`jc42` / `spd5118`
- 硬盘：`drivetemp` 或 SMART

驱动不暴露对应 hwmon 时，页面显示“—”或隐藏区块是正常降级。

## 10.3 没有显卡数据

```bash
nvidia-smi
lspci -nn | grep -Ei 'vga|3d|display'
```

- NVIDIA：确认 proprietary 驱动和 `nvidia-smi`
- AMD：`amdgpu` / hwmon
- Intel：`xe` / `i915` / hwmon
- AMD / Intel 没有统一编码器占用接口时，编解码显示“—”

如果 AMD / NVIDIA / Intel 显卡都检测不到，页面会直接隐藏机器配置和实时功耗中的显卡项目，不显示空占位。

Aspeed BMC 显卡及其 hwmon 传感器不属于支持范围，会被直接跳过（不当作显卡，也不显示其温度）。

## 10.4 没有光模块数据

```bash
sudo ethtool <iface>
sudo ethtool -m <iface>
```

需要网卡驱动、模块和交换机支持；25G 口接 10G 交换机时确认模块和端口都支持 10G。

## 10.5 Docker 容器不显示 / 权限被拒绝

```bash
id homeport-docker
systemctl status homeport-docker-acl --no-pager
systemctl status homeport-docker-proxy --no-pager
getfacl -p /run/docker.sock
journalctl -u homeport-docker-acl -u homeport-docker-proxy -n 50 --no-pager
```

常见原因：

- 缺少 `setfacl`：`sudo apt install -y acl`，再重启 ACL 服务
- Docker 重启后 socket 被重建、ACL 丢失：`sudo systemctl restart homeport-docker-acl`
- 代理账户被误加入 `docker` 组：`id -nG homeport-docker` 检查并移除
- 安装时没有 Docker socket，后来才装 Docker：重新运行 `sudo ./install.sh`
- 不需要 Docker 监控：`INSTALL_DOCKER_PROXY=0` 或禁用两个 Docker 单元

## 10.6 页面显示演示数据

- 检查采集器：`systemctl status nas-monitor`
- 检查端口：`ss -lntp | grep 8090`
- 检查 `/api/status`
- 检查反向代理是否转发 `/api/status`

---

# 11. API 与安全

## 11.1 API

- `GET /api/status`：完整状态 JSON；`meta.freshness` 包含快/慢采集时间、阈值与过期状态
- `GET /api/health`：采集器健康状态；快数据过期或预热返回 503，慢数据过期返回 200 + `degraded`

`meta.freshness.level` 取值为 `ok` / `warming` / `degraded` / `stale`。`degraded` 表示 CPU/内存仍实时，但 SMART/ZFS 数据已过期。

API 没有鉴权；不要在公网直接暴露。内网使用建议配合防火墙、Nginx Basic Auth 或 Tailscale ACL。Basic Auth 的密码以明文 HTTP 传输，**启用 Basic Auth 时需要同时使用 HTTPS**；高延迟或手机网络下，建议在 Nginx 加上 `limit_req` 限流。

## 11.2 安全建议

- 仅内网或 Tailscale 访问
- 使用 `examples/nginx.conf` 反代时，必须先用 systemd drop-in 把主服务改为 `--host 127.0.0.1` 并封禁外部 8090，否则 Basic Auth 与限流可被绕过
- 不将 8090、SSH、SMB 直接映射到公网
- IPMI 放入独立管理 VLAN，不暴露公网
- 修改 IPMI 默认密码，关闭未使用服务
- 定期更新 Debian、驱动和固件
- 默认不授予 `CAP_SYS_ADMIN`、不开放 `/dev/mem`；磁盘设备只读；`/dev/zfs` 因 libzfs 限制保留 `rw`，监控只执行只读 ZFS 命令
- 分享截图前注意主机名、IP、序列号等敏感信息

---

# 12. 部署验收清单

- [ ] `systemctl is-active nas-monitor` 为 active
- [ ] `id homeport` 显示 nologin、无家目录、密码锁定
- [ ] `id homeport-docker` 显示 nologin、无家目录、密码锁定，且不在 `docker` 组
- [ ] `systemctl is-active homeport-docker-acl` 为 active（启用 Docker 监控时）
- [ ] `getfacl /run/docker.sock` 能看到 `user:homeport-docker:rw-`
- [ ] `systemctl show homeport-docker-proxy -p User` 为 `homeport-docker`
- [ ] 默认没有 `CAP_SYS_ADMIN`，`DeviceAllow` 不含 `char-mem`，`block-sd*` / `block-blkext*` 为 `r`
- [ ] 有 NVMe 且开启 `INSTALL_NVME_SMART=1` 时，drop-in 中存在 `CAP_SYS_ADMIN`
- [ ] `curl --noproxy "*" /api/health` 返回 ok
- [ ] 页面能打开，日期时间正常走动
- [ ] CPU / 内存 / 温度有真实数据
- [ ] SMART 全部目标盘可读，0E / 坏道规则正确
- [ ] ZFS 池 ONLINE，容量、Scrub、数据集正常
- [ ] mdadm 阵列状态和成员数正确
- [ ] 25G / 10G 链路速率、光模块数据正确
- [ ] NVIDIA / AMD / Intel 显卡识别正确
- [ ] Docker 容器列表和状态正确
- [ ] 手机宽度无横向溢出
- [ ] 拔掉管理网线后仍能通过目标网络访问
- [ ] 告警和“不可用”状态没有误报

---

# 13. 版本记录

| 版本 | 日期 | 变更 |
| --- | --- | --- |
| v1.1.0 | 2026-12-02 | SMART 只保留坏道、备用空间、寿命等重点指标；增加十六进制编号 |
| v1.1.1 | 2026-12-03 | 增加 NVMe `0E` / `03` 严重监控 |
| v1.2.0 | 2026-12-03 | 增加 RECC 温度、主板电压、CPU/GPU 功耗、mdadm、25G 光模块、Docker；新增 `homeport` 最小权限账户 |
| v1.2.1 | 2026-12-03 | 修复 systemd 设备路径通配符导致 SMART 被拒绝；增加 SMART 空数据检测、`-d sat` 重试和温度显示 |
| v1.2.2 | 2026-12-09 | Docker 代理改为专用账户 `homeport-docker` + socket ACL，不再以 root 运行；新增 `homeport-docker-acl.service`；安装脚本支持 `INSTALL_DOCKER_PROXY=0`；补充 ACL 排查与验收项 |
| v1.2.3 | 2026-12-09 | 温度与散热移除“硬盘最高”，硬盘温度只在硬盘详情展示；检测到独立显卡时显示单一“独立显卡”温度 |
| v1.2.4 | 2026-12-09 | 安全加固：默认移除 `/dev/mem` 和 `CAP_SYS_ADMIN`，磁盘设备改为只读，`/dev/zfs` 保留 `rw`；新增 `INSTALL_NVME_SMART=1` 可选 NVMe SMART 能力 |
| v1.2.5 | 2026-12-09 | 安装脚本校验 `NAS_MONITOR_DIR`，避免 sed 特殊字符和嵌套复制；部署后显式检查 Docker socket ACL，失败时告警 |
| v1.2.6 | 2026-12-10 | 冷启动先返回快照；SATA SMART 使用 `-n standby,0` 并复用待机盘缓存；Docker 代理关闭 keep-alive；安装脚本拒绝 `..`；systemd 增加 ZFS 导入顺序、`MemoryMax=256M`、`SyslogIdentifier` 和 ACL 沙盒 |
| v1.2.7 | 2026-12-11 | 安装脚本账户校验并写入自定义账户 unit；SMART/ZFS 后台采集、时间预算与 `-d` 透传缓存；降级池告警改用 `status/action`；HTTP 空闲连接超时；前端保留最后实时数据并区分预热/离线；温度等级由后端统一；硬盘列表增量更新 |
| v1.2.8 | 2026-12-11 | Docker 代理响应上限提升到 8 MB，区分截断 / 无效 JSON / HTTP 错误并在 `finally` 关闭连接；`read_int` 改为整型优先；前端初始化 `resizeTimer` |
| v1.2.9 | 2026-12-11 | 原地安装要求目录由 root 管理且不可被组/其他用户写入；权限加固只作用于 HOMEPORT 管理文件；服务账户辅助组白名单；Docker 代理拒绝非回环监听 |
| v1.2.10 | 2026-12-14 | 修复 CPU / 内存趋势图网格线比例错误；抑制 keep-alive 空闲超时的误报日志 |
| v1.2.11 | 2026-12-20 | 新增企业微信机器人告警推送（systemd 凭据、每日 08:00 状态、异常持续提醒与恢复通知）；完成静态审计 AUD-01–AUD-07 修复（恢复确认、自检解析、数据过期与健康检查、ZFS 数据错误、待机识别、硬盘详情刷新、Docker 代理超时与并发限制）；修正 SMART 提示块错位、md 阵列命名和 AMD 缺省名称 |
| v1.2.12 | 2026-12-21 | 主服务 HTTP 并发上限 32（超限返回 503），systemd 增加 `TasksMax=128` / `LimitNOFILE=512`；企微 Webhook 发送前仅接受官方 HTTPS 端点；Release CI 运行回归测试并锁定 checkout 提交；补充 Docker ACL、Basic Auth HTTPS 与 Nginx 限流说明 |
| v1.2.13 | 2026-12-27 | 新增 ZFS 池实时读写速度（池级 I/O 计数差分，旧版回退 objset 汇总）；企微 Webhook 查询参数严格校验并禁止重定向；区分待机盘与 SMART 不可用；install.sh 企微凭据目录与临时文件清理加固 |
| v1.2.14 | 2026-12-30 | 通用存储空间扫描与同级依赖展示；ZFS ARC 命中率与占用趋势；无显卡时隐藏相关展示并跳过 Aspeed BMC；ZFS 存储池卡片移除容量展示；加固存储扫描隔离与子进程回收，修复企微通知、待机盘缓存、Host 白名单与 SATA SSD 温度告警 |

> v1.2.7 起未修复 NVMe 设备白名单、UPS 带单位数值和光模块 TX/RX 解析：测试机没有这些硬件，等实际部署机到位后验证并修复。

---

<div class="doc-end">HOMEPORT · NAS 状态中心 · v1.2.14</div>
