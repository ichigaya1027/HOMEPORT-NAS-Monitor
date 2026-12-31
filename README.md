# HOMEPORT · NAS 状态中心

一个面向 **Debian NAS** 的只读监控网页：CPU / 内存、RECC 内存温度、主板电压、ZFS、SMART、CPU / GPU 功耗、mdadm、25G 光模块、Docker 与机器配置集中在一页，桌面和手机都能看。

> 完整使用与部署文档：[Markdown](docs/HOMEPORT-使用说明.md) · [HTML](docs/HOMEPORT-使用说明.html)

> **v1.2.14**：存储空间改为通用本地存储对象扫描，同级展示 ZFS 池与独立文件系统并解析 MD / LVM / ZFS 依赖链，按用户可用容量去重统计；新增 ZFS ARC 命中率与占用趋势；未检测到显卡时隐藏相关展示并跳过 Aspeed BMC；ZFS 存储池卡片移除容量展示（容量统一在“存储空间”）；加固存储扫描隔离与子进程回收，并修复企微通知、待机盘缓存、Host 白名单、SATA SSD 温度告警等问题。

> **v1.2.13**：新增 ZFS 池实时读写速度（读取 OpenZFS 池级 I/O 计数，旧版回退 objset 汇总；快照合并后不再被慢采集缓存覆盖）；同时带上已推送未发版的修复：企微 Webhook 查询参数严格校验与禁止重定向、待机盘与 SMART 不可用区分、install.sh 企微凭据目录与临时文件清理。

> **v1.2.12**：补齐安全审计加固——主服务 HTTP 并发上限 32（超限返回 503）并增加 systemd `TasksMax` / `LimitNOFILE`；企微 Webhook 发送前仅接受官方 HTTPS 端点；Release CI 运行回归测试并锁定 checkout 提交；补充 Docker ACL 权限边界、Basic Auth 必须配 HTTPS 与 Nginx 限流说明。

> **v1.2.11**：新增企业微信机器人告警推送（systemd `LoadCredential` 凭据、每日 08:00 状态、异常持续提醒与恢复通知）；完成 v1.2.10 静态审计 AUD-01–AUD-07 修复（恢复确认、自检结果、快慢数据过期、ZFS 数据错误、待机识别、硬盘详情刷新、Docker 代理超时与并发限制）；修正 SMART 提示块错位、md 阵列命名和 AMD 缺省名称。

> **v1.2.10**：修复 CPU / 内存趋势图网格线比例错误（`grid` 值改为 0–1 比例，网格线回到图表内）；抑制 keep-alive 空闲超时产生的误报 `Request timed out` 日志。

> **v1.2.9**：原地安装要求目录由 root 管理且不可被组/其他用户写入；权限加固只作用于 HOMEPORT 管理文件，不再递归 chown/chmod 整个目录；服务账户增加辅助组白名单；Docker 代理拒绝非回环监听（`NAS_MONITOR_DOCKER_ALLOW_REMOTE=1` 可显式覆盖）。

> **v1.2.8**：Docker 代理响应上限提升到 8 MB，区分截断 / 无效 JSON / HTTP 错误并在 `finally` 关闭 socket；`read_int` 改为整型优先；前端补齐 `resizeTimer` 初始化。

> **v1.2.7**：安装脚本增加账户安全校验并把自定义监控账户写入 systemd 单元；SMART/ZFS 慢采集移入后台线程，增加单轮时间预算与 `-d` 透传类型缓存；降级池告警改用 `status/action`；HTTP 空闲连接 15 秒超时；前端失败时保留最后一份实时数据、区分预热与离线；温度等级由后端统一输出；硬盘列表增量更新；无障碍与文档修正。

> **v1.2.6**：冷启动先返回快照、SATA `smartctl` 增加 `-n standby,0` 并复用待机盘缓存、Docker 代理关闭 keep-alive；安装脚本拒绝 `..` 路径；systemd 增加 ZFS 导入顺序、内存上限和 ACL 沙盒。

> **v1.2.5**：安装脚本校验 `NAS_MONITOR_DIR`（拒绝相对路径、`&`/`|`/空白），并在部署后显式检查 Docker socket ACL，不再静默吞掉授权失败。

> **v1.2.4**：安全加固——默认移除 `/dev/mem` 和 `CAP_SYS_ADMIN`，磁盘设备只给读权限，`/dev/zfs` 保持 `rw`；NVMe SMART 用 `INSTALL_NVME_SMART=1` 单独开启。

> **v1.2.3**：温度与散热区块移除“硬盘最高”（硬盘温度只看下方硬盘详情）；检测到独立显卡时显示单一“独立显卡”温度。

> **v1.2.2**：Docker 代理不再以 root 运行，改为专用账户 `homeport-docker` + `/run/docker.sock` ACL；新增 `homeport-docker-acl.service`，并支持 `INSTALL_DOCKER_PROXY=0` 完全跳过 Docker 监控。


![HOMEPORT NAS 状态中心桌面预览](docs/preview-desktop.png)

<p align="center">
  <img src="docs/preview-mobile.png" width="360" alt="手机端预览">
</p>


- 前端：原生 HTML / CSS / JS，无构建步骤、无 CDN、离线可用
- 后端：Python 3 标准库单文件采集器，只在需要时调用系统工具
- 主题：深色 / 浅色，跟随按钮切换并记忆选择
- 自适应：桌面宽屏、平板、手机三档布局
- 自带演示数据：没有后端也能直接预览全部监控项

## 页面包含什么

| 区域 | 内容 |
| --- | --- |
| 顶栏 | 当前日期、时间（每秒更新）、时区、主机名、手动刷新、主题切换 |
| 总览 | CPU、内存、存储空间占用、最高温度四项 KPI，以及全局健康状态 |
| 告警 | SMART / ZFS / 温度 / 容量 / UPS 汇总，按严重程度排序 |
| 处理器与内存 | CPU / 内存环形仪表、负载均值、频率、进程数、交换空间、32 线程负载条、趋势窗口（默认约 5 分钟，随采样间隔变化） |
| 总览 · 存储空间占用 | 汇总所有本地存储对象（ZFS 池按逻辑容量计一次，非 ZFS 的独立单盘/单分区文件系统按实际文件系统身份去重），显示已用 / 总量、使用率进度条和剩余容量；总量只算用户可用容量，不含 ZFS 池级保留和文件系统 root 保留块 |
| ZFS 存储池 | 健康状态、RAID 级别（条带 / 镜像 / RAIDZ1–3）、实时读写速度、碎片率、去重比、数据校验结果、数据集占用、ARC 命中 / 数据 / 元数据 / 上限，以及 ARC 命中率与占用趋势 |
| 存储空间 | 同级列出 ZFS 池与独立本地文件系统（ZFS / Btrfs / ext4 / XFS / F2FS 等），显示名称、类型、挂载点、已用 / 总量、可用容量、使用率和进度条；底层 MD / LVM / ZFS 成员设备不重复累加 |
| 温度与散热 | CPU、独立显卡、NVMe、RECC 内存、主板温度，风扇转速，APC UPS 状态；硬盘温度在下方硬盘详情 |

> 硬盘温度仍保留在下方“硬盘健康”详情和温度告警中；温度卡片不再重复显示“硬盘最高”。
| 供电与功耗 | 主板 +3.3V / +5V / +12V / Vcore，CPU 封装 RAPL 功耗，GPU 功耗与占用 |
| 系统盘 | 以根文件系统依赖链识别系统盘：单盘显示物理盘，系统 md 显示阵列、成员数、重建进度；仅显示类型与健康，右侧显示根文件系统剩余 / 总量；系统 md 缩容后无冗余会告警 |
| 网络与服务 | 25G 链路速率、光模块温度 / TX / RX 光功率、接口 / IP、SMB / NFS / Plex / Tailscale 状态 |
| Docker | 容器名称与运行状态（只读列表，不显示日志，也不提供操作） |
| 机器配置 | CPU、NVIDIA / AMD / Intel 显卡、内存、主板、Debian、内核、硬盘数量与型号、网卡 |
| 硬盘健康 | 每块盘的温度、通电时间、SMART 状态；点开查看关键属性、备用空间、历史记录与异常项 |

SMART 有异常时，硬盘卡片顶部会直接显示异常项和原始值，例如：

```
sdc 发现 SMART 异常
05 重分配扇区 = 8 · C5 待映射扇区 = 2
```


## SMART 告警策略

v1.1.0 起只把真正影响数据安全的关键指标计入“需要关注”；v1.1.1 补充 NVMe `0E` 与 `03`；v1.2.0 保持该策略并新增硬件监控：

| 类别 | 监控项 | 说明 |
| --- | --- | --- |
| 坏道 / 坏块 | ATA `05`、`A0`、`B8`、`BB`、`C5`、`C6`；NVMe `0E` `media_errors` | `05` 重分配扇区、`C5` 待映射扇区、`C6` 离线不可纠正等非 0 时告警；NVMe 0E 非 0 按严重异常处理 |
| 备用空间 | NVMe `03` `available_spare`；SATA `E7` / `E8` / `E9` | 低于阈值或一次采样下降 ≥ 5% 时告警 |
| 寿命 | NVMe `percentage_used`；SATA SSD 剩余寿命 / 磨损指示 | 寿命消耗 ≥ 90% 时告警 |
| 整体健康 | `SMART overall-health` | 自检失败时告警 |

以下项目**只作为历史记录展示，不再计入头部告警或硬盘健康状态**：

- `C4` 重分配事件数
- `C7` 接口 CRC 错误数
- ATA / NVMe 错误日志条数
- 异常断电次数

SATA 盘查询时使用 `smartctl -n standby`：待机盘不会被唤醒，页面状态显示“待机”，摘要单独计数并复用上一轮 SMART 结果；下一次磁盘活跃后再更新。

SMART 项目编号统一显示为两位十六进制，例如 `05`、`0E`、`B8`、`C5`、`C7`。这样一块只有历史 CRC、但 05/C5/C6 都为 0 的硬盘会显示“正常”，历史值仍可在硬盘详情里查看。

NVMe 的 `0E`（Media and Data Integrity Errors，介质与数据完整性错误）非 0 时不是普通提示：它通常意味着已经出现无法纠正的坏块或数据损坏风险，页面会按严重异常处理，建议立即备份并考虑更换。


## 新增硬件监控

### RECC 内存温度

每条 DDR4 RECC 的 TSOD 通常通过 `jc42` 驱动暴露为独立 hwmon：

```bash
sudo modprobe jc42
sensors | grep -i -A2 'jc42\|dimm'
```

页面会把每条内存显示为“内存 1”“内存 2”，并纳入温度告警。DDR5 的 `spd5118` 也在识别范围内。

### 主板电压

从 Super I/O（`nct6775`、`it87` 等）读取 `in*_input`，识别并显示：

- `+3.3V`
- `+5V`
- `+12V`
- `Vcore`

电压偏离标称值 5% 时提示，偏离 10% 时严重告警。部分主板驱动不提供标签，则不会猜测电压数值。

### CPU 封装功耗

读取 Intel RAPL：

```text
/sys/class/powercap/intel-rapl:0/energy_uj
```

通过累计能量差值计算实时瓦数。AMD CPU 如果没有对应的 powercap 接口，页面显示“—”，不会伪造数值。

### 显卡兼容

- **NVIDIA**：`nvidia-smi`，读取名称、温度、占用、显存、功耗、驱动、NVENC / NVDEC 占用
- **AMD**：`amdgpu` DRM / hwmon，读取温度、功耗、占用、VRAM
- **Intel 独显**：`xe` / `i915` DRM / hwmon，读取温度、功耗、占用、显存
- 多显卡时优先选择独显；AMD / Intel 没有统一的编码器占用接口时，编解码显示“—”
- 检测不到 AMD / NVIDIA / Intel 显卡时，机器配置和实时功耗中的显卡项目直接隐藏，不显示空占位
- Aspeed BMC 显卡及其 hwmon 传感器不属于支持范围，会被直接跳过（不当作显卡，也不显示其温度）

### 系统盘

以承载 `/` 的文件系统挂载链为入口，沿 md / LVM 依赖追溯系统盘。单盘时显示物理盘，系统盘为 md RAID 时显示阵列、成员数、重建进度，行内只显示类型与健康；右侧显示根文件系统的剩余 / 总量（总量按存储空间同一口径，为已用 + 可用）。没有 md 时仍显示单盘，UEFI 下各盘独立的 EFI 分区不会影响系统盘判断。

系统盘 md 会记录历史最高成员数。若从多成员缩容到较低但 ONLINE 的成员数，会显示并告警“无冗余”；首次建立就是单成员的阵列按正常处理。降级、故障和无冗余进入顶部告警，告警按用途标注“系统盘 / 存储空间 / 磁盘阵列”。如已确认接受缩容，可执行 `sudo ./install.sh --accept-md-shrink md0`；恢复自动检查用 `sudo ./install.sh --forget-md-shrink md0`。接受是持久配置：阵列恢复冗余后不会自动解除，需要执行 `--forget-md-shrink` 才会重新触发后续缩容告警。

### 25G 网卡与光模块

链路速率直接取 `/sys/class/net/<iface>/speed`，25G 会显示为 `25 GbE`。光模块通过：

```bash
sudo ethtool -m <iface>
```

读取温度、电压、TX / RX 光功率。需要网卡驱动支持，并且采集服务拥有 `CAP_NET_ADMIN`。

### Docker 容器状态

监控服务和 Docker 代理都**不会加入 `docker` 组**（该组等价于 root 权限）。v1.2.2 起改用“专用账户 + socket ACL”：

- `homeport-docker-proxy.service` 以系统账户 **`homeport-docker`** 运行，`CapabilityBoundingSet` 为空
- `homeport-docker-acl.service` 只做一件事：给 `/run/docker.sock` 增加 `u:homeport-docker:rw` ACL
- 代理只监听 `127.0.0.1:2377`
- 代理默认只接受回环地址；`--host` 设为非回环时会拒绝启动，除非显式设置 `NAS_MONITOR_DOCKER_ALLOW_REMOTE=1`
- 代理默认只接受回环主机名的 `Host` 头（`127.0.0.1` / `localhost` / `::1`），其它返回 403；设置 `NAS_MONITOR_DOCKER_ALLOW_REMOTE=1` 时按需放宽
- 只允许 `GET /containers/json?all=1`
- 只返回容器名称和状态，拒绝 start / stop / exec / logs 等路径

如果安装时检测到 `/var/run/docker.sock`，`install.sh` 会自动创建两个账户、安装 ACL 服务并启动代理；否则 Docker 区块隐藏。需要明确的是：**能访问 Docker socket 仍然等价于 Docker root**，ACL 方案的目的不是把代理变成低权限 Docker 客户端，而是让它不再是 UID 0，减少 Docker 之外的宿主机文件读取和信号权限。

Docker socket 的 ACL 只授予 `homeport-docker` 账户，且 socket 本身没有只读/读写之分。**不要以该账户运行其他进程，也不要把它加入额外用户组或授予其他目录权限**；否则获得该账户执行权的进程同样可以操作 Docker。代理自身只提供容器列表接口并限制并发连接。

如果不需要 Docker 监控，安装时设置 `INSTALL_DOCKER_PROXY=0` 即可完全跳过代理。

> 整机墙上总功耗没有实现，页面只显示 CPU / GPU 等局部功耗。

## 运行账户与权限

`install.sh` 会创建两个不可登录的系统账户：

| 账户 | 用途 |
| --- | --- |
| `homeport` | 采集器 + Web 服务；只加入 `video` / `render`（如果存在） |
| `homeport-docker` | Docker 只读代理；不加入 `docker` 组，只通过 socket ACL 访问 |

```bash
# 两个账户都应该不可登录、无家目录、密码锁定
id homeport
id homeport-docker
getent passwd homeport homeport-docker
passwd -S homeport homeport-docker

# 确认代理账户没有被加入 docker 组
id -nG homeport-docker
```

- `--system --no-create-home --shell /usr/sbin/nologin`
- `passwd -l` 锁定密码
- 不加入 `docker`、`disk` 等高风险组
- 安装脚本会主动移除两个账户上遗留的 `docker` 组成员身份
- 仅在存在 `video` / `render` 组时把 `homeport` 加入，用于读取 GPU 设备

服务使用最小能力集：

| 能力 | 用途 |
| --- | --- |
| `CAP_SYS_RAWIO` | SATA SMART、部分硬件访问 |
| `CAP_DAC_READ_SEARCH` | 读取 DMI、RAPL、i2c/hwmon 等 root-only 文件 |
| `CAP_NET_ADMIN` | `ethtool -m` 光模块诊断 |

默认**不授予** `CAP_SYS_ADMIN`。NVMe SMART 管理命令通常需要它，安装时显式开启：

```bash
sudo env INSTALL_DEPS=1 INSTALL_NVME_SMART=1 ./install.sh
```

开启后安装脚本会生成 `/etc/systemd/system/nas-monitor.service.d/10-nvme-smart.conf`，只给这个 drop-in 加回 `CAP_SYS_ADMIN`。

此时主 Web 进程会常驻 `CAP_SYS_ADMIN`。如果长期启用，后续版本可考虑把 NVMe SMART 采集拆成单独进程；当前请仅在有 NVMe 的机器上开启，并保持接口只在内网或 Tailscale 中可达。

同时使用：

- `CapabilityBoundingSet` 默认限定为上述三项
- `DevicePolicy=closed` + 设备白名单（`block-sd* r`、`block-blkext* r`、`block-md* r`、`/dev/zfs rw`、`char-sg* rw` 等）
- 不再允许 `/dev/mem`；dmidecode 在 Debian 12 上读 `/sys/firmware/dmi/tables/DMI`
- 磁盘设备只给 `r`；`/dev/zfs` 必须保持 `rw`，libzfs 初始化需要写打开
- `ProtectSystem=strict`、`ProtectHome=true`、`PrivateTmp=true`
- `NoNewPrivileges=true`
- 项目文件 `root:root` 且只读，服务账户没有写权限
- `MemoryMax=256M`、`TasksMax=128`、`LimitNOFILE=512`、`SyslogIdentifier=nas-monitor`；`After=zfs-import.target` 避免 ZFS 池尚未导入时先启动
- ACL 服务使用最小沙箱和 `ProtectSystem=full`，并跟随 `docker.socket` / `docker.service` 重启

## 快速预览

### 方式一：直接看演示

```bash
cd HOMEPORT-NAS-Monitor
python3 -m http.server 8080
# 浏览器打开 http://NAS-IP:8080/?demo=1
```

也可以直接双击 `index.html`；前端检测到 `file:` 协议会自动使用演示数据。

### 方式二：运行真实采集

```bash
cd HOMEPORT-NAS-Monitor
sudo python3 server/nas_monitor.py --host 0.0.0.0 --port 8090
# 打开 http://NAS-IP:8090/
```

> 手动运行采集器时，SMART 需要 root 或相应能力；使用 systemd 安装时由不可登录的 `homeport` 账户和受限能力集运行。页面和 API 都是只读的，没有任何写入接口。

## Debian 安装

以下以 **Debian 12 (bookworm)** 为例，Debian 13 (trixie) 同样适用。

### 1. 安装依赖

```bash
sudo apt update
sudo apt install -y git python3 smartmontools lm-sensors iproute2 util-linux dmidecode ethtool acl curl
```

`acl` 提供 `setfacl`，是 v1.2.2 Docker 代理非 root 方案所必需的；`curl` 仅用于文档里的验证命令。

按需补充：

```bash
# 采集 NVMe 额外信息（可选）
sudo apt install -y nvme-cli

# APC UPS 监控（可选，安装后启动 apcupsd）
sudo apt install -y apcupsd

# NVIDIA 显卡温度 / 显存 / 功耗（需先安装官方驱动）
nvidia-smi
```

ZFS 相关命令来自系统已有的 `zfsutils-linux`，本项目**不会**自动安装或修改 ZFS。先确认：

```bash
zpool list
zfs list
```

### 2. 获取源码并安装

方式一：从 GitHub 拉源码（推荐）

```bash
git clone https://github.com/ichigaya1027/HOMEPORT-NAS-Monitor.git
cd HOMEPORT-NAS-Monitor
# NAS_MONITOR_DIR 必须是绝对路径，且不能包含 ..、&、|、%、反斜杠或空白
sudo chmod +x install.sh
# 普通 SATA / ZFS 机器：
sudo env INSTALL_DEPS=1 ./install.sh
# 有 NVMe 且需要 NVMe SMART：
sudo env INSTALL_DEPS=1 INSTALL_NVME_SMART=1 ./install.sh
```

首次安装且尚未配置 `/etc/nas-monitor/wecom-webhook` 时，脚本会在终端询问一次企业微信
Webhook（不显示输入内容，可留空跳过）；非交互部署见下文“企业微信机器人推送”。

方式二：使用离线发布包

```bash
unzip HOMEPORT-NAS-Monitor-v1.2.5.zip
cd nas-monitor
# 后续 install.sh 命令与上面相同
```

手动安装需要自行完成脚本里的账户创建、能力集配置和三个 systemd 单元安装；建议直接使用 `install.sh`，避免漏掉 `homeport` / `homeport-docker` 账户、ACL 服务或 Docker 代理。

查看状态与日志：

```bash
systemctl status nas-monitor
systemctl status homeport-docker-acl
systemctl status homeport-docker-proxy
systemctl show homeport-docker-proxy -p User -p Group -p CapabilityBoundingSet
getfacl -p /run/docker.sock
journalctl -u nas-monitor -f
```

打开：

```
http://<NAS-IP>:8090/
```

### 3. 从旧版本升级

v1.2.14 改为通用本地存储对象扫描，同级展示 ZFS 池与独立文件系统并解析 MD / LVM / ZFS 依赖链，按用户可用容量去重统计；新增 ZFS ARC 命中率与占用趋势；未检测到显卡时隐藏相关展示并跳过 Aspeed BMC；ZFS 存储池卡片移除容量展示（容量统一在“存储空间”）；加固存储扫描隔离与子进程回收，并修复企微通知、待机盘缓存、Host 白名单、SATA SSD 温度告警等问题。v1.2.13 新增 ZFS 池实时读写速度，并带上前次已推送未发版的 Webhook 加固、待机盘显示改进和 install.sh 凭据目录加固。v1.2.12 补齐安全审计加固：主服务 HTTP 并发上限 32（超限返回 503），systemd 增加 `TasksMax=128` / `LimitNOFILE=512`；企微 Webhook 发送前仅接受官方 HTTPS 端点；Release CI 运行回归测试并锁定 checkout 提交；补充 Docker ACL、Basic Auth HTTPS 与 Nginx 限流说明。v1.2.11 新增企业微信机器人告警推送，并完成 v1.2.10 静态审计修复：SMART 读取失败不再误报恢复、自检结果解析、快慢数据过期与健康判定、ZFS 数据错误告警、待机识别、硬盘详情刷新、Docker 代理超时与并发限制；同时修正 SMART 提示块、md 阵列命名和 AMD 缺省名称。v1.2.10 修复 CPU / 内存趋势图网格线比例错误，并抑制 keep-alive 空闲超时的误报日志。v1.2.9 收紧安装权限边界：原地安装要求 root 所有且不可被组/其他用户写入，权限加固只作用于项目文件，服务账户检查辅助组；Docker 代理拒绝非回环监听。v1.2.8 修正 Docker 代理的响应上限、异常分类与连接关闭，并把 `read_int` 改成整型优先。v1.2.7 增加安装账户校验、后台 SMART/ZFS 采集、降级池告警文案、HTTP 超时、前端 stale 数据保留与统一温度等级。v1.2.6 增加冷启动快速快照、SATA 待机盘缓存、Docker 代理短连接、`..` 路径拒绝和 systemd 的 ZFS 顺序/内存限制。v1.2.5 给安装脚本增加 `NAS_MONITOR_DIR` 合法性校验和 Docker socket ACL 显式检查。v1.2.4 默认移除 `/dev/mem`、磁盘写权限和 `CAP_SYS_ADMIN`，并将 `/dev/zfs` 保留为 `rw`（libzfs 初始化需要）。v1.2.2 把 Docker 代理从 root 改为专用账户 `homeport-docker` + socket ACL。升级时**不要只覆盖文件**，重新运行安装脚本：

```bash
cd HOMEPORT-NAS-Monitor
sudo ./install.sh
```

脚本会创建/更新两个账户、安装新版 systemd 单元、设置只读文件权限，并在存在 Docker socket 时启用 ACL 服务和只读代理。升级后确认：

```bash
id homeport
id homeport-docker
systemctl status nas-monitor --no-pager
systemctl status homeport-docker-acl --no-pager
systemctl status homeport-docker-proxy --no-pager
getfacl -p /run/docker.sock
```

### 4. 可选：Nginx + 局域网访问限制

参考 [`examples/nginx.conf`](examples/nginx.conf)，把 8090 隐藏到反向代理后面，并加上 Basic Auth 或 HTTPS：

```bash
sudo apt install -y nginx apache2-utils
sudo htpasswd -c /etc/nginx/.htpasswd admin
sudo cp examples/nginx.conf /etc/nginx/sites-available/nas-monitor
sudo ln -s /etc/nginx/sites-available/nas-monitor /etc/nginx/sites-enabled/
sudo nginx -t && sudo systemctl reload nginx
```

**不要把 8090 或监控页直接暴露到公网。** 页面展示主机名、IP、硬盘序列号、温度、容量等信息，应该只在内网使用。

> 示例配置假定 HOMEPORT 只监听 `127.0.0.1`。部署前请用 systemd drop-in 把 `--host` 改为 `127.0.0.1` 并确认局域网无法直连 8090；否则 Nginx 的 Basic Auth 和限流可以被绕过。示例已内置 `limit_except GET HEAD` 与 `client_max_body_size` 基线。

启用 Basic Auth 时必须同时使用 HTTPS，否则密码会以明文传输。示例配置内置了按来源 IP 的轻量 `limit_req` 限流。

## 运行参数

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
| `--interval` | `5` | 快速指标（CPU / 内存 / 温度 / 网络）刷新秒数 |
| `--smart-interval` | `30` | SMART / ZFS 数据集 / 服务等慢指标刷新秒数 |
| `--storage-interval` | `30` | 通用存储空间扫描刷新秒数（在独立子进程中执行，不占用快采链路） |
| `--max-clients` | `32` | 最大并发 HTTP 连接数，超限返回 503 |
| `--allowed-hosts` | 空（不校验） | 逗号分隔的 Host 头白名单；非白名单请求返回 403，也可用 `NAS_MONITOR_ALLOWED_HOSTS` |
| `--test-notify` | `—` | 发送一条企微测试消息后退出（读取环境变量或 `/etc/nas-monitor/wecom-webhook`） |
| `--md-list` | `—` | 列出全部 md 阵列并标明系统盘 / 存储空间 / 无法判断后退出，不启动 Web 服务 |

自定义服务列表（`名称:unit` 或 `名称=unit`，逗号分隔）：

```bash
sudo NAS_MONITOR_SERVICES="SMB:smbd,NFS:nfs-server,Docker:docker,Plex:plexmediaserver,Immich:immich-server" \
  python3 server/nas_monitor.py
```

写到 systemd 中时，用 `sudo systemctl edit nas-monitor.service` 增加 `[Service]` 段和 `Environment=NAS_MONITOR_SERVICES=...`；unit 文件本身不预置这一行。

## 企业微信机器人推送

在企微群中通过“群机器人 → 添加机器人”取得 Webhook 地址后，监控服务可以按以下规则推送：

- 出现警告或严重告警时立即推送，包含网页上显示的具体项目与数值
- 异常持续时每 6 小时提醒一次，直到恢复；恢复时发送恢复通知
- 每天 08:00 推送一条系统状态
- 级别为“提示”的信息项不推送
- SMART/ZFS 慢数据尚未就绪时，CPU/内存等快数据告警仍会立即推送，慢数据告警保持上次状态；每日状态会注明慢数据未就绪。长消息分片失败后从已发送位置续传，告警与每日状态使用独立退避

地址属于凭据，安装脚本不会把它放进命令行参数或日志：

```bash
# 交互安装：首次没有配置时会不显示内容地提示输入一次，留空跳过
sudo env INSTALL_DEPS=1 ./install.sh

# 非交互更换/首次配置：只传地址文件路径
sudo env NAS_MONITOR_WECOM_WEBHOOK_FILE=/root/wecom-url.txt ./install.sh
```

地址文件只放一行 Webhook URL，建议 `chmod 600`。安装脚本会把它写入
`/etc/nas-monitor/wecom-webhook`（目录 `700 root:root`、文件 `600 root:root`，**只放 URL，不写变量名和等号**），
由 systemd 的 `LoadCredential=` 交给服务；内容不进入进程环境变量，也不会被放进
systemd 日志。已有配置在升级时保留，不写入项目目录或 API；旧格式的
`/etc/nas-monitor/wecom.env` 会在重装时尝试迁移并清理。
写入新地址后安装脚本会发送一条测试消息；手动修改 `wecom-webhook` 后需要
`sudo systemctl restart nas-monitor`。也可单独测试：

```bash
sudo /usr/bin/python3 /opt/nas-monitor/server/nas_monitor.py --test-notify
```

推送计时和去重状态保存在 `/var/lib/nas-monitor/notify-state.json`，服务重启后
仍会延续 6 小时节奏和恢复判断。Webhook 地址泄露时，删除企微群机器人并重新创建。

## 数据来源

| 数据 | 来源 |
| --- | --- |
| CPU / 内存 / 负载 / 运行时间 | `/proc/stat`、`/proc/meminfo`、`/proc/loadavg`、`/proc/uptime`、`/sys/devices/system/cpu` |
| 温度 / 风扇 | `/sys/class/hwmon`（coretemp、k10temp、nct6775、nvme、amdgpu 等） |
| RECC 内存温度 | `jc42` / `spd5118` 每条内存的 hwmon |
| 主板电压 | hwmon `in*_input`（nct6775 / it87 等） |
| CPU 功耗 | `/sys/class/powercap/intel-rapl:0/energy_uj` 差值 |
| GPU | `nvidia-smi`，或 `/sys/class/drm` 的 AMD / Intel 传感器；功耗来自 hwmon / nvidia-smi |
| ZFS 容量 / 健康 | `zpool list` |
| ZFS 池读写速度 | `/proc/spl/kstat/zfs/<pool>/iostats` 的 Arc / Direct 字节计数差分（OpenZFS 2.3+；旧版回退汇总 `objset-*` 的 `nread` / `nwritten`） |
| ZFS Scrub / 错误 / RAID 级别 | `zpool status -P` |
| ZFS 数据集 | `zfs list -Hp` |
| ARC 命中率 / 占用 | `/proc/spl/kstat/zfs/arcstats` 的 hits / misses 差分与 size / c_max |
| 存储空间汇总 | `/proc/self/mountinfo` + `statvfs` + `zpool list` + `zfs list` + `/sys/class/block`（独立模块 `server/storage_scan.py`，每 30 秒在可终止的子进程中扫描且不占用 5 秒快采链路，避免异常挂载点的 `statvfs()` 阻塞采集；ZFS 命令结果复用快采与慢采缓存；按最终逻辑文件系统身份去重，系统根/引导分区不计；沿 MD / LVM 依赖追踪底层设备；总量为 `used + available`，ZFS 只用根数据集口径，与 `df` / fnOS 一致） |
| 存储空间排除/去重详情 | `storage.usage.objects`（逐项逻辑容量、类型、挂载点与 `layers` 容器层）、`excluded`（系统分区与已被上层覆盖的 MD / LVM / 成员盘）、`duplicates`（同一文件系统的多次挂载、Btrfs 多设备 / 子卷）、`diagnostics`（无法可靠识别的对象、用途未知的 MD、容量读取失败）；`storage.usageStatus` 给出 `ok` / `error` / `warming`、上次成功时间与错误信息，扫描失败时保留上一次有效数据 |
| 硬盘列表 | `lsblk -J -b` |
| SMART | `smartctl -a -j`（SATA / NVMe，异常时回退 `-d sat`） |
| 网络 | `/proc/net/route`、`/sys/class/net`、`ip -j addr` |
| 系统盘 / md 阵列 | `/proc/mdstat`、`/sys/block/md*/md`、`/proc/self/mountinfo`、`/sys/class/block`（系统盘依赖链） |
| 光模块 | `ethtool -m <iface>`，链路速率来自 sysfs |
| 服务 | `systemctl show` |
| Docker | `homeport-docker-proxy` 的只读容器列表接口 |
| UPS | `apcaccess status` |
| 机器配置 | `/etc/os-release`、`/sys/class/dmi/id`、`dmidecode -t memory` |

所有外部命令都通过固定参数列表执行，不经过 shell；没有写入、删除或执行用户输入的命令的接口。

## API

`GET /api/status` 返回页面使用的完整 JSON，`GET /api/health` 返回采集器健康状态。

关键结构：

```jsonc
{
  "meta": { "hostname": "nas", "generatedAt": "...", "uptimeSeconds": 123, "source": "live" },
  "system": {
    "cpu": { "usage": 23.4, "temperature": 52, "perCore": [/*...*/] },
    "memory": { "totalBytes": 0, "usedBytes": 0, "percent": 38.2, "arcBytes": 0 },
    "gpu": { "name": "NVIDIA Quadro P400", "vendor": "NVIDIA", "temperature": 47, "usage": 18, "powerWatts": 30.8, "encoderUsage": 12, "decoderUsage": 4 },
    "network": { "iface": "bond0", "speedMbps": 25000, "rxBps": 2420000, "txBps": 840000,
      "optical": { "temperature": 42.5, "txPowerDbm": -2.1, "rxPowerDbm": -3.2 } }
  },
  "storage": {
    "usage": { "totalBytes": 0, "usedBytes": 0, "freeBytes": 0, "usedPercent": 58.1, "objectCount": 3, "objects": [], "excluded": [], "duplicates": [], "diagnostics": [] },
    "pools": [{ "name": "vault", "health": "ONLINE", "capacity": 76.4, "datasets": [] }],
    "arc": { "hitRate": 97.8, "dataHitRate": 98.2, "metadataHitRate": 96.4 },
    "disks": [{
      "id": "sdc", "health": "WARNING",
      "issues": [{ "code": "05", "name": "重分配扇区", "raw": 8 }],
      "history": [{ "code": "C7", "name": "接口 CRC 错误", "raw": 114 }],
      "sparePercent": null, "wearPercent": null
    }],
    "smartSummary": { "checked": 10, "passed": 9, "warnings": 1, "failed": 0, "unavailable": 0, "standby": 0 },
    "mdArrays": [{ "name": "md0", "level": "raid1", "active": 2, "total": 2, "health": "ONLINE", "members": ["sdg", "sdh"] }],
    "docker": { "available": true, "containers": [{ "name": "plex", "state": "running" }] }
  },
  "thermal": { "max": 52, "sensors": [], "fans": [], "voltages": [{ "label": "+12V", "value": 12.08, "nominal": 12 }] },
  "power": { "cpuPackageWatts": 38.6, "ups": null },
  "services": [],
  "alerts": [],
  "history": { "cpu": [], "memory": [], "arc": [], "arcSize": [], "arcMax": [], "rx": [], "tx": [] }
}
```

## 常见问题

### 看不到硬盘或 SMART

页面现在会区分 **SMART 可用 / 状态未知 / 数据不可用**，不会再在没有属性时显示绿色“未发现异常”。如果全部硬盘都显示“不可用”：

```bash
# 先确认 root 能读取，排除硬件/SMART 本身问题
sudo smartctl -a -j /dev/sda | head -40
sudo smartctl -a -j /dev/sdb | head -40

# 查看服务实际允许的设备
systemctl show nas-monitor -p User -p AmbientCapabilities -p DevicePolicy -p DeviceAllow
```

确认 `DeviceAllow` 是设备组（例如 `block-sd*`、`block-blkext*`），**不是** `/dev/sd*` 这种路径通配符；systemd 的设备节点路径不支持通配符，旧配置会让 `smartctl` 收到 `Operation not permitted`。v1.2.1 已修复。

- USB 硬盘盒可能需要 `-d sat`，采集器会自动尝试 `sat`、`usbjmicron`、`usbsunplus`。
- 硬件 RAID 卡（MegaRAID / 3ware）通常需要 `-d megaraid,N`，当前版本未自动识别；建议使用 HBA / JBOD 直通，或在 `read_smart()` 中扩展设备类型。
- 部分 NVMe 在虚拟机中不透传 SMART，会显示“不可用”。

### 没有温度

```bash
sudo apt install lm-sensors
sudo sensors-detect
sudo modprobe coretemp       # Intel CPU
sudo modprobe k10temp        # AMD CPU
sudo modprobe nct6775        # 常见主板传感器
sudo modprobe drivetemp      # 部分 SATA 硬盘温度
sensors
```

### 没有 ZFS 数据

```bash
zpool list
zpool status
zfs list
```

如果命令正常但页面为空，检查采集器用户是否有权限读取 ZFS，以及 systemd 服务是否在 ZFS 导入之后启动。

### 显卡没有数据

```bash
nvidia-smi
```

NVIDIA 需要官方驱动；AMD 通过 `amdgpu` 的 hwmon 读取温度，显存信息依赖内核版本。

### Docker 容器不显示 / 代理权限被拒绝

先确认代理账户和 ACL：

```bash
id homeport-docker
systemctl status homeport-docker-acl --no-pager
systemctl status homeport-docker-proxy --no-pager
getfacl -p /run/docker.sock
journalctl -u homeport-docker-acl -u homeport-docker-proxy -n 50 --no-pager
```

常见原因：

- `setfacl` 没装：`sudo apt install -y acl`，然后 `sudo systemctl restart homeport-docker-acl`
- Docker 重启后 socket 被重建、ACL 丢失：`sudo systemctl restart homeport-docker-acl`（正常由 `PartOf=docker.service` 自动重跑）
- 代理账户被误加入 `docker` 组：用 `id -nG homeport-docker` 检查并移除
- 安装时没有 Docker socket：后来才装 Docker，需要重新运行 `sudo ./install.sh`
- 不想监控 Docker：`sudo env INSTALL_DOCKER_PROXY=0 ./install.sh`，或 `systemctl disable --now homeport-docker-proxy homeport-docker-acl`

### 页面显示“演示数据”

说明前端没有连上 `/api/status`。检查：

1. 采集器是否在运行：`systemctl status nas-monitor`
2. 端口是否被防火墙拦截：`ss -lntp | grep 8090`
3. 反向代理是否正确转发 `/api/status`
4. 直接用 `curl http://127.0.0.1:8090/api/status` 验证（Debian 可 `apt install curl`）

## 文件结构

```
nas-monitor/
├── index.html                  # 页面结构
├── manifest.webmanifest        # PWA / 添加到主屏幕
├── assets/
│   ├── styles.css              # 主题与响应式布局
│   ├── app.js                  # 渲染、轮询、图表、交互
│   ├── demo-data.js            # 内置演示数据
│   └── favicon.svg
├── server/nas_monitor.py       # 采集器 + HTTP 服务
├── server/storage_scan.py      # 通用本地存储容量扫描/去重模块
├── server/docker_proxy.py      # Docker 只读容器列表代理
├── systemd/nas-monitor.service # 以 homeport 账户运行
├── systemd/homeport-docker-acl.service # 给 socket 增加代理账户 ACL
├── systemd/homeport-docker-proxy.service # 以 homeport-docker 账户运行
├── examples/nginx.conf
├── docs/                       # 桌面 / 手机 / 浅色预览图
├── install.sh
├── LICENSE
└── README.md
```

## 安全说明

- 仅提供 `GET /api/status`、`GET /api/health` 和静态文件，没有写入接口。
- 外部命令使用固定参数数组，不拼接 shell。
- 监控服务以不可登录的 `homeport` 账户运行，不再使用 root；默认只保留 `CAP_SYS_RAWIO`、`CAP_DAC_READ_SEARCH`、`CAP_NET_ADMIN`。
- 默认不授予 `CAP_SYS_ADMIN`，并删除 `/dev/mem` 白名单；NVMe SMART 需要时用 `INSTALL_NVME_SMART=1` 单独开启。
- 磁盘设备（`block-sd*`、`block-blkext*`）只给读权限；`/dev/zfs` 因 libzfs 限制保留 `rw`，监控只执行只读 ZFS 命令。
- Docker 代理以独立的 `homeport-docker` 账户运行，不加入 `docker` 组；通过 `/run/docker.sock` 的 ACL 访问，代理只返回容器名称和状态。
- Docker socket 本身仍等价于 Docker root：ACL 只解决“代理进程不是 UID 0”，不能防止代理被利用后通过 Docker API 逃逸。最彻底的做法是不启用 Docker 监控。
- 建议绑定内网地址，或通过 Nginx 加 Basic Auth / HTTPS，并限制来源网段。
- 页面会展示序列号、IP、主机名等信息，分享截图前请自行确认。

## 已知限制

- 采集器读取的是 Linux sysfs / 标准命令，未针对 TrueNAS、Unraid、群晖等专用系统做适配。
- 硬件 RAID 卡后的硬盘可能需要额外 `smartctl -d` 参数。
- 温度、风扇、GPU、电压、光模块字段取决于驱动是否暴露 hwmon / ethtool 或工具是否安装；缺失时会显示“—”，不会编造数据。
- AMD / Intel 显卡通常没有统一的 NVENC/NVDEC 对应接口，编解码占用会显示“—”；NVIDIA 通过 `nvidia-smi` 读取。
- CPU 封装功耗依赖 Intel RAPL；AMD 平台没有对应 powercap 接口时显示“—”。
- 整机墙上总功耗按要求未实现。
- 前端每 5 秒拉取一次数据并更新趋势图；SMART 每 30 秒刷新，避免频繁唤醒机械硬盘。
- **v1.2.7 起暂未修复、需目标机验证**：NVMe SMART 的字符设备白名单、APC UPS 数值（`BCHARGE`/`LOADPCT`/`TIMELEFT` 带单位）解析、光模块 TX/RX 光功率解析与网卡选择。测试机没有这些硬件，修复会等到实际部署机到位后进行。

## 项目来时路与致谢

HOMEPORT 的起点很小：梁圣给了 6 块钱，于是决定搞个大的。这个项目就是从这 6 块钱开始的。

一个项目可以从六块钱开始，但不应该因为起点便宜就降低对质量的要求。

按实际参与与版本记录：

- **Grok**：最初的项目原型。
- **DeepSeek**：初版开发与后续版本迭代。
- **DeepSeek App**：代码审计。
- **Gemini**：独立代码审计。
- **ChatGPT**：1.2.8 起参与代码审计与后续安全改进。
- **项目发起人（Arisa）**：需求设计、协调、测试与最终决策。

具体版本和贡献范围以实际记录为准。

## 许可证

本项目以 [MIT License](LICENSE) 发布，Copyright (c) 2026 ichigaya1027。

可以自由使用、修改、分发和商用，保留版权声明与许可声明即可。
