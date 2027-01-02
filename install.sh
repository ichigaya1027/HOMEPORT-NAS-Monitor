#!/usr/bin/env bash
# Install HOMEPORT NAS Monitor on Debian 12/13 as a systemd service.
# Run from the project directory: sudo ./install.sh
set -euo pipefail

if [[ ${EUID} -ne 0 ]]; then
  echo "请用 root 运行：sudo ./install.sh" >&2
  exit 1
fi

SOURCE_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
TARGET_DIR="${NAS_MONITOR_DIR:-/opt/nas-monitor}"
MONITOR_USER="${NAS_MONITOR_USER:-homeport}"
DOCKER_PROXY_USER="${NAS_MONITOR_DOCKER_USER:-homeport-docker}"
DOCKER_PROXY_ENABLED="${INSTALL_DOCKER_PROXY:-1}"
NVME_SMART_ENABLED="${INSTALL_NVME_SMART:-0}"
WECOM_DIR="/etc/nas-monitor"
WECOM_CREDENTIAL_FILE="${WECOM_DIR}/wecom-webhook"
WECOM_LEGACY_ENV_FILE="${WECOM_DIR}/wecom.env"
WECOM_WEBHOOK_FILE="${NAS_MONITOR_WECOM_WEBHOOK_FILE:-}"
MANAGED_PATHS=(index.html manifest.webmanifest assets server systemd README.md docs examples install.sh)

die() {
  echo "$*" >&2
  exit 1
}

ACCEPT_MD_SHRINK=""
FORGET_MD_SHRINK=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --accept-md-shrink)
      [[ $# -ge 2 ]] || die "--accept-md-shrink 需要指定 md 阵列名"
      [[ -z "${ACCEPT_MD_SHRINK}" ]] || die "--accept-md-shrink 只能指定一个 md 阵列"
      ACCEPT_MD_SHRINK="$2"
      shift 2
      ;;
    --forget-md-shrink)
      [[ $# -ge 2 ]] || die "--forget-md-shrink 需要指定 md 阵列名"
      [[ -z "${FORGET_MD_SHRINK}" ]] || die "--forget-md-shrink 只能指定一个 md 阵列"
      FORGET_MD_SHRINK="$2"
      shift 2
      ;;
    *)
      die "未知参数：$1"
      ;;
  esac
done
if [[ -n "${ACCEPT_MD_SHRINK}" && -n "${FORGET_MD_SHRINK}" ]]; then
  die "--accept-md-shrink 与 --forget-md-shrink 不能同时使用"
fi
if [[ -n "${ACCEPT_MD_SHRINK}" && ! "${ACCEPT_MD_SHRINK}" =~ ^md[0-9]+$ ]]; then
  die "md 阵列名不合法：${ACCEPT_MD_SHRINK}"
fi
if [[ -n "${FORGET_MD_SHRINK}" && ! "${FORGET_MD_SHRINK}" =~ ^md[0-9]+$ ]]; then
  die "md 阵列名不合法：${FORGET_MD_SHRINK}"
fi

# 只接受由本脚本创建（GECOS 含 HOMEPORT）的既有系统账户；
# 拒绝 root、普通用户和已有系统服务账户，避免 usermod/passwd -l 锁死别人。
validate_account() {
  local name="$1" role="$2"
  if [[ ! "${name}" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]]; then
    die "${role}账户名不合法：${name}（只允许小写字母、数字、_、-）"
  fi
  if [[ "${name}" == "root" ]]; then
    die "${role}账户不能是 root"
  fi
  if getent passwd "${name}" >/dev/null 2>&1; then
    local uid gecos
    uid="$(id -u "${name}")"
    gecos="$(getent passwd "${name}" | cut -d: -f5)"
    if (( uid == 0 )); then
      die "${role}账户不能是 UID 0：${name}"
    fi
    if (( uid >= 1000 )); then
      die "${role}账户已是普通用户，拒绝接管：${name}（UID ${uid}）"
    fi
    if [[ "${gecos}" != *HOMEPORT* ]]; then
      die "${role}账户已存在但不是 HOMEPORT 创建的，拒绝修改：${name}"
    fi
  fi
}

# 服务账户只允许主组 + 明确需要的辅助组；复用账户时防止残留 sudo/disk/adm 等高权限组。
validate_groups() {
  local name="$1" role="$2"
  shift 2
  local allowed=" $* "
  if ! getent passwd "${name}" >/dev/null 2>&1; then
    return
  fi
  local group
  local unexpected=()
  while IFS= read -r group; do
    [[ -n "${group}" ]] || continue
    if [[ "${allowed}" != *" ${group} "* ]]; then
      unexpected+=("${group}")
    fi
  done < <(id -nG "${name}" 2>/dev/null | tr ' ' '\n')
  if (( ${#unexpected[@]} > 0 )); then
    die "${role}账户 ${name} 存在非预期辅助组：${unexpected[*]}。请先移除这些组后再安装。"
  fi
}

# 企微 Webhook 地址属于凭据：用纯 URL 文件交给 systemd LoadCredential，
# 不从命令行参数传、不回显，也不让 systemd 把文件内容写进日志。
secure_wecom_dir() {
  install -d -m 700 "${WECOM_DIR}"
  chown root:root "${WECOM_DIR}"
  chmod 700 "${WECOM_DIR}"
}

setup_wecom() {
  local url=""
  local tmp=""
  local existing=""
  local legacy=""

  if [[ -n "${WECOM_WEBHOOK_FILE}" ]]; then
    if [[ ! -r "${WECOM_WEBHOOK_FILE}" ]]; then
      die "无法读取企微 Webhook 文件：${WECOM_WEBHOOK_FILE}"
    fi
    url="$(head -n 1 -- "${WECOM_WEBHOOK_FILE}" | tr -d '[:space:]')"
  fi

  if [[ -z "${url}" && -e "${WECOM_CREDENTIAL_FILE}" ]]; then
    if [[ -L "${WECOM_DIR}" || -L "${WECOM_CREDENTIAL_FILE}" ]]; then
      die "企微凭据路径不能是符号链接：${WECOM_DIR}"
    fi
    secure_wecom_dir
    chmod 600 "${WECOM_CREDENTIAL_FILE}"
    chown root:root "${WECOM_CREDENTIAL_FILE}"
    existing="$(head -n 1 -- "${WECOM_CREDENTIAL_FILE}" | tr -d '[:space:]')"
    if [[ -n "${existing}" ]]; then
      echo "==> 检测到现有企微推送配置，保留 ${WECOM_CREDENTIAL_FILE}"
      if [[ -f "${WECOM_LEGACY_ENV_FILE}" ]]; then
        rm -f "${WECOM_LEGACY_ENV_FILE}"
        echo "==> 已清理旧格式配置 ${WECOM_LEGACY_ENV_FILE}"
      fi
      return 0
    fi
  fi

  if [[ -z "${url}" && -f "${WECOM_LEGACY_ENV_FILE}" ]]; then
    if [[ -L "${WECOM_LEGACY_ENV_FILE}" ]]; then
      die "旧企微配置不能是符号链接：${WECOM_LEGACY_ENV_FILE}"
    fi
    legacy="$(sed -n 's/^[[:space:]]*HOMEPORT_WECOM_WEBHOOK=//p' "${WECOM_LEGACY_ENV_FILE}" | tail -n 1 | tr -d '[:space:]')"
    if [[ -n "${legacy}" && "${legacy}" =~ ^https://qyapi\.weixin\.qq\.com/cgi-bin/webhook/send\?key=[A-Za-z0-9_-]+$ ]]; then
      url="${legacy}"
      echo "==> 从旧环境文件迁移企微推送配置"
    else
      echo "警告：旧格式企微配置无法识别，已忽略。" >&2
    fi
    rm -f "${WECOM_LEGACY_ENV_FILE}"
    echo "==> 已清理旧格式配置 ${WECOM_LEGACY_ENV_FILE}"
  fi

  if [[ -z "${url}" && -t 0 ]]; then
    echo "==> 企业微信机器人推送（可选，留空跳过）"
    echo "    在企微群 → 群机器人 → 添加机器人，复制 Webhook 地址。"
    read -r -s -p "Webhook 地址: " url || true
    echo
  fi

  if [[ -z "${url}" ]]; then
    if [[ -L "${WECOM_DIR}" || -L "${WECOM_CREDENTIAL_FILE}" ]]; then
      die "企微凭据路径不能是符号链接：${WECOM_DIR}"
    fi
    secure_wecom_dir
    if [[ ! -f "${WECOM_CREDENTIAL_FILE}" ]]; then
      install -m 600 /dev/null "${WECOM_CREDENTIAL_FILE}"
    else
      chmod 600 "${WECOM_CREDENTIAL_FILE}"
      chown root:root "${WECOM_CREDENTIAL_FILE}"
    fi
    echo "==> 未配置企微推送（保留空凭据文件 ${WECOM_CREDENTIAL_FILE}）"
    if [[ -f "${WECOM_LEGACY_ENV_FILE}" ]]; then
      rm -f "${WECOM_LEGACY_ENV_FILE}"
      echo "==> 已清理旧格式配置 ${WECOM_LEGACY_ENV_FILE}"
    fi
    return 0
  fi
  if [[ ! "${url}" =~ ^https://qyapi\.weixin\.qq\.com/cgi-bin/webhook/send\?key=[A-Za-z0-9_-]+$ ]]; then
    die "企微 Webhook 地址格式不正确（应为 qyapi.weixin.qq.com 的群机器人地址）"
  fi
  if [[ -L "${WECOM_DIR}" || -L "${WECOM_CREDENTIAL_FILE}" ]]; then
    die "企微凭据路径不能是符号链接：${WECOM_DIR}"
  fi
  secure_wecom_dir
  tmp="$(mktemp "${WECOM_DIR}/.wecom-webhook.XXXXXX")"
  trap 'rm -f "${tmp:-}"' EXIT
  printf '%s\n' "${url}" > "${tmp}"
  chmod 600 "${tmp}"
  mv -f "${tmp}" "${WECOM_CREDENTIAL_FILE}"
  tmp=""
  trap - EXIT
  if [[ -f "${WECOM_LEGACY_ENV_FILE}" ]]; then
    rm -f "${WECOM_LEGACY_ENV_FILE}"
    echo "==> 已清理旧格式配置 ${WECOM_LEGACY_ENV_FILE}"
  fi
  echo "==> 已保存企微推送配置：${WECOM_CREDENTIAL_FILE}（权限 600，纯 URL）"
  if [[ -f "${TARGET_DIR}/server/nas_monitor.py" ]]; then
    if /usr/bin/python3 "${TARGET_DIR}/server/nas_monitor.py" --test-notify; then
      echo "==> 企微测试消息已发送"
    else
      echo "警告：企微测试消息发送失败，请检查机器人地址或服务器网络。" >&2
    fi
  fi
}

if [[ "${DOCKER_PROXY_USER}" == "${MONITOR_USER}" ]]; then
  echo "Docker 代理账户不能与监控账户相同，否则代理隔离失效。" >&2
  exit 1
fi
validate_account "${MONITOR_USER}" "监控"
validate_account "${DOCKER_PROXY_USER}" "Docker 代理"
validate_groups "${MONITOR_USER}" "监控" "${MONITOR_USER}" video render
validate_groups "${DOCKER_PROXY_USER}" "Docker 代理" "${DOCKER_PROXY_USER}"

# 拒绝会破坏 sed 模板、systemd 单元或 cp 语义的目标路径。
if [[ "${TARGET_DIR}" != /* || "${TARGET_DIR}" == "/" ]]; then
  echo "NAS_MONITOR_DIR 必须是绝对路径，且不能是 /" >&2
  exit 1
fi
if [[ -L "${TARGET_DIR}" ]]; then
  echo "NAS_MONITOR_DIR 不能是符号链接：${TARGET_DIR}" >&2
  exit 1
fi
if [[ "${TARGET_DIR}" == *"&"* || "${TARGET_DIR}" == *"|"* || "${TARGET_DIR}" == *"\\"* || "${TARGET_DIR}" == *"%"* || "${TARGET_DIR}" == *[[:space:]]* ]]; then
  echo "NAS_MONITOR_DIR 不能包含 &、|、%、反斜杠或空白字符：${TARGET_DIR}" >&2
  exit 1
fi
# 拒绝 .. 段，避免 /opt/../etc 这类路径把 chown/chmod/cp 作用到相邻目录。
case "${TARGET_DIR}" in
  *"/../"*|*"/..") echo "NAS_MONITOR_DIR 不能包含 .. 路径段：${TARGET_DIR}" >&2; exit 1 ;;
esac
# 规范化 .、.. 解析和末尾斜杠；不存在的目录也能得到规范路径。
if ! TARGET_DIR="$(realpath -m -- "${TARGET_DIR}")"; then
  echo "无法规范化 NAS_MONITOR_DIR：${TARGET_DIR}" >&2
  exit 1
fi
if [[ "${TARGET_DIR}" == "/" ]]; then
  echo "NAS_MONITOR_DIR 不能是 /" >&2
  exit 1
fi
# 拒绝系统目录，避免 realpath 解析符号链接后把 chown/chmod 作用到 /etc 等位置。
case "${TARGET_DIR}" in
  /etc|/etc/*|/usr|/usr/*|/var|/var/*|/root|/root/*|/home|/home/*|/boot|/boot/*|/bin|/bin/*|/sbin|/sbin/*|/lib|/lib/*|/lib64|/lib64/*|/proc|/proc/*|/sys|/sys/*|/dev|/dev/*)
    echo "NAS_MONITOR_DIR 指向系统目录，拒绝执行：${TARGET_DIR}" >&2
    exit 1 ;;
esac
# 已有内容的目录必须是 HOMEPORT 安装目录；否则 chown -R/chmod -R 会波及用户数据。
if [[ -d "${TARGET_DIR}" ]] && [[ -n "$(ls -A -- "${TARGET_DIR}" 2>/dev/null || true)" ]]; then
  if [[ ! -f "${TARGET_DIR}/index.html" || ! -f "${TARGET_DIR}/server/nas_monitor.py" ]]; then
    if [[ "${NAS_MONITOR_FORCE:-0}" != "1" ]]; then
      echo "目标目录非空且不像 HOMEPORT 安装目录：${TARGET_DIR}" >&2
      echo "如确认要覆盖，请加 NAS_MONITOR_FORCE=1 再运行。" >&2
      exit 1
    fi
  fi
fi
# 允许用户把目标目录放在源码目录之外；禁止目标目录嵌套在源码目录内，
# 否则 cp -a 可能把目标目录自身再复制进去。
if [[ "${TARGET_DIR}" != "${SOURCE_DIR}" && "${TARGET_DIR}/" == "${SOURCE_DIR}/"* ]]; then
  echo "NAS_MONITOR_DIR 不能位于源码目录内部：${TARGET_DIR}" >&2
  exit 1
fi

if [[ "${INSTALL_DEPS:-0}" == "1" ]]; then
  echo "==> 安装依赖（Debian）"
  apt-get update
  apt-get install -y python3 smartmontools lm-sensors iproute2 util-linux dmidecode ethtool acl curl
fi

if [[ "${DOCKER_PROXY_ENABLED}" != "0" && -S /var/run/docker.sock ]] && ! command -v setfacl >/dev/null 2>&1; then
  echo "检测到 Docker，但缺少 setfacl。请先安装 acl：" >&2
  echo "  sudo apt install -y acl" >&2
  echo "或使用：sudo env INSTALL_DEPS=1 ./install.sh" >&2
  exit 1
fi

echo "==> 创建不可登录监控账户 ${MONITOR_USER}"
if ! getent group "${MONITOR_USER}" >/dev/null 2>&1; then
  groupadd --system "${MONITOR_USER}"
fi
if ! getent passwd "${MONITOR_USER}" >/dev/null 2>&1; then
  useradd --system --gid "${MONITOR_USER}" --no-create-home \
    --home-dir /nonexistent --shell /usr/sbin/nologin \
    --comment "HOMEPORT NAS Monitor" "${MONITOR_USER}"
fi
usermod --shell /usr/sbin/nologin "${MONITOR_USER}"
passwd -l "${MONITOR_USER}" >/dev/null 2>&1 || true
# 只加入读取 GPU 设备所需的低权限组；绝不加入 docker 组。
for group in video render; do
  if getent group "${group}" >/dev/null 2>&1; then
    usermod -aG "${group}" "${MONITOR_USER}"
  fi
done

echo "==> 创建不可登录 Docker 代理账户 ${DOCKER_PROXY_USER}"
if ! getent group "${DOCKER_PROXY_USER}" >/dev/null 2>&1; then
  groupadd --system "${DOCKER_PROXY_USER}"
fi
if ! getent passwd "${DOCKER_PROXY_USER}" >/dev/null 2>&1; then
  useradd --system --gid "${DOCKER_PROXY_USER}" --no-create-home \
    --home-dir /nonexistent --shell /usr/sbin/nologin \
    --comment "HOMEPORT Docker read-only proxy" "${DOCKER_PROXY_USER}"
fi
usermod --shell /usr/sbin/nologin "${DOCKER_PROXY_USER}"
passwd -l "${DOCKER_PROXY_USER}" >/dev/null 2>&1 || true
# 不加入 docker 组：该组等价于 root。代理只通过 Docker socket 的 ACL 访问。
for account in "${MONITOR_USER}" "${DOCKER_PROXY_USER}"; do
  if id -nG "${account}" 2>/dev/null | tr ' ' '\n' | grep -qx docker; then
    echo "==> 从 ${account} 移除 docker 组（Docker 组等价于 root）"
    gpasswd -d "${account}" docker >/dev/null 2>&1 || true
  fi
done

echo "==> 安装文件到 ${TARGET_DIR}"
install -d "${TARGET_DIR}"
if [[ "${SOURCE_DIR}" == "${TARGET_DIR}" ]]; then
  # 原地安装时跳过复制，但仍要求目录由 root 管理且不可被组/其他用户写入。
  TARGET_OWNER="$(stat -c '%U' "${TARGET_DIR}" 2>/dev/null || true)"
  TARGET_MODE="$(stat -c '%a' "${TARGET_DIR}" 2>/dev/null || true)"
  if [[ "${TARGET_OWNER}" != "root" ]]; then
    die "源码目录与安装目录相同，但目录不属于 root：${TARGET_DIR}"
  fi
  if [[ -n "${TARGET_MODE}" ]] && (( (8#${TARGET_MODE: -3} & 8#022) != 0 )); then
    die "源码目录与安装目录相同，但目录可被组或其他用户写入：${TARGET_DIR}（模式 ${TARGET_MODE}）"
  fi
else
  cp -a "${SOURCE_DIR}/index.html" "${SOURCE_DIR}/manifest.webmanifest" \
    "${SOURCE_DIR}/assets" "${SOURCE_DIR}/server" "${SOURCE_DIR}/systemd" \
    "${SOURCE_DIR}/README.md" "${SOURCE_DIR}/docs" "${SOURCE_DIR}/examples" \
    "${SOURCE_DIR}/install.sh" "${TARGET_DIR}/"
fi
# 只加固 HOMEPORT 管理的文件，不递归 chown/chmod 管理员放在同目录的自定义文件。
chown root:root "${TARGET_DIR}"
chmod 755 "${TARGET_DIR}"
for managed in "${MANAGED_PATHS[@]}"; do
  if [[ -e "${TARGET_DIR}/${managed}" ]]; then
    chown -R root:root "${TARGET_DIR}/${managed}"
    chmod -R u=rwX,go=rX "${TARGET_DIR}/${managed}"
  fi
done
chmod 755 "${TARGET_DIR}/install.sh" 2>/dev/null || true

echo "==> 安装 systemd 服务"
sed -e "s|/opt/nas-monitor|${TARGET_DIR}|g" \
    -e "s|^User=homeport$|User=${MONITOR_USER}|" \
    -e "s|^Group=homeport$|Group=${MONITOR_USER}|" \
  "${SOURCE_DIR}/systemd/nas-monitor.service" > /etc/systemd/system/nas-monitor.service
sed -e "s|/opt/nas-monitor|${TARGET_DIR}|g" \
    -e "s|homeport-docker|${DOCKER_PROXY_USER}|g" \
    "${SOURCE_DIR}/systemd/homeport-docker-acl.service" > /etc/systemd/system/homeport-docker-acl.service
sed -e "s|/opt/nas-monitor|${TARGET_DIR}|g" \
    -e "s|homeport-docker|${DOCKER_PROXY_USER}|g" \
    "${SOURCE_DIR}/systemd/homeport-docker-proxy.service" > /etc/systemd/system/homeport-docker-proxy.service

NVME_DROPIN_DIR="/etc/systemd/system/nas-monitor.service.d"
NVME_DROPIN="${NVME_DROPIN_DIR}/10-nvme-smart.conf"
if [[ "${NVME_SMART_ENABLED}" == "1" ]]; then
  echo "==> 保留 CAP_SYS_ADMIN：启用 NVMe SMART 支持"
  install -d "${NVME_DROPIN_DIR}"
  cat > "${NVME_DROPIN}" <<'DROPIN'
[Service]
CapabilityBoundingSet=CAP_SYS_RAWIO CAP_SYS_ADMIN CAP_DAC_READ_SEARCH CAP_NET_ADMIN
AmbientCapabilities=CAP_SYS_RAWIO CAP_SYS_ADMIN CAP_DAC_READ_SEARCH CAP_NET_ADMIN
DROPIN
else
  echo "==> 默认不授予 CAP_SYS_ADMIN（无 NVMe SMART）"
  rm -f "${NVME_DROPIN}"
  rmdir "${NVME_DROPIN_DIR}" 2>/dev/null || true
fi

MD_EXPECTED_DROPIN="${NVME_DROPIN_DIR}/40-md-expected.conf"
if [[ -n "${ACCEPT_MD_SHRINK}" ]]; then
  if ! md_expected="$(PYTHONDONTWRITEBYTECODE=1 /usr/bin/python3 - "${TARGET_DIR}" "${ACCEPT_MD_SHRINK}" <<'PY'
import sys
from pathlib import Path

root = Path(sys.argv[1])
name = sys.argv[2]
sys.path.insert(0, str(root / "server"))

import nas_monitor
import storage_scan

arrays = nas_monitor.collect_mdraid()
array = next((item for item in arrays if item.get("name") == name), None)
if array is None:
    raise SystemExit("md 阵列不存在")
role = (storage_scan.scan_local_storage().get("mdRoles") or {}).get(name)
if role != "system":
    raise SystemExit("不是系统盘阵列")
total = nas_monitor.as_int(array.get("total"))
active = nas_monitor.as_int(array.get("active"))
health = str(array.get("health") or "").upper()
if health != "ONLINE" or total is None or total <= 0 or active is None or active != total:
    raise SystemExit("阵列当前未完全在线，不能接受缩容")
print(total)
PY
)"; then
    die "无法接受 ${ACCEPT_MD_SHRINK} 的缩容：请确认它是当前系统盘 md 阵列且完全在线"
  fi
  install -d "${NVME_DROPIN_DIR}"
  cat > "${MD_EXPECTED_DROPIN}" <<DROPIN
[Service]
Environment="NAS_MONITOR_MD_EXPECTED=${ACCEPT_MD_SHRINK}=${md_expected}"
DROPIN
  chmod 644 "${MD_EXPECTED_DROPIN}"
  echo "==> 已接受系统盘阵列 ${ACCEPT_MD_SHRINK} 以 ${md_expected} 个成员运行"
elif [[ -n "${FORGET_MD_SHRINK}" ]]; then
  if [[ -f "${MD_EXPECTED_DROPIN}" ]]; then
    current_md="$(sed -n 's/.*NAS_MONITOR_MD_EXPECTED=\(md[0-9]*\)=.*/\1/p' "${MD_EXPECTED_DROPIN}" | head -n 1)"
    [[ "${current_md}" == "${FORGET_MD_SHRINK}" ]] || die "${MD_EXPECTED_DROPIN} 中不是 ${FORGET_MD_SHRINK} 的缩容接受配置"
    rm -f "${MD_EXPECTED_DROPIN}"
    # Clean up the drop-in directory when it became empty.
    rmdir "${NVME_DROPIN_DIR}" 2>/dev/null || true
    echo "==> 已取消 ${FORGET_MD_SHRINK} 的缩容接受，恢复自动冗余检查"
  else
    echo "==> 未发现缩容接受配置，跳过"
  fi
fi
systemctl daemon-reload

DOCKER_ACL_OK=0
if [[ "${DOCKER_PROXY_ENABLED}" == "0" ]]; then
  echo "==> INSTALL_DOCKER_PROXY=0，不启用 Docker 代理"
  systemctl disable --now homeport-docker-proxy.service homeport-docker-acl.service >/dev/null 2>&1 || true
elif [[ -S /var/run/docker.sock ]]; then
  echo "==> 检测到 Docker，启动只读容器列表代理"
  systemctl enable homeport-docker-acl.service homeport-docker-proxy.service
  systemctl restart homeport-docker-acl.service || echo "警告：homeport-docker-acl 启动失败" >&2
  systemctl restart homeport-docker-proxy.service || echo "警告：homeport-docker-proxy 启动失败" >&2
  systemctl --no-pager --full status homeport-docker-acl.service homeport-docker-proxy.service | sed -n '1,24p' || true
  DOCKER_ACL_OK=0
  if systemctl is-active --quiet homeport-docker-acl.service && getfacl -cp /run/docker.sock 2>/dev/null | grep -q "user:${DOCKER_PROXY_USER}:rw"; then
    DOCKER_ACL_OK=1
  else
    echo "警告：Docker socket 的 ${DOCKER_PROXY_USER} ACL 未生效，Docker 区块会显示不可用。" >&2
    echo "      可查看：journalctl -u homeport-docker-acl -n 50 --no-pager" >&2
  fi
  if ! systemctl is-active --quiet homeport-docker-proxy.service; then
    echo "警告：homeport-docker-proxy 未 active，Docker 区块会显示不可用。" >&2
  fi
else
  echo "==> 未检测到 Docker socket，跳过 Docker 代理"
  systemctl disable --now homeport-docker-proxy.service homeport-docker-acl.service >/dev/null 2>&1 || true
  DOCKER_ACL_OK=0
fi

setup_wecom
systemctl enable nas-monitor.service
systemctl restart nas-monitor.service

sleep 1
systemctl --no-pager --full status nas-monitor.service | sed -n '1,14p'
IP_ADDR="$(hostname -I 2>/dev/null | awk '{print $1}')"
echo
echo "监控账户：$(id "${MONITOR_USER}")"
echo "Docker 代理账户：$(id "${DOCKER_PROXY_USER}")"
echo "NVMe SMART 能力：$([[ "${NVME_SMART_ENABLED}" == "1" ]] && echo 已启用（CAP_SYS_ADMIN） || echo 未启用)"
echo "企微推送：$([[ -s "${WECOM_CREDENTIAL_FILE}" ]] && echo 已配置 || echo 未配置)"
if [[ -S /var/run/docker.sock && "${DOCKER_PROXY_ENABLED}" != "0" ]]; then
  if [[ "${DOCKER_ACL_OK:-0}" == "1" ]]; then
    echo "Docker socket ACL：$(getfacl -cp /var/run/docker.sock 2>/dev/null | tr '\n' ' ' || true)"
  else
    echo "Docker socket ACL：未生效（请检查 homeport-docker-acl 日志）" >&2
  fi
fi
echo "完成。打开： http://${IP_ADDR:-<NAS-IP>}:8090/"
echo "查看日志： journalctl -u nas-monitor -f"
