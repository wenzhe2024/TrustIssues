#!/usr/bin/env bash
set -euo pipefail

INSTALL_DIR="/opt/init-8"
NETBIRD_URL="https://vpn.arthurus36.cloud/"
PROJECT_ID="8008"
DEFAULT_SSH_ROOT_PASS="TrustIssues-ChangeMe-Now!"
RELEASE_BASE_URL="https://github.com/wenzhe2024/TrustIssues/releases/latest/download"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "error: install.sh must be run as root" >&2
  exit 1
fi

if [[ ! -r /etc/os-release ]] || ! grep -q '^ID=debian' /etc/os-release || ! grep -q '^VERSION_ID="13"' /etc/os-release; then
  echo "error: Debian 13 is required" >&2
  exit 1
fi

kver="$(uname -r)"
kmaj="${kver%%.*}"
krest="${kver#*.}"
kmin="${krest%%.*}"
if (( kmaj < 6 || (kmaj == 6 && kmin < 12) )); then
  echo "error: Linux kernel 6.12+ required for Landlock ABI 6 (found ${kver})" >&2
  exit 1
fi

if [[ ! -f /sys/fs/cgroup/cgroup.controllers ]]; then
  echo "error: cgroups v2 unified hierarchy is required at /sys/fs/cgroup" >&2
  exit 1
fi

mkdir -p "${INSTALL_DIR}"/{bin,etc,logs,box}
mount_opts="$(findmnt -n -o OPTIONS -T "${INSTALL_DIR}/box")"
if ! grep -Eq '(^|,)(prjquota|pquota)(,|$)' <<< "${mount_opts}"; then
  echo "error: filesystem hosting ${INSTALL_DIR}/box is not mounted with project quota support (prjquota/pquota)" >&2
  echo "current mount options: ${mount_opts}" >&2
  echo "refusing to install without disk quota enforcement." >&2
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y --no-install-recommends \
  passt \
  s6 \
  nftables \
  unattended-upgrades \
  quota \
  e2fsprogs \
  openssh-server \
  curl \
  ca-certificates

BIN_SRC=""
if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  if [[ -x "${SCRIPT_DIR}/../bin/ti" ]]; then
    BIN_SRC="${SCRIPT_DIR}/../bin"
  fi
fi

TMP_DL=""
if [[ -z "${BIN_SRC}" ]]; then
  TMP_DL="$(mktemp -d)"
  trap 'rm -rf "${TMP_DL}"' EXIT
  curl -fsSL "${RELEASE_BASE_URL}/SHA256SUMS" -o "${TMP_DL}/SHA256SUMS"
  for bin in ti ti-gatekeeper ti-quota-helper; do
    curl -fsSL "${RELEASE_BASE_URL}/${bin}" -o "${TMP_DL}/${bin}"
    chmod 0755 "${TMP_DL}/${bin}"
  done
  (cd "${TMP_DL}" && sha256sum -c SHA256SUMS)
  BIN_SRC="${TMP_DL}"
fi

for bin in ti ti-gatekeeper ti-quota-helper; do
  install -m 0755 "${BIN_SRC}/${bin}" "${INSTALL_DIR}/bin/${bin}"
done

chown root:root "${INSTALL_DIR}/bin/ti-quota-helper"
chmod 4755 "${INSTALL_DIR}/bin/ti-quota-helper"
ln -sf "${INSTALL_DIR}/bin/ti" /usr/local/bin/ti

chmod 0700 "${INSTALL_DIR}/etc" "${INSTALL_DIR}/logs"
chmod 0755 "${INSTALL_DIR}/box"
chattr +P -p "${PROJECT_ID}" "${INSTALL_DIR}/box"

"${INSTALL_DIR}/bin/ti" init

DISK_MB="$(awk -F= '$1=="disk_mb"{print $2}' "${INSTALL_DIR}/etc/config")"
"${INSTALL_DIR}/bin/ti-quota-helper" "${INSTALL_DIR}/box" "${PROJECT_ID}" "${DISK_MB}"

if ! id -u netbird >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin netbird
fi

if ! command -v netbird >/dev/null 2>&1; then
  curl -fsSL https://pkgs.netbird.io/install.sh | sh
fi

cat > /etc/systemd/system/netbird.service <<EOF
[Unit]
Description=NetBird VPN Client
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=netbird
Group=netbird
ExecStart=/usr/bin/netbird service run --management-url ${NETBIRD_URL}
Restart=on-failure
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/lib/netbird /var/run/netbird /etc/netbird
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW

[Install]
WantedBy=multi-user.target
EOF

mkdir -p /var/lib/netbird /var/run/netbird /etc/netbird
chown -R netbird:netbird /var/lib/netbird /var/run/netbird /etc/netbird
systemctl daemon-reload
systemctl enable --now netbird.service

echo "================================================================"
echo "NetBird enrollment output (verbatim):"
netbird up --management-url "${NETBIRD_URL}" --no-browser 2>&1 || true
echo "================================================================"
read -r -p "Press Enter after completing NetBird enrollment to continue..." </dev/tty

PUB_IFACE="$(ip route show default | awk '/default/ {print $5; exit}')"
if [[ -n "${PUB_IFACE}" ]]; then
  cat > /etc/nftables.conf <<EOF
#!/usr/sbin/nft -f
flush ruleset

table inet filter {
  chain input {
    type filter hook input priority 0; policy drop;
    iif "lo" accept
    iif "wt0" accept
    ct state established,related accept
  }
  chain forward {
    type filter hook forward priority 0; policy drop;
  }
  chain output {
    type filter hook output priority 0; policy accept;
    oif "${PUB_IFACE}" meta l4proto udp accept
    oif "${PUB_IFACE}" ct state established,related accept
  }
}
EOF
  systemctl enable --now nftables.service
  nft -f /etc/nftables.conf
fi

cat > /etc/ssh/sshd_config.d/99-trustissues.conf <<EOF
PermitRootLogin yes
PasswordAuthentication yes
ListenAddress 0.0.0.0
EOF

if ip -o -4 addr show dev wt0 >/dev/null 2>&1; then
  WT0_IP="$(ip -o -4 addr show dev wt0 | awk '{print $4}' | cut -d/ -f1 | head -n1)"
  sed -i "s/^ListenAddress .*/ListenAddress ${WT0_IP}/" /etc/ssh/sshd_config.d/99-trustissues.conf
fi

echo "root:${DEFAULT_SSH_ROOT_PASS}" | chpasswd
chage -d 0 root
systemctl enable --now ssh.service
systemctl restart ssh.service

dpkg-reconfigure -f noninteractive unattended-upgrades || true
systemctl enable --now unattended-upgrades.service

echo "TrustIssues installation complete."
echo "NOTE: The SSH root default password (${DEFAULT_SSH_ROOT_PASS}, forced change on first login) is completely separate from the ti one-time access pass shown above."
