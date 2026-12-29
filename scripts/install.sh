#!/usr/bin/env bash
set -euo pipefail

INSTALL_DIR="/opt/init-8"
NETBIRD_URL="https://vpn.arthurus36.cloud/"
PROJECT_ID="8008"
DEFAULT_SSH_ROOT_PASS="TrustIssues-ChangeMe-Now!"
RELEASE_BASE_URL="https://github.com/wenzhe2024/TrustIssues/releases/latest/download"

ORANGE='\033[38;2;244;104;58m'
GREEN='\033[38;2;74;222;128m'
MUTED='\033[38;2;154;149;142m'
FAINT='\033[38;2;82;78;73m'
BOLD='\033[1m'
RESET='\033[0m'

ok() { printf "${GREEN}✓${RESET} %s\n" "$1"; }

printf "\n${BOLD}${ORANGE}TRUSTISSUES${RESET} ${MUTED}INSTALLER${RESET}\n\n"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "error: install.sh must be run as root" >&2
  exit 1
fi

if ! command -v apt-get >/dev/null 2>&1; then
  echo "error: apt-get is required (Debian/Ubuntu-based system)" >&2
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

mkdir -p "${INSTALL_DIR}"/{bin,etc,logs,box}
HAS_PRJQUOTA=0
mount_opts="$(findmnt -n -o OPTIONS -T "${INSTALL_DIR}/box" 2>/dev/null || true)"
if grep -Eq '(^|,)(prjquota|pquota)(,|$)' <<< "${mount_opts}"; then
  HAS_PRJQUOTA=1
else
  echo "notice: filesystem hosting ${INSTALL_DIR}/box has no prjquota/pquota; using RLIMIT_FSIZE + directory-usage enforcement."
fi

HAS_SYSTEMD=0
if [[ -d /run/systemd/system ]]; then
  HAS_SYSTEMD=1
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
ok "Binaries installed"

chmod 0700 "${INSTALL_DIR}/etc" "${INSTALL_DIR}/logs"
chmod 0755 "${INSTALL_DIR}/box"
if [[ "${HAS_PRJQUOTA}" -eq 1 ]]; then
  chattr +P -p "${PROJECT_ID}" "${INSTALL_DIR}/box"
fi

"${INSTALL_DIR}/bin/ti" init

if [[ "${HAS_PRJQUOTA}" -eq 1 ]]; then
  DISK_MB="$(awk -F= '$1=="disk_mb"{print $2}' "${INSTALL_DIR}/etc/config")"
  "${INSTALL_DIR}/bin/ti-quota-helper" "${INSTALL_DIR}/box" "${PROJECT_ID}" "${DISK_MB}"
fi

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
if [[ "${HAS_SYSTEMD}" -eq 1 ]]; then
  systemctl daemon-reload
  systemctl enable --now netbird.service
else
  /usr/bin/netbird service run --management-url "${NETBIRD_URL}" >/var/log/netbird.log 2>&1 &
  sleep 2
fi

printf "\n${FAINT}──────────────────────────────────────────${RESET}\n"
printf "${BOLD}${ORANGE}NETBIRD${RESET}\n"
netbird up --management-url "${NETBIRD_URL}" --no-browser 2>&1 || true
printf "${FAINT}──────────────────────────────────────────${RESET}\n"
read -r -p "Press Enter to continue..." </dev/tty

PUB_IFACE="$(ip route show default 2>/dev/null | awk '/default/ {print $5; exit}' || true)"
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
  if [[ "${HAS_SYSTEMD}" -eq 1 ]]; then
    systemctl enable --now nftables.service
    nft -f /etc/nftables.conf
  fi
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
if [[ "${HAS_SYSTEMD}" -eq 1 ]]; then
  systemctl enable --now ssh.service
  systemctl restart ssh.service
  dpkg-reconfigure -f noninteractive unattended-upgrades || true
  systemctl enable --now unattended-upgrades.service
fi

printf "\n${GREEN}✓${RESET} ${BOLD}Ready${RESET}\n"
printf "${MUTED}SSH root:${RESET} %s ${FAINT}(change on first login)${RESET}\n" "${DEFAULT_SSH_ROOT_PASS}"
