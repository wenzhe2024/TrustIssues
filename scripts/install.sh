#!/usr/bin/env bash
set -euo pipefail

INSTALL_DIR="/opt/init-8"
NETBIRD_URL="https://vpn.arthurus36.cloud/"
PROJECT_ID="8008"
DEFAULT_SSH_ROOT_PASS="TrustIssues-ChangeMe-Now!"
RELEASE_BASE_URL="https://github.com/wenzhe2024/TrustIssues/releases/latest/download"
LOG_FILE="/tmp/ti-install.log"

ORANGE='\033[38;2;244;104;58m'
GREEN='\033[38;2;74;222;128m'
RED='\033[38;2;248;113;113m'
FG='\033[38;2;247;245;242m'
MUTED='\033[38;2;154;149;142m'
FAINT='\033[38;2;82;78;73m'
BOLD='\033[1m'
RESET='\033[0m'

STEPS=(
  "System check"
  "Packages"
  "Binaries"
  "Resource limits"
  "NetBird"
  "Host hardening"
)
STATES=("pending" "pending" "pending" "pending" "pending" "pending")

draw_ui() {
  local inner=56
  printf "\033[2J\033[H"
  printf "${FAINT}╭────────────────────────────────────────────────────────╮${RESET}\n"
  printf "${FAINT}│${RESET} ${BOLD}${ORANGE}TrustIssues${RESET}  ${MUTED}Installer${RESET}%*s${FAINT}│${RESET}\n" $((inner - 23)) ""
  printf "${FAINT}├────────────────────────────────────────────────────────┤${RESET}\n"
  printf "${FAINT}│${RESET}%*s${FAINT}│${RESET}\n" "${inner}" ""
  for i in "${!STEPS[@]}"; do
    local st="${STATES[$i]}"
    local label="${STEPS[$i]}"
    local pad=$((inner - 5 - ${#label}))
    local icon col
    case "${st}" in
      done)    icon="${GREEN}✓${RESET}"; col="${MUTED}" ;;
      active)  icon="${ORANGE}▸${RESET}"; col="${BOLD}${FG}" ;;
      fail)    icon="${RED}✗${RESET}"; col="${RED}" ;;
      *)       icon="${FAINT}○${RESET}"; col="${FAINT}" ;;
    esac
    printf "${FAINT}│${RESET}  %b  %b%s${RESET}%*s${FAINT}│${RESET}\n" "${icon}" "${col}" "${label}" "${pad}" ""
  done
  printf "${FAINT}│${RESET}%*s${FAINT}│${RESET}\n" "${inner}" ""
  printf "${FAINT}╰────────────────────────────────────────────────────────╯${RESET}\n"
}

fail_step() {
  local idx="$1"
  local msg="$2"
  STATES[$idx]="fail"
  draw_ui
  printf "\n${RED}✗${RESET} ${BOLD}%s${RESET}\n" "${msg}" >&2
  if [[ -s "${LOG_FILE}" ]]; then
    printf "${MUTED}Log: %s${RESET}\n" "${LOG_FILE}" >&2
  fi
  exit 1
}

: > "${LOG_FILE}"

STATES[0]="active"
draw_ui
if [[ "$(id -u)" -ne 0 ]]; then
  fail_step 0 "Run as root."
fi
if ! command -v apt-get >/dev/null 2>&1; then
  fail_step 0 "Requires apt-get."
fi
kver="$(uname -r)"
kmaj="${kver%%.*}"
krest="${kver#*.}"
kmin="${krest%%.*}"
if (( kmaj < 6 || (kmaj == 6 && kmin < 12) )); then
  fail_step 0 "Requires Linux 6.12+ (found ${kver})."
fi
mkdir -p "${INSTALL_DIR}"/{bin,etc,logs,box}
HAS_PRJQUOTA=0
mount_opts="$(findmnt -n -o OPTIONS -T "${INSTALL_DIR}/box" 2>/dev/null || true)"
if grep -Eq '(^|,)(prjquota|pquota)(,|$)' <<< "${mount_opts}"; then
  HAS_PRJQUOTA=1
fi
HAS_SYSTEMD=0
if [[ -d /run/systemd/system ]]; then
  HAS_SYSTEMD=1
fi
STATES[0]="done"

STATES[1]="active"
draw_ui
export DEBIAN_FRONTEND=noninteractive
if ! apt-get update -qq >>"${LOG_FILE}" 2>&1; then
  fail_step 1 "apt-get update failed."
fi
if ! apt-get install -y -qq --no-install-recommends \
  passt s6 nftables unattended-upgrades quota e2fsprogs openssh-server curl ca-certificates fish >>"${LOG_FILE}" 2>&1; then
  fail_step 1 "Package installation failed."
fi
if ! command -v starship >/dev/null 2>&1; then
  curl -sS https://starship.rs/install.sh | sh -s -- -y >>"${LOG_FILE}" 2>&1 || true
fi
STATES[1]="done"

STATES[2]="active"
draw_ui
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
  if ! curl -fsSL "${RELEASE_BASE_URL}/SHA256SUMS" -o "${TMP_DL}/SHA256SUMS" >>"${LOG_FILE}" 2>&1; then
    fail_step 2 "Failed to download SHA256SUMS."
  fi
  for bin in ti ti-gatekeeper ti-quota-helper; do
    if ! curl -fsSL "${RELEASE_BASE_URL}/${bin}" -o "${TMP_DL}/${bin}" >>"${LOG_FILE}" 2>&1; then
      fail_step 2 "Failed to download ${bin}."
    fi
    chmod 0755 "${TMP_DL}/${bin}"
  done
  if ! (cd "${TMP_DL}" && sha256sum -c SHA256SUMS >>"${LOG_FILE}" 2>&1); then
    fail_step 2 "Checksum verification failed."
  fi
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
mkdir -p "${INSTALL_DIR}/box/.config/fish" /root/.config/fish
cat > "${INSTALL_DIR}/box/.config/starship.toml" <<'EOF'
add_newline = false
format = "$os$username$directory$character"

[os]
disabled = false
format = "[$symbol]($style)"
style = "bold #89b4fa"

[username]
show_always = true
format = "[$user ]($style)"
style_user = "bold #b4befe"
style_root = "bold #f38ba8"

[directory]
format = "[$path ]($style)"
style = "bold #94e2d5"
truncation_length = 0
truncate_to_repo = false

[character]
success_symbol = "[❯](bold #a6e3a1)"
error_symbol = "[❯](bold #f38ba8)"
EOF
cp "${INSTALL_DIR}/box/.config/starship.toml" /root/.config/starship.toml
cat > "${INSTALL_DIR}/box/.config/fish/config.fish" <<'EOF'
set -g fish_greeting ""
if command -q starship
    starship init fish | source
end
EOF
cp "${INSTALL_DIR}/box/.config/fish/config.fish" /root/.config/fish/config.fish
if [[ "${HAS_PRJQUOTA}" -eq 1 ]]; then
  chattr +P -p "${PROJECT_ID}" "${INSTALL_DIR}/box" >>"${LOG_FILE}" 2>&1 || true
fi
STATES[2]="done"

STATES[3]="active"
draw_ui
"${INSTALL_DIR}/bin/ti" init
if [[ "${HAS_PRJQUOTA}" -eq 1 ]]; then
  DISK_MB="$(awk -F= '$1=="disk_mb"{print $2}' "${INSTALL_DIR}/etc/config")"
  "${INSTALL_DIR}/bin/ti-quota-helper" "${INSTALL_DIR}/box" "${PROJECT_ID}" "${DISK_MB}" >>"${LOG_FILE}" 2>&1 || true
fi
printf "\n${MUTED}Save the Access Pass above, then press Enter...${RESET}"
read -r </dev/tty
STATES[3]="done"

STATES[4]="active"
draw_ui
if ! id -u netbird >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin netbird >>"${LOG_FILE}" 2>&1 || true
fi
if ! command -v netbird >/dev/null 2>&1; then
  curl -fsSL https://pkgs.netbird.io/install.sh | sh >>"${LOG_FILE}" 2>&1 || true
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
NB_ENV=""
if [[ "${HAS_SYSTEMD}" -eq 1 ]]; then
  systemctl daemon-reload >>"${LOG_FILE}" 2>&1 || true
  systemctl enable --now netbird.service >>"${LOG_FILE}" 2>&1 || true
else
  pkill -x netbird 2>/dev/null || true
  sleep 1
  if ( : <> /dev/net/tun ) 2>/dev/null; then
    /usr/bin/netbird service run --management-url "${NETBIRD_URL}" >/var/log/netbird.log 2>&1 &
  else
    NB_ENV="NB_USE_NETSTACK_MODE=true"
    NB_USE_NETSTACK_MODE=true /usr/bin/netbird service run --management-url "${NETBIRD_URL}" >/var/log/netbird.log 2>&1 &
  fi
  sleep 2
fi
printf "\n${FAINT}────────────────────────────────────────────────────────${RESET}\n"
printf "${BOLD}${ORANGE}NetBird${RESET}\n\n"
env ${NB_ENV} netbird up --management-url "${NETBIRD_URL}" --no-browser --allow-server-ssh --enable-ssh-root 2>&1 || true
printf "\n${FAINT}────────────────────────────────────────────────────────${RESET}\n"
printf "${MUTED}Press Enter to continue...${RESET}"
read -r </dev/tty
STATES[4]="done"

STATES[5]="active"
draw_ui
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
    systemctl enable --now nftables.service >>"${LOG_FILE}" 2>&1 || true
    nft -f /etc/nftables.conf >>"${LOG_FILE}" 2>&1 || true
  fi
fi
cat > /etc/ssh/sshd_config.d/99-trustissues.conf <<EOF
PermitRootLogin yes
PasswordAuthentication yes
PrintMotd no
PrintLastLog no
ListenAddress 0.0.0.0
EOF
touch /root/.hushlogin
if ip -o -4 addr show dev wt0 >/dev/null 2>&1; then
  WT0_IP="$(ip -o -4 addr show dev wt0 | awk '{print $4}' | cut -d/ -f1 | head -n1)"
  sed -i "s/^ListenAddress .*/ListenAddress ${WT0_IP}/" /etc/ssh/sshd_config.d/99-trustissues.conf
fi
ENFORCED_ROOT_PASS=0
if [[ "${HAS_SYSTEMD}" -eq 0 || "${HAS_PRJQUOTA}" -eq 0 ]]; then
  echo "root:${DEFAULT_SSH_ROOT_PASS}" | chpasswd >>"${LOG_FILE}" 2>&1
  chage -d 0 root >>"${LOG_FILE}" 2>&1
  ENFORCED_ROOT_PASS=1
fi
if [[ "${HAS_SYSTEMD}" -eq 1 ]]; then
  systemctl enable --now ssh.service >>"${LOG_FILE}" 2>&1 || true
  systemctl restart ssh.service >>"${LOG_FILE}" 2>&1 || true
  dpkg-reconfigure -f noninteractive unattended-upgrades >>"${LOG_FILE}" 2>&1 || true
  systemctl enable --now unattended-upgrades.service >>"${LOG_FILE}" 2>&1 || true
else
  mkdir -p /run/sshd
  ssh-keygen -A >>"${LOG_FILE}" 2>&1 || true
  pkill -x sshd 2>/dev/null || true
  /usr/sbin/sshd >>"${LOG_FILE}" 2>&1 || true
fi
STATES[5]="done"

draw_ui
printf "\n${FAINT}╭────────────────────────────────────────────────────────╮${RESET}\n"
printf "${FAINT}│${RESET} ${GREEN}✓${RESET} ${BOLD}${FG}Ready${RESET}%*s${FAINT}│${RESET}\n" 48 ""
printf "${FAINT}│${RESET} ${MUTED}Commands:${RESET} ${FG}ti run   ti enter   ti configure   ti delete${RESET} ${FAINT}│${RESET}\n"
if [[ "${ENFORCED_ROOT_PASS}" -eq 1 ]]; then
  local_ssh_len=$((11 + ${#DEFAULT_SSH_ROOT_PASS} + 18))
  printf "${FAINT}│${RESET} ${MUTED}SSH Root:${RESET} ${FG}%s${RESET} ${FAINT}(change on login)${RESET}%*s${FAINT}│${RESET}\n" "${DEFAULT_SSH_ROOT_PASS}" $((56 - local_ssh_len)) ""
fi
printf "${FAINT}╰────────────────────────────────────────────────────────╯${RESET}\n\n"
