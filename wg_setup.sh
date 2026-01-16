#!/usr/bin/env bash
set -euo pipefail

# WireGuard kill switch + policy routing setup.
#
# This script does three things:
#  1) Pins traffic sourced from the server's public IPv4 to the external NIC
#     (so inbound SSH/HTTPS replies keep using the public IP when VPN is up).
#  2) Installs an nftables kill switch that allows outbound only via WireGuard,
#     plus the minimum exceptions needed to keep VPN handshakes and inbound
#     SSH/HTTPS working.
#  3) Optionally installs a systemd unit to re-apply rules on boot.
#
# Usage:
#   /home/wg_setup.sh --apply            # apply routing + kill switch now
#   /home/wg_setup.sh --install-service  # install + enable boot unit + cron
#   /home/wg_setup.sh --install-cron     # install cron line only
#   /home/wg_setup.sh --remove           # remove kill switch + service

SCRIPT_NAME="$(basename "$0")"
SCRIPT_PATH="$(readlink -f "$0")"
CRON_LINE='* * * * * /usr/bin/env bash /home/wg_random.sh >> /var/log/wg_random.log 2>&1'
CRON_COMMENT='# wg_random: rotate WireGuard configs every minute'

log() { printf '[%s] %s\n' "$SCRIPT_NAME" "$*"; }
fail() { log "ERROR: $*" >&2; exit 1; }

require_root() {
  if [[ ${EUID:-0} -ne 0 ]]; then
    exec sudo -- "$SCRIPT_PATH" "$@"
  fi
}

join_by() {
  local sep="$1"; shift
  local out="" item
  for item in "$@"; do
    if [[ -z "$out" ]]; then
      out="$item"
    else
      out+="${sep}${item}"
    fi
  done
  printf '%s' "$out"
}

get_default_route() {
  ip -4 route list default | awk 'NR==1 {print $3" "$5; exit}'
}

detect_external_ipv4() {
  local iface="$1"
  ip -4 addr show dev "$iface" scope global | awk '/inet / {print $2}' | cut -d/ -f1 | head -n1
}

ensure_sshpip_table() {
  local table_file="/etc/iproute2/rt_tables"
  if ! grep -qE '^\s*69\s+sshpip$' "$table_file"; then
    if grep -qE '\ssshpip$' "$table_file"; then
      # Another ID is already in use for sshpip; leave it alone.
      return
    fi
    echo '69 sshpip' >> "$table_file"
  fi
}

ensure_policy_routing() {
  local ext_ip="$1" ext_gw="$2" ext_if="$3"

  ensure_sshpip_table

  # Route all traffic from the public IPv4 back out the external NIC.
  ip route replace table sshpip default via "$ext_gw" dev "$ext_if"

  if ! ip rule show | grep -q "from ${ext_ip} lookup sshpip"; then
    ip rule add priority 0 from "$ext_ip" lookup sshpip
  fi
}

collect_wireguard_endpoints() {
  local config_dir="$1"

  if [[ ! -d "$config_dir" ]]; then
    fail "WireGuard config directory not found: $config_dir"
  fi

  mapfile -t WG_CONFIGS < <(find "$config_dir" -maxdepth 1 -type f -name '*.conf' | sort)
  if [[ ${#WG_CONFIGS[@]} -eq 0 ]]; then
    fail "No WireGuard configs found in $config_dir"
  fi

  declare -gA WG_IFACES=()
  declare -gA WG_ENDPOINTS_V4=()
  declare -gA WG_ENDPOINTS_V6=()

  local conf iface endpoint host port
  for conf in "${WG_CONFIGS[@]}"; do
    iface="$(basename "${conf%.conf}")"
    WG_IFACES["$iface"]=1

    while IFS= read -r endpoint; do
      endpoint="${endpoint//[[:space:]]/}"
      [[ -z "$endpoint" ]] && continue

      if [[ "$endpoint" =~ ^\[(.+)\]:(.+)$ ]]; then
        host="${BASH_REMATCH[1]}"
        port="${BASH_REMATCH[2]}"
        [[ "$host" =~ : ]] || fail "Endpoint is not IPv6: $endpoint"
        WG_ENDPOINTS_V6["${host}|${port}"]=1
      elif [[ "$endpoint" =~ ^([^:]+):([0-9]+)$ ]]; then
        host="${BASH_REMATCH[1]}"
        port="${BASH_REMATCH[2]}"
        [[ "$host" =~ ^[0-9.]+$ ]] || fail "Endpoint must be an IPv4 address (not hostname): $endpoint"
        WG_ENDPOINTS_V4["${host}|${port}"]=1
      else
        fail "Unrecognized Endpoint format in $conf: $endpoint"
      fi
    done < <(awk -F= '/^Endpoint/ {print $2}' "$conf")
  done

  if [[ ${#WG_IFACES[@]} -eq 0 ]]; then
    fail "No WireGuard interface names found (check configs)."
  fi
  if [[ ${#WG_ENDPOINTS_V4[@]} -eq 0 && ${#WG_ENDPOINTS_V6[@]} -eq 0 ]]; then
    fail "No WireGuard endpoints found (check configs)."
  fi
}

render_nft_rules() {
  local ext_if="$1"
  local tmp_file="$2"

  local -a iface_elements=()
  local -a ep_v4_elements=()
  local -a ep_v6_elements=()
  local key host port

  for key in "${!WG_IFACES[@]}"; do
    iface_elements+=("\"$key\"")
  done

  for key in "${!WG_ENDPOINTS_V4[@]}"; do
    IFS='|' read -r host port <<< "$key"
    ep_v4_elements+=("$host . $port")
  done

  for key in "${!WG_ENDPOINTS_V6[@]}"; do
    IFS='|' read -r host port <<< "$key"
    ep_v6_elements+=("$host . $port")
  done

  # Stable ordering for readability.
  IFS=$'\n' iface_elements=($(printf '%s\n' "${iface_elements[@]}" | sort))
  IFS=$'\n' ep_v4_elements=($(printf '%s\n' "${ep_v4_elements[@]}" | sort))
  IFS=$'\n' ep_v6_elements=($(printf '%s\n' "${ep_v6_elements[@]}" | sort))

  local v4_set_block=""
  local v6_set_block=""
  local v4_rule=""
  local v6_rule=""

  if [[ ${#ep_v4_elements[@]} -gt 0 ]]; then
    v4_set_block=$(cat <<WG_V4_SET

  set wg_endpoints_v4 {
    type ipv4_addr . inet_service
    elements = { $(join_by ', ' "${ep_v4_elements[@]}") }
  }
WG_V4_SET
)
    v4_rule="    oifname \"$ext_if\" ip daddr . udp dport @wg_endpoints_v4 accept"
  fi

  if [[ ${#ep_v6_elements[@]} -gt 0 ]]; then
    v6_set_block=$(cat <<WG_V6_SET

  set wg_endpoints_v6 {
    type ipv6_addr . inet_service
    elements = { $(join_by ', ' "${ep_v6_elements[@]}") }
  }
WG_V6_SET
)
    v6_rule="    oifname \"$ext_if\" ip6 daddr . udp dport @wg_endpoints_v6 accept"
  fi

  cat > "$tmp_file" <<WG_NFT_EOF
# Generated by $SCRIPT_PATH on $(date -u +'%Y-%m-%dT%H:%M:%SZ')
# Kill switch: only allow outbound via WireGuard or to VPN endpoints.
# Also allow established replies on eth0 for inbound SSH/HTTPS.

table inet wg-killswitch {
  set wg_ifaces {
    type ifname
    elements = { $(join_by ', ' "${iface_elements[@]}") }
  }
$v4_set_block
$v6_set_block

  chain output {
    type filter hook output priority 0; policy drop;

    # Allow replies and local loopback.
    ct state { established, related } accept
    oifname "lo" accept

    # Allow all outbound over WireGuard interfaces.
    oifname @wg_ifaces accept

    # Allow DHCP renewals on the external NIC if needed.
    oifname "$ext_if" udp sport 68 udp dport 67 accept

    # Allow WireGuard handshakes to known endpoints on the external NIC.
$v4_rule
$v6_rule
  }
}
WG_NFT_EOF
}

apply_killswitch() {
  local config_dir="/etc/wireguard"
  local route_info ext_gw ext_if ext_ip

  route_info="$(get_default_route)"
  ext_gw="${route_info%% *}"
  ext_if="${route_info##* }"
  [[ -n "$ext_gw" && -n "$ext_if" ]] || fail "Unable to detect default route."

  ext_ip="$(detect_external_ipv4 "$ext_if")"
  [[ -n "$ext_ip" ]] || fail "Unable to detect public IPv4 on $ext_if."

  log "External interface: $ext_if"
  log "External IPv4: $ext_ip"
  log "Default gateway: $ext_gw"

  ensure_policy_routing "$ext_ip" "$ext_gw" "$ext_if"

  collect_wireguard_endpoints "$config_dir"

  local tmp_file
  tmp_file="$(mktemp)"
  render_nft_rules "$ext_if" "$tmp_file"

  if nft list table inet wg-killswitch >/dev/null 2>&1; then
    nft delete table inet wg-killswitch
  fi

  nft -f "$tmp_file"
  cp "$tmp_file" /etc/wg-killswitch.nft
  chmod 0644 /etc/wg-killswitch.nft
  rm -f "$tmp_file"

  log "Kill switch applied."
}

install_service() {
  local service_file="/etc/systemd/system/wg-killswitch.service"

  cat > "$service_file" <<WG_SVC_EOF
[Unit]
Description=WireGuard Kill Switch
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=$SCRIPT_PATH --apply
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
WG_SVC_EOF

  systemctl daemon-reload
  systemctl enable --now wg-killswitch.service
  log "Installed and enabled wg-killswitch.service"
}

ensure_cron_line() {
  if [[ ! -x /home/wg_random.sh ]]; then
    fail "/home/wg_random.sh not found or not executable"
  fi

  local current
  current="$(crontab -l 2>/dev/null || true)"
  if [[ "$current" == *"$CRON_LINE"* ]]; then
    log "Cron line already installed"
    return
  fi

  {
    [[ -n "$current" ]] && printf '%s\n' "$current"
    printf '%s\n' "$CRON_COMMENT"
    printf '%s\n' "$CRON_LINE"
  } | crontab -

  log "Installed cron line for wg_random.sh"
}

remove_killswitch() {
  if nft list table inet wg-killswitch >/dev/null 2>&1; then
    nft delete table inet wg-killswitch
  fi
  rm -f /etc/wg-killswitch.nft

  if [[ -f /etc/systemd/system/wg-killswitch.service ]]; then
    systemctl disable --now wg-killswitch.service || true
    rm -f /etc/systemd/system/wg-killswitch.service
    systemctl daemon-reload
  fi

  local current
  current="$(crontab -l 2>/dev/null || true)"
  if [[ "$current" == *"$CRON_LINE"* ]]; then
    printf '%s\n' "$current" | awk -v line="$CRON_LINE" -v comment="$CRON_COMMENT" '$0 != line && $0 != comment' | crontab -
    log "Removed cron line for wg_random.sh"
  fi

  log "Kill switch removed."
}

main() {
  local action="apply"

  case "${1:-}" in
    --apply|"")
      action="apply"
      ;;
    --install-service)
      action="install"
      ;;
    --install-cron)
      action="cron"
      ;;
    --remove)
      action="remove"
      ;;
    -h|--help)
      cat <<USAGE
Usage: $SCRIPT_PATH [--apply|--install-service|--install-cron|--remove]
  --apply            Apply routing + kill switch now (default)
  --install-service  Install + enable systemd unit for boot, plus cron job
  --install-cron     Install the wg_random.sh cron job only
  --remove           Remove kill switch + service
USAGE
      return 0
      ;;
    *)
      fail "Unknown option: $1"
      ;;
  esac

  require_root "$@"

  case "$action" in
    apply)
      apply_killswitch
      ;;
    install)
      apply_killswitch
      install_service
      ensure_cron_line
      ;;
    cron)
      ensure_cron_line
      ;;
    remove)
      remove_killswitch
      ;;
  esac
}

main "$@"
