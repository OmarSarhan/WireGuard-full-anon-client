#!/usr/bin/env bash
set -euo pipefail

CONFIG_DIR="/etc/wireguard"
SETUP_SCRIPT="/home/wg_setup.sh"

if [[ ! -d "$CONFIG_DIR" ]]; then
  echo "Config directory $CONFIG_DIR does not exist" >&2
  exit 1
fi

readarray -t configs < <(find "$CONFIG_DIR" -maxdepth 1 -type f -name '*.conf' | sort)
if [[ ${#configs[@]} -eq 0 ]]; then
  echo "No WireGuard config files found in $CONFIG_DIR" >&2
  exit 1
fi

# Refresh kill switch + policy routing before rotating interfaces.
if [[ -x "$SETUP_SCRIPT" ]]; then
  echo "Applying kill switch rules"
  sudo "$SETUP_SCRIPT" --apply
fi

ifaces=$(wg show interfaces | tr ' ' '\n' | sed '/^$/d')
if [[ -n "$ifaces" ]]; then
  for iface in $ifaces; do
    echo "Bringing down interface $iface"
    cfg_path="$CONFIG_DIR/$iface.conf"
    if [[ -f "$cfg_path" ]]; then
      sudo wg-quick down "$cfg_path"
    else
      sudo wg-quick down "$iface"
    fi
  done
else
  echo "No active WireGuard interfaces detected"
fi

selected=$(printf '%s\n' "${configs[@]}" | shuf -n1)
echo "Selected config: $selected"
sudo wg-quick up "$selected"
echo "Connected using $(basename "$selected")"
