#!/usr/bin/env bash
set -euo pipefail
# Local, explicit installation of a pre-paired agent. No network downloads.
if [[ $# -ne 2 ]]; then
  echo "Usage: sudo bash scripts/install-agent-linux.sh BINARY EXPECTED_SHA256" >&2
  exit 2
fi
[[ $EUID -eq 0 ]] || { echo "Run as an authorized local administrator." >&2; exit 1; }
binary="$(realpath -- "$1")"
expected="$2"
[[ -f "$binary" && "$expected" =~ ^[0-9a-fA-F]{64}$ ]] || exit 2
[[ "$(sha256sum -- "$binary" | cut -d' ' -f1)" == "$(echo "$expected" | tr A-F a-f)" ]] || { echo "Checksum mismatch." >&2; exit 1; }
id remote-commander >/dev/null
[[ "$(id -u remote-commander)" -ne 0 && "$(id -g remote-commander)" -ne 0 ]] || exit 1
state=/var/lib/remote-commander
config="$state/agent.json"
[[ -d "$state" && ! -L "$state" && -f "$config" && ! -L "$config" ]] || { echo "Prepare pre-paired credentials first." >&2; exit 1; }
[[ "$(stat -c '%U:%a' "$state")" == "remote-commander:700" && "$(stat -c '%U:%a' "$config")" == "remote-commander:600" ]] || { echo "Unsafe credential ownership or permissions." >&2; exit 1; }
target=/usr/local/bin/remote-commander-agent
unit=/etc/systemd/system/remote-commander-agent.service
[[ ! -e "$target" && ! -L "$target" && ! -e "$unit" && ! -L "$unit" ]] || { echo "Existing installation; use a reviewed manual upgrade." >&2; exit 1; }
source_unit="$(dirname "$(realpath -- "$0")")/../deploy/systemd/remote-commander-agent.service"
install -o root -g root -m 0755 -- "$binary" "$target"
install -o root -g root -m 0644 -- "$source_unit" "$unit"
systemctl daemon-reload
echo "Installed but not started. Review the unit; run systemctl enable --now remote-commander-agent when ready."
