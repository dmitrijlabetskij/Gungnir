#!/usr/bin/env bash
# Run the AppImage with the saved profiles in a disposable IPv4 network namespace.
set -euo pipefail

if [[ $# != 1 || ! -x "$1" ]]; then
  echo "Использование: $0 /путь/к/Warp-VPS.AppImage" >&2
  exit 2
fi
app="$(realpath -- "$1")"
profile_dir="${XDG_CONFIG_HOME:-$HOME/.config}/warp-vps-client"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
config_dir="$work/config/warp-vps-client"
mkdir -p -m 700 -- "$config_dir"

for file in masque.json exit-uri.txt; do
  if [[ ! -s "$profile_dir/$file" ]]; then
    echo "Для проверки нужен сохранённый профиль $file" >&2
    exit 2
  fi
  install -m 600 -- "$profile_dir/$file" "$config_dir/$file"
done
for file in warp-transport engine ping-url routing.json; do
  if [[ -f "$profile_dir/$file" ]]; then
    install -m 600 -- "$profile_dir/$file" "$config_dir/$file"
  fi
done

timeout --kill-after=8s 150s pasta --config-net -4 -t none -u none -T none -U none --no-map-gw \
  -- unshare --mount /bin/bash -eu -c '
    mount --make-rprivate /
    mount -t sysfs sysfs /sys
    mount -t tmpfs -o mode=0755 tmpfs /run
    export XDG_CONFIG_HOME="$1"
    app="$2"
    call() { "$app" --appimage-extract-and-run "$@"; }
    trap '\''status=$?; if ! call disconnect && (( status == 0 )); then status=1; fi; exit "$status"'\'' EXIT
    call connect
    call status
    call ping
    curl --disable --noproxy "*" --silent --fail --connect-timeout 4 --max-time 8 \
      --output /dev/null --write-out "Трафик через TUN (HTTP %{http_code})\n" \
      https://1.1.1.1/cdn-cgi/trace
  ' warp-vps-live "$work/config" "$app"
