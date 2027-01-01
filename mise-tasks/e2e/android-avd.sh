#!/usr/bin/env bash

# Empty output means no match. A failed query must never be treated as an empty list.
rs_pass_avd() {
  local devices candidate state reply name serial=""
  devices=$(adb devices) || return 1
  devices=${devices//$'\r'/}
  [[ ${devices%%$'\n'*} =~ ^"List of devices attached"[[:space:]]*$ ]] || return 1
  while read -r candidate state; do
    [[ $candidate =~ ^emulator-[0-9]+$ ]] || continue
    if [[ $state == offline && ${1:-} == booting ]]; then return 0; fi
    if [[ $state != device ]]; then
      echo "Cannot identify a disconnected Android emulator" >&2
      return 1
    fi
    reply=$(adb -s "$candidate" emu avd name </dev/null) || return 1
    reply=${reply//$'\r'/}
    name=${reply%$'\nOK'}
    [[ -n $name && $name != *$'\n'* && $name != KO:* && $name != OK ]] || return 1
    [[ $name == rs-pass ]] || continue
    if [[ -n $serial ]]; then
      echo "Multiple rs-pass AVDs are running" >&2
      return 1
    fi
    serial=$candidate
  done <<< "$devices"
  printf '%s' "$serial"
}
