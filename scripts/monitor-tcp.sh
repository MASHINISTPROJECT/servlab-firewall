#!/usr/bin/env bash
set -u

usage() {
  echo "Usage: $0 HOST PORT" >&2
  echo "Example: $0 203.0.113.10 22" >&2
  exit 2
}

[[ $# -eq 2 ]] || usage
host=$1
port=$2

if [[ ! $port =~ ^[0-9]+$ ]] || (( port < 1 || port > 65535 )); then
  echo "PORT must be an integer from 1 to 65535" >&2
  exit 2
fi

command -v curl >/dev/null || { echo "curl is required" >&2; exit 1; }

while true; do
  started_ns=$(date +%s%N)

  # telnet:// tests TCP without assuming that the service speaks HTTP.
  # A read timeout AFTER "Connected to" still means TCP is open.
  if details=$(curl --silent --show-error --verbose \
      --connect-timeout 0.8 --max-time 0.9 \
      "telnet://${host}:${port}" </dev/null 2>&1 >/dev/null); then
    curl_rc=0
  else
    curl_rc=$?
  fi

  timestamp=$(date '+%Y-%m-%d %H:%M:%S')
  if grep -qi 'Connected to' <<<"$details"; then
    printf '%s  %s:%s  OPEN (TCP handshake completed)\n' "$timestamp" "$host" "$port"
  elif (( curl_rc == 7 )); then
    printf '%s  %s:%s  REFUSED (host reachable, no listener or active reject)\n' "$timestamp" "$host" "$port"
  elif (( curl_rc == 28 )); then
    printf '%s  %s:%s  TIMEOUT (filtered/dropped, route issue, or handshake did not finish)\n' "$timestamp" "$host" "$port"
  else
    printf '%s  %s:%s  ERROR (curl exit %s)\n' "$timestamp" "$host" "$port" "$curl_rc"
  fi

  # Keep polling on a one-second cadence, accounting for curl's runtime.
  elapsed_ns=$(( $(date +%s%N) - started_ns ))
  remaining_ns=$(( 1000000000 - elapsed_ns ))
  if (( remaining_ns > 0 )); then
    sleep "$(awk -v ns="$remaining_ns" 'BEGIN { printf "%.3f", ns / 1000000000 }')"
  fi
done
