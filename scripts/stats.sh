#!/usr/bin/env bash
# relay counters listen on loopback inside the pod, so they are read through a
# port-forward and never through the service the clients use
set -euo pipefail

. "$(dirname "$0")/lib.sh"

STATS_PORT_BASE="${STATS_PORT_BASE:-19100}"
logs=$(mktemp -d)
forwards=()
cleanup() {
  local status=$?
  stop_forwards
  if [ "$status" -ne 0 ]; then cat "$logs"/*.log >&2 2>/dev/null || true; fi
  rm -rf "$logs"
}
trap cleanup EXIT

relay_list=$(relays)
ports_fit "$relay_list"
place=0
for relay in $relay_list; do
  place=$((place + 1))
  port=$((STATS_PORT_BASE + place))
  pod=$(current_pod "$relay")
  log="$logs/$relay.log"
  kubectl_exec -n "$NAMESPACE" port-forward --address 127.0.0.1 "pod/$pod" "$port:9101" >"$log" 2>&1 &
  forwards+=("$!")
  # until the forward of this relay listens, the port may be anybody's
  wait_forward "$!" "$log" "$port"
  counters=$(curl -q --noproxy '*' -fsS --max-time 10 "http://127.0.0.1:$port/stats") ||
    { echo "$relay: no counters from its admin port" >&2; exit 1; }
  printf '%s %s\n' "$relay" "$counters"
  stop_forwards
done
