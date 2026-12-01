#!/usr/bin/env bash
# the network profiles of the stand: netem on lo of a netns holder for lab
# runs, and on the host side veth of every relay and client pod of the kind
# cluster. tc, ip and ethtool run only in a container that holds NET_ADMIN in
# a netns of the stand, never on the host or on its interfaces
#
#   netem.sh profiles               the table, as lab.Profiles has it
#   netem.sh lab-up                 the holder; prints the stamp of its snapshot
#   netem.sh lab-down <stamp>       counts, the loss verdict, removes the holder;
#                                   the stamp may come in $STAMP instead
#   NET_PROFILE=p netem.sh kind apply|check|counts|clear|show|rule
set -euo pipefail

HOLDER=jimichi-netns
NETEM_IMAGE="${NETEM_IMAGE:-jimichi/netem:dev}"
ARTIFACTS="${ARTIFACTS:-artifacts}"
NET_PROFILE="${NET_PROFILE:-lan}"
CELL_PORT=9000
CONFINED=(--cap-drop ALL --cap-add NET_ADMIN --security-opt no-new-privileges --read-only --pull never)

# the copy of lab.Profiles: name, class of the holder's prio, netem handle,
# host, one-way delay and half width of the jitter in ms, loss per packet in
# percent; a test holds the two equal
PROFILES="lan 1:1 - 127.0.0.1 0 0 0
wan30 1:2 20: 127.0.30.1 30 5 0
wan100 1:3 30: 127.0.100.1 100 20 0.5"

# the window rule of D-037 under the network: W·rate above (2h-1)·period, the
# turn of a request through the chain and the mailbox, plus 2h(d+j) and with
# loss two retransmissions; W from conversation.DefaultWindow, rate, hops and
# period from deploy/base, a test holds them equal
RULE_WINDOW=16
RULE_RATE_MS="${RULE_RATE_MS:-200}"
RULE_HOPS=3
RULE_PERIOD_MS=190

profile_row() {
  local row
  row=$(printf '%s\n' "$PROFILES" | awk -v n="$1" '$1 == n')
  [ -n "$row" ] || { echo "unknown network profile $1, want one of: $(printf '%s\n' "$PROFILES" | awk '{ printf "%s ", $1 }')" >&2; return 2; }
  printf '%s\n' "$row"
}

netem_args() {
  local name class handle host d j loss
  read -r name class handle host d j loss <<<"$1"
  [ "$d" != 0 ] || [ "$loss" != 0 ] || return 0
  printf 'limit 100000 delay %sms %sms' "$d" "$j"
  [ "$loss" = 0 ] || printf ' loss random %s%%' "$loss"
  printf '\n'
}

profiles() {
  local row
  while read -r row; do
    printf '%s %s %s\n' "$(cut -d' ' -f1 <<<"$row")" "$(cut -d' ' -f4 <<<"$row")" "$(netem_args "$row")"
  done <<<"$PROFILES"
}

holder() { docker exec "$HOLDER" "$@" </dev/null; }

holder_up() { docker inspect "$HOLDER" >/dev/null 2>&1; }

lab_up() {
  local stamp snap out row name class handle host d j loss prio=0
  if holder_up; then
    echo "$HOLDER is already up: bring it down with lab-down first" >&2
    exit 1
  fi
  docker run -d --name "$HOLDER" --network none "${CONFINED[@]}" "$NETEM_IMAGE" sleep infinity >/dev/null
  # any exit before the stamp is out, set -e included, takes the holder down:
  # sweep.sh has no stamp to call lab-down with
  trap 'docker rm -f "$HOLDER" >/dev/null 2>&1 || true' EXIT
  fail() {
    echo "$1" >&2
    exit 1
  }
  holder ip link set dev lo up || fail "lab-up: lo of the holder did not come up"
  holder ip link set dev lo mtu 1500 || fail "lab-up: lo of the holder kept its MTU"
  holder ethtool -K lo tso off gso off || fail "lab-up: tso and gso of lo stayed on"
  holder tc qdisc add dev lo root handle 1: prio bands 3 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 || fail "lab-up: no prio qdisc on lo"
  while read -r row; do
    read -r name class handle host d j loss <<<"$row"
    [ "$handle" != - ] || continue
    # shellcheck disable=SC2046
    if ! out=$(holder tc qdisc add dev lo parent "$class" handle "$handle" netem $(netem_args "$row") 2>&1); then
      case "$out" in
        *"kind is unknown"* | *"Unknown qdisc"*) fail "sch_netem is not available in kernel $(holder uname -r 2>/dev/null || uname -r): profiles cannot run here" ;;
      esac
      fail "lab-up: netem of $name: $out"
    fi
  done <<<"$PROFILES"
  while read -r row; do
    read -r name class handle host d j loss <<<"$row"
    [ "$handle" != - ] || continue
    for side in dst src; do
      prio=$((prio + 1))
      holder tc filter add dev lo parent 1: protocol ip prio "$prio" u32 match ip "$side" "$host/32" flowid "$class" || fail "lab-up: no filter for $name"
    done
  done <<<"$PROFILES"
  mkdir -p "$ARTIFACTS"
  stamp=$(date -u +%Y%m%d-%H%M%S)
  snap="$ARTIFACTS/netns-$stamp.txt"
  {
    echo "== holder $HOLDER image $NETEM_IMAGE"
    echo "== uname -r"; holder uname -r
    echo "== tc -V"; holder tc -V
    echo "== ethtool --version"; holder ethtool --version
    echo "== apk list --installed"; holder apk list --installed
    echo "== tc -j qdisc show dev lo"; holder tc -j qdisc show dev lo
    echo "== tc -j filter show dev lo"; holder tc -j filter show dev lo
    echo "== ip -j link show lo"; holder ip -j link show lo
    echo "== ethtool -k lo"; holder ethtool -k lo
  } >"$snap" || fail "lab-up: no snapshot $snap"
  trap - EXIT
  echo "$stamp"
}

# from the text of tc -s qdisc show: the packets each netem sent and dropped.
# A profile without loss must drop nothing, or its limit acted; one with loss p
# must drop p ± 0.1 percentage points once 200000 packets crossed it, about 6
# standard deviations at p = 0.5%; fewer are only recorded
loss_verdict() {
  local stats="$1" row name class handle host d j loss line failed=""
  while read -r row; do
    read -r name class handle host d j loss <<<"$row"
    [ "$handle" != - ] || continue
    line=$(printf '%s\n' "$stats" | awk -v h="$handle" '
      $1 == "qdisc" { cur = ($2 == "netem" && $3 == h) }
      cur && $1 == "Sent" { pkt = $4; drop = $7; sub(",", "", drop); print pkt, drop; exit }
    ')
    if [ -z "$line" ]; then
      echo "class $name $handle missing"
      failed="${failed:-$name no netem}"
      continue
    fi
    set -- $line
    if verdict=$(awk -v name="$name" -v sent="$1" -v dropped="$2" -v p="$loss" 'BEGIN {
        n = sent + dropped
        if (p == 0) { ok = dropped == 0; note = "" }
        else if (n < 200000) { ok = 1; note = " recorded, below 200000 packets" }
        else { r = 100 * dropped / n; ok = r >= p - 0.1 && r <= p + 0.1; note = sprintf(" rate %.4f%%", r) }
        printf "class %s sent %d dropped %d%s %s\n", name, sent, dropped, note, ok ? "ok" : "failed"
        exit !ok
      }'); then
      echo "$verdict"
    else
      echo "$verdict"
      failed="${failed:-$name sent $1 dropped $2}"
    fi
  done <<<"$PROFILES"
  if [ -n "$failed" ]; then
    echo "verdict failed: $failed"
    return 1
  fi
  echo "verdict ok"
}

lab_down() {
  local stamp="${1:-}" snap stats json reports verdict code=0
  [[ "$stamp" =~ ^[0-9]{8}-[0-9]{6}$ ]] || { echo "lab-down needs the stamp lab-up printed" >&2; exit 2; }
  snap="$ARTIFACTS/netns-$stamp.txt"
  [ -f "$snap" ] || { echo "no snapshot $snap" >&2; exit 2; }
  if ! holder_up; then
    echo "verdict failed: holder gone" | tee -a "$snap" >&2
    exit 1
  fi
  reports=$(find "$ARTIFACTS" -maxdepth 1 -type f -newer "$snap" ! -name 'netns-*' | sed 's|.*/||' | sort)
  json=$(holder tc -s -j qdisc show dev lo || true)
  stats=$(holder tc -s qdisc show dev lo || true)
  verdict=$(loss_verdict "$stats") || code=1
  {
    echo "== tc -s -j qdisc show dev lo"; printf '%s\n' "$json"
    echo "== tc -s qdisc show dev lo"; printf '%s\n' "$stats"
    echo "== reports since lab-up"; printf '%s\n' "$reports"
    echo "== loss"; printf '%s\n' "$verdict"
  } >>"$snap"
  printf '%s\n' "$verdict" >&2
  docker rm -f "$HOLDER" >/dev/null
  exit "$code"
}

# the pods of the cluster this script may touch: relay and client pods that
# run, each with the host side veth its node routes the pod's address to
on_node() {
  local node="$1"
  shift
  docker run --rm --network "container:$node" "${CONFINED[@]}" "$NETEM_IMAGE" "$@" </dev/null
}

ip_int() {
  local IFS=.
  # shellcheck disable=SC2086
  set -- $1
  echo $((($1 << 24) + ($2 << 16) + ($3 << 8) + $4))
}

in_cidr() {
  local ip="$1" cidr="$2" bits mask
  [[ "$ip" =~ ^[0-9]+(\.[0-9]+){3}$ ]] && [[ "$cidr" =~ ^[0-9]+(\.[0-9]+){3}/[0-9]+$ ]] || return 1
  bits=${cidr#*/}
  mask=$(((0xffffffff << (32 - bits)) & 0xffffffff))
  [ $(($(ip_int "$ip") & mask)) -eq $(($(ip_int "${cidr%/*}") & mask)) ]
}

TARGETS=()

kind_targets() {
  local pods name uid ip node label cidr route dev
  . "$(dirname "$0")/lib.sh"
  . "$(dirname "$0")/deploy.sh"
  deployment_context || exit 1
  pods=$(kubectl -n "$NAMESPACE" get pods -l 'app in (relay,client)' \
    -o go-template='{{range .items}}{{if and (eq .status.phase "Running") (not .metadata.deletionTimestamp)}}{{.metadata.name}} {{.metadata.uid}} {{.status.podIP}} {{.spec.nodeName}}{{"\n"}}{{end}}{{end}}') || exit 1
  [ -n "$pods" ] || { echo "no running relay or client pod" >&2; exit 1; }
  while read -r name uid ip node; do
    if ! [[ "$node" =~ ^"$CLUSTER"-(control-plane|worker[0-9]*)$ ]]; then
      echo "$name runs on $node, not on a node of kind-$CLUSTER" >&2
      exit 1
    fi
    label=$(docker inspect -f '{{index .Config.Labels "io.x-k8s.kind.cluster"}}' "$node" 2>/dev/null || true)
    if [ "$label" != "$CLUSTER" ]; then
      echo "container $node carries no label of kind-$CLUSTER" >&2
      exit 1
    fi
    cidr=$(kubectl get node "$node" -o jsonpath='{.spec.podCIDR}') || exit 1
    if ! in_cidr "$ip" "$cidr"; then
      echo "$name: address $ip outside the pod range $cidr of $node" >&2
      exit 3
    fi
    route=$(on_node "$node" ip -o route get "$ip") || exit 3
    dev=$(printf '%s\n' "$route" | grep -oE ' dev [^ ]+' | head -1 | cut -d' ' -f3)
    if ! [[ "$dev" =~ ^veth[0-9a-f]+$ ]]; then
      echo "$name: $node routes $ip to ${dev:-nothing}, not to the veth of a pod" >&2
      exit 3
    fi
    TARGETS+=("$name $uid $node $dev")
  done <<<"$pods"
}

state_file() { echo "$ARTIFACTS/netem-kind-$CLUSTER.txt"; }

kind_clear() {
  local t name uid node dev
  for t in "${TARGETS[@]}"; do
    read -r name uid node dev <<<"$t"
    on_node "$node" sh -c "tc qdisc del dev $dev root 2>/dev/null || true" >/dev/null
  done
}

kind_apply() {
  local row args t name uid node dev out applied="" state
  row=$(profile_row "$NET_PROFILE") || exit 2
  args=$(netem_args "$row")
  kind_targets
  mkdir -p "$ARTIFACTS"
  state=$(state_file)
  : >"$state"
  if [ -z "$args" ]; then
    kind_clear
    echo "netem cleared on ${#TARGETS[@]} pods, profile $NET_PROFILE"
    return 0
  fi
  for t in "${TARGETS[@]}"; do
    read -r name uid node dev <<<"$t"
    out=$(on_node "$node" sh -c "set -e
tc qdisc del dev $dev root 2>/dev/null || true
tc qdisc add dev $dev root handle 1: prio bands 3 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
tc qdisc add dev $dev parent 1:3 handle 30: netem $args
tc filter add dev $dev parent 1: protocol ip prio 1 u32 match ip dport $CELL_PORT 0xffff flowid 1:3
tc filter add dev $dev parent 1: protocol ip prio 2 u32 match ip sport $CELL_PORT 0xffff flowid 1:3
date +%s.%N") || { echo "netem on $name ($node $dev) failed" >&2; exit 1; }
    applied=$(printf '%s\n' "$out" | tail -1)
    echo "netem $name node=$node dev=$dev $args"
    echo "$name $uid $node $dev" >>"$state"
  done
  # the clock of the node is the one kubectl logs --timestamps reads
  echo "applied_at=$applied"
}

kind_check() {
  local row args t name uid node dev out want snapshot current flows
  row=$(profile_row "$NET_PROFILE") || exit 2
  args=$(netem_args "$row")
  kind_targets
  snapshot=$(sort "$(state_file)" 2>/dev/null | awk '{ print $1, $2 }')
  current=$(printf '%s\n' "${TARGETS[@]}" | sort | awk '{ print $1, $2 }')
  if [ -n "$args" ] && [ "$snapshot" != "$current" ]; then
    echo "the pods changed since apply:" >&2
    echo "apply: $snapshot" >&2
    echo "now:   $current" >&2
    exit 1
  fi
  want="qdisc netem 30: parent 1:3 ${args/loss random/loss}"
  for t in "${TARGETS[@]}"; do
    read -r name uid node dev <<<"$t"
    # kernels from 6.7 report the seed of netem and iproute2 from 6.7 prints it
    out=$(on_node "$node" sh -c "tc qdisc show dev $dev; tc filter show dev $dev" | tr -s ' ' | sed -E 's/ seed [0-9]+//')
    if [ -z "$args" ]; then
      if grep -q netem <<<"$out"; then
        echo "$name: netem on $dev under lan" >&2
        exit 1
      fi
      continue
    fi
    # each match line follows the filter line that names its class
    flows=$(awk '$1 == "filter" { f = ""; for (i = 1; i < NF; i++) if ($i == "flowid") f = $(i + 1) } $1 == "match" { print $2, $4, f }' <<<"$out")
    if ! grep -qE "^${want} ?$" <<<"$out" || ! grep -qE "^qdisc prio 1: root " <<<"$out" ||
      ! grep -qx "00002328/0000ffff 20 1:3" <<<"$flows" || ! grep -qx "23280000/ffff0000 20 1:3" <<<"$flows"; then
      echo "$name: $dev does not carry $NET_PROFILE on port $CELL_PORT:" >&2
      printf '%s\n' "$out" >&2
      exit 1
    fi
  done
  echo "netem $NET_PROFILE on ${#TARGETS[@]} pods"
}

kind_counts() {
  local t name uid node dev pkt
  kind_targets
  for t in "${TARGETS[@]}"; do
    read -r name uid node dev <<<"$t"
    pkt=$(on_node "$node" tc -s qdisc show dev "$dev" | awk '
      $1 == "qdisc" { cur = ($2 == "netem" && $3 == "30:") }
      cur && $1 == "Sent" { print $4; exit }
    ')
    echo "counts $name ${pkt:-0}"
  done
}

kind_show() {
  local t name uid node dev
  kind_targets
  for t in "${TARGETS[@]}"; do
    read -r name uid node dev <<<"$t"
    echo "== $name node=$node dev=$dev"
    on_node "$node" tc -s qdisc show dev "$dev"
  done
}

kind_rule() {
  local row name class handle host d j loss lhs period net retry rhs
  row=$(profile_row "$NET_PROFILE") || exit 2
  read -r name class handle host d j loss <<<"$row"
  lhs=$((RULE_WINDOW * RULE_RATE_MS))
  period=$(((2 * RULE_HOPS - 1) * RULE_PERIOD_MS))
  net=$((2 * RULE_HOPS * (d + j)))
  retry=0
  [ "$loss" = 0 ] || retry=$((3 * (2 * (d + j) + 200)))
  rhs=$((period + net + retry))
  echo "rule $NET_PROFILE: W·rate ${lhs}ms, (2h-1)·period ${period}ms + 2h(d+j) ${net}ms + retransmissions ${retry}ms = ${rhs}ms"
  if [ "$lhs" -le "$rhs" ]; then
    echo "the window of a conversation does not cover a turn under $NET_PROFILE" >&2
    exit 1
  fi
}

case "${1:-}" in
  profiles) profiles ;;
  lab-up) lab_up ;;
  lab-down) lab_down "${2:-${STAMP:-}}" ;;
  kind)
    case "${2:-}" in
      apply) kind_apply ;;
      check) kind_check ;;
      counts) kind_counts ;;
      clear) kind_targets; kind_clear; echo "netem cleared on ${#TARGETS[@]} pods" ;;
      show) kind_show ;;
      rule) kind_rule ;;
      *) echo "usage: netem.sh kind apply|check|counts|clear|show|rule" >&2; exit 2 ;;
    esac
    ;;
  *) echo "usage: netem.sh profiles|lab-up|lab-down <stamp>|kind ..." >&2; exit 2 ;;
esac
