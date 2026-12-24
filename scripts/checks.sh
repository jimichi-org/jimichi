# sourced by e2e.sh after lib.sh: the checks of a deployed testbed. Each one
# fails with a line on standard error and a nonzero status, so the scripts
# tests run it against stand-ins; relay_list holds the relays in the order of
# scripts/stats.sh
# the relay whose mailbox the clients use, as deploy/base/client.yaml says
MAILBOX_RELAY="${MAILBOX_RELAY:-relay-5}"
# the forwards of the refusal check: client-a takes the base + 1, client-b + 2;
# the info ports are read one relay after another through the base + 3
CHECK_PORT_BASE="${CHECK_PORT_BASE:-19410}"
# seconds between two looks at a log
CHECK_PAUSE="${CHECK_PAUSE:-1}"

# one counter of one relay out of the lines scripts/stats.sh prints
counter() {
  printf '%s\n' "$1" | sed -n "s/^$2 .*\"$3\":\([0-9][0-9]*\).*/\1/p"
}

# one counter of every relay as one line, in the order of the list; fails when
# the pass lacks a relay
column() {
  local relay value out=""
  for relay in $relay_list; do
    value=$(counter "$1" "$relay" "$2")
    [ -n "$value" ] || return 1
    out="$out $value"
  done
  printf '%s\n' "${out# }"
}

# the relays whose counter is higher in the second column than in the first
grown() {
  local before after relay place=0 out=""
  read -r -a before <<<"$1"
  read -r -a after <<<"$2"
  for relay in $relay_list; do
    if [ "${after[$place]}" -gt "${before[$place]}" ]; then out="$out $relay"; fi
    place=$((place + 1))
  done
  printf '%s\n' "${out# }"
}

# one pass of scripts/stats.sh that shows every relay, or nothing
stats_pass() {
  local out
  for _ in $(seq 1 10); do
    out=$(bash scripts/stats.sh 2>/dev/null || true)
    if column "$out" mirror_requests >/dev/null; then
      printf '%s\n' "$out"
      return 0
    fi
    sleep 2
  done
  return 1
}

# how many times the containers of both clients have started
client_starts() {
  local client pod restarts total=0
  for client in client-a client-b; do
    pod=$(current_pod "$client") || return 1
    restarts=$(restarts_of "$pod")
    total=$((total + restarts + 1))
  done
  echo "$total"
}

# whether the running container of a client logged a line that matches, from
# its own start on
logged_since_start() {
  local client="$1" pattern="$2" pod since
  pod=$(current_pod "$client") || return 1
  since=$(started_at "$pod")
  [ -n "$since" ] && kubectl -n "$NAMESPACE" logs "pod/$pod" -c client --since-time="$since" 2>/dev/null | grep -Eq "$pattern"
}

# every start of a client draws one entry and asks that relay alone for the
# descriptors of all listed nodes, so between two passes the requests for the
# mirror grow at one relay per client start and at no other. The starts are
# read after the counters: a restart in between only widens the bound
entries_of() {
  local what="$1" before="$2" after="$3" starts="$4" entries count
  entries=$(grown "$before" "$after")
  count=$(printf '%s\n' "$entries" | awk '{ print NF }')
  if [ "$count" -lt 1 ] || [ "$count" -gt "$starts" ]; then
    echo "$what started $starts time(s) and $count relays answered a request for the descriptors, want one per start: ${entries:-none}" >&2
    echo "requests for the descriptors per relay before: $before" >&2
    echo "requests for the descriptors per relay after:  $after" >&2
    return 1
  fi
  printf '%s\n' "$entries"
}

# the conversation keeps its queues on the mailbox relay alone: every relay
# runs -exit mailbox and shows the counters, the mailbox relay took puts and
# answered fetches with a record, and no other relay saw a mailbox request
check_mailboxes() {
  local stats="$1" relay requests puts hits
  for relay in $relay_list; do
    requests=$(counter "$stats" "$relay" mailbox_requests)
    puts=$(counter "$stats" "$relay" mailbox_puts)
    hits=$(counter "$stats" "$relay" mailbox_hits)
    if [ -z "$requests" ] || [ -z "$puts" ] || [ -z "$hits" ]; then
      echo "$relay shows no mailbox counters: every relay runs -exit mailbox" >&2
      return 1
    fi
    if [ "$relay" = "$MAILBOX_RELAY" ]; then
      if [ "$puts" -eq 0 ] || [ "$hits" -eq 0 ]; then
        echo "the mailbox of $relay took $puts puts and answered $hits fetches with a record after a round trip" >&2
        return 1
      fi
    elif [ "$requests" -ne 0 ]; then
      echo "$relay answered $requests mailbox requests, only $MAILBOX_RELAY ends the chains of the clients" >&2
      return 1
    fi
  done
}

# no relay refuses a roster peer: honest relays never give a proof of
# inconsistency
check_none_refused() {
  local stats="$1" when="$2" refused relay value
  refused=$(column "$stats" peers_refused) || { echo "the relays show no peers_refused counter" >&2; return 1; }
  for value in $refused; do
    if [ "$value" -ne 0 ]; then
      echo "a relay refuses a roster peer $when: peers_refused per relay $refused" >&2
      return 1
    fi
  done
}

# every relay read the mirrors of its peers between the two readings
check_every_relay_crossed() {
  local before="$1" after="$2" crossed count
  crossed=$(grown "$before" "$after")
  count=$(printf '%s
' "$crossed" | awk '{ print NF }')
  if [ "$count" -ne "$(printf '%s
' "$relay_list" | awk 'END { print NR }')" ]; then
    echo "the consistency check made no request at $(comm -23 <(printf '%s
' $relay_list | sort) <(printf '%s
' $crossed | sort) | tr '
' ' ')" >&2
    echo "peer mirror requests per relay before: $before" >&2
    echo "peer mirror requests per relay after:  $after" >&2
    return 1
  fi
}

# the mailbox relay is never an entry: a -peer client draws its entry among
# the other relays, so between two passes the mailbox relay answered no
# request for the descriptors
check_mailbox_not_entry() {
  local asked_0 asked_1
  asked_0=$(counter "$1" "$MAILBOX_RELAY" mirror_requests)
  asked_1=$(counter "$2" "$MAILBOX_RELAY" mirror_requests)
  if [ -z "$asked_0" ] || [ -z "$asked_1" ]; then
    echo "$MAILBOX_RELAY shows no count of requests for the descriptors" >&2
    return 1
  fi
  if [ "$asked_1" != "$asked_0" ]; then
    echo "$MAILBOX_RELAY answered $((asked_1 - asked_0)) requests for the descriptors: the mailbox was an entry" >&2
    return 1
  fi
}

# with cover puts every request after the session carries a put unless the
# window of puts in flight is full, and 16 puts at 200 ms cover any round trip
# of the stand: between two passes $3 seconds apart the mailbox relay took a
# put, stored, full or refused, in at least 0.9 of its requests
put_share_between() {
  local first="$1" second="$2" seconds="$3" requests puts key
  requests=$(($(counter "$second" "$MAILBOX_RELAY" mailbox_requests) - $(counter "$first" "$MAILBOX_RELAY" mailbox_requests)))
  puts=0
  for key in mailbox_puts mailbox_put_full mailbox_put_refused; do
    puts=$((puts + $(counter "$second" "$MAILBOX_RELAY" "$key") - $(counter "$first" "$MAILBOX_RELAY" "$key")))
  done
  if [ "$requests" -le 0 ] || [ $((10 * puts)) -lt $((9 * requests)) ]; then
    echo "the mailbox took $puts puts in $requests requests over ${seconds}s, want at least 0.9 of them" >&2
    return 1
  fi
  echo "puts: $puts in $requests requests at the mailbox over ${seconds}s"
}

put_share() {
  local first second
  first=$(stats_pass) || return 1
  sleep 30
  second=$(stats_pass) || return 1
  put_share_between "$first" "$second" 30
}

forwards=()
# the pods e2e.sh runs outside a deployment, named here before they start: one
# left behind stops the next deployment
hand_started=()

stop_hand_started() {
  [ "${#hand_started[@]}" -ne 0 ] || return 0
  kubectl -n "$NAMESPACE" delete pod "${hand_started[@]}" --ignore-not-found --now --wait=true --timeout=60s >/dev/null ||
    { echo "delete the pods ${hand_started[*]} of namespace $NAMESPACE by hand before the next deployment" >&2; return 1; }
  hand_started=()
}

# pulled by digest on the host and loaded like the testbed images, so the
# nodes need no registry access and run exactly this image
load_probe_image() {
  docker image inspect "busybox@$PROBE_DIGEST" >/dev/null 2>&1 || docker pull -q "busybox@$PROBE_DIGEST" >/dev/null
  docker tag "busybox@$PROBE_DIGEST" "$PROBE_IMAGE"
  kind load docker-image "$PROBE_IMAGE" --name "$CLUSTER" >/dev/null
}

# what the kernel of its node says about the first process of a pod: the bytes
# it and the children it waited for sent to a file system with a disk behind
# it, the state and the capabilities of each thread, its locked address space,
# its resident memory and how much of that no lock holds, its memory in swap,
# its limit of a core file, the owner of its files in /proc next to its uid, each open descriptor
# with its flags, and the size of the one file the kubelet gives every
# container to write to. Of its environment only the value of GOTRACEBACK
# leaves the node
process_facts() {
  local pod="$1" row node container
  row=$(kubectl -n "$NAMESPACE" get pod "$pod" -o go-template='{{.spec.nodeName}} {{(index .status.containerStatuses 0).containerID}}') || return 1
  read -r node container <<<"$row"
  [[ "$container" = containerd://?* ]] || { echo "Pod/$pod has no container of containerd: $row" >&2; return 1; }
  docker exec -i "$node" sh -es "${container#containerd://}" <<'EOF'
pid=$(crictl inspect -o go-template --template '{{.info.pid}}' "$1")
test "$pid" -gt 1
p=/proc/$pid
sed -n 's/^write_bytes: /wrote /p' "$p/io"
echo "owner $(stat -c %u "$p/environ") $(awk '/^Uid:/ { print $3 }' "$p/status")"
# VmLck counts reserved address space, so what is resident comes from the
# regions; those of the kernel's own clock code cannot be locked and hold no
# data of the process. A droppable region (dp, the state of getrandom in the
# vdso since Linux 6.11) takes no lock and never goes to swap: the kernel drops
# its pages instead
awk 'function done() { r += rss; if (!held && name != "[vdso]" && name !~ /^\[vvar/) u += rss }
  FNR == NR { if ($1 == "VmLck:") l = $2; next }
  /^[0-9a-f]+-[0-9a-f]+ / { done(); rss = held = 0; name = $6 }
  $1 == "Rss:" { rss = $2 }
  $1 == "Swap:" { s += $2 }
  $1 == "VmFlags:" { held = / (lo|dp)( |$)/ }
  END { done(); print "memory", l, r + 0, u + 0; print "swap", s }' "$p/status" "$p/smaps"
sed -n 's/^Max core file size  *\([^ ]*\)  *\([^ ]*\) .*/core-limit \1 \2/p' "$p/limits"
echo "core-pattern $(cat /proc/sys/kernel/core_pattern)"
environ=$(tr '\0' '\n' <"$p/environ")
test -n "$environ"
echo "traceback $(printf '%s\n' "$environ" | sed -n 's/^GOTRACEBACK=/=/p')"
for thread in "$p"/task/*; do
  awk '/^NoNewPrivs:/ { n = $2 } /^Seccomp:/ { s = $2 } /^Seccomp_filters:/ { f = $2 }
    /^Cap(Inh|Prm|Eff|Bnd|Amb):/ { c = c " " $2 } END { if (n != "") { print "thread", n, s, f; print "caps" c } }' "$thread/status" 2>/dev/null || true
done
for fd in "$p"/fd/*; do
  # a connection may have closed since the list was read
  target=$(readlink "$fd") && kind=$(stat -L -c %F "$fd") && flags=$(sed -n 's/^flags:[[:space:]]*//p' "$p/fdinfo/${fd##*/}") || continue
  echo "fd ${fd##*/} $flags ${kind%% *} $target"
done
echo "termination-log $(stat -L -c %s "$p/root/dev/termination-log")"
EOF
}

# the facts of a process in its sandbox whose count still stands at $2; prints
# how many seccomp filters each of its threads carries
confined_facts() {
  local who="$1" before="$2" facts="$3" word rest filters="" fds=0 wrote="" log=""
  while read -r word rest; do
    case "$word $rest" in
      ' ') ;;
      wrote\ *) wrote="$rest" ;;
      termination-log\ *) log="$rest" ;;
      # read by hardened_facts
      owner\ *|memory\ *|swap\ *|core-limit\ *|core-pattern\ *|traceback\ *|caps\ *) ;;
      'thread 1 2 '[1-9]*)
        rest="${rest##* }"
        [ "${filters:=$rest}" = "$rest" ] || { echo "the threads of $who carry $filters and $rest seccomp filters" >&2; return 1; }
        ;;
      thread\ *) echo "a thread of $who runs with NoNewPrivs, Seccomp and Seccomp_filters $rest, want 1 2 and a count" >&2; return 1 ;;
      fd\ *' socket socket:['*|fd\ *' fifo '*|fd\ *' anon_inode:'*|fd\ *' character /dev/null') fds=$((fds + 1)) ;;
      # the runtime of Go reads the CPU limit of its cgroup
      fd\ *[04]' regular '*/cpu.max|fd\ *[04]' regular '*/cpu.cfs_quota_us|fd\ *[04]' regular '*/cpu.cfs_period_us) fds=$((fds + 1)) ;;
      *) echo "$who holds an open descriptor it has no use for: $rest" >&2; return 1 ;;
    esac
  done <<<"$facts"
  if [ -z "$filters" ] || [ "$fds" -eq 0 ] || [ -z "$wrote" ] || [ -z "$log" ]; then
    echo "the node says too little about the process of $who: $facts" >&2
    return 1
  fi
  if [ "$wrote" != "$before" ] || [ "$log" != 0 ]; then
    echo "$who wrote to a disk: the count went from $before to $wrote, its termination log holds $log bytes" >&2
    return 1
  fi
  echo "$filters"
}

# a line per deployment given: its pod, the restarts of its container and the
# bytes counted so far. The count begins before the process does: runc makes the
# mount points in the same process, a page on an ext4 under kind, so a count
# means something only next to a later one
disk_writes() {
  local who pod restarts facts wrote
  for who in "$@"; do
    pod=$(current_pod "$who") || return 1
    restarts=$(restarts_of "$pod")
    [ -n "$restarts" ] || { echo "no count of the restarts of $who" >&2; return 1; }
    facts=$(process_facts "$pod") || { echo "no facts about the process of $who" >&2; return 1; }
    wrote=$(printf '%s\n' "$facts" | sed -n 's/^wrote \([0-9][0-9]*\)$/\1/p')
    [ -n "$wrote" ] || { echo "the node gives no count of the bytes $who wrote" >&2; return 1; }
    echo "$who $pod $restarts $wrote"
  done
}

# since the lines of disk_writes in $1 no process named there wrote a byte to a
# disk, by the count of the kernel and not by its own word. The control is a pod
# under the same restrictions that keeps writing 4 KiB: a count that stood still
# there would mean it is blind. The control has the filter of its container
# alone, and each process has to carry one more, its own. The kernel shows no
# Landlock from outside, so there the client is taken at its word; assert_suite_pods
# reads the same line of a relay
check_confined() {
  local before="$1" who pod was restarts code facts wrote filters carried="" plain first="" written="" count=0
  while read -r who pod was wrote <&3; do
    # a relay counts from its rollout
    [[ "$who" != relay-* ]] || was=0
    if [ "$(current_pod "$who")" != "$pod" ]; then
      echo "no earlier count for the current pod of $who" >&2
      return 1
    fi
    restarts=$(restarts_of "$pod")
    if [ "$restarts" != "$was" ]; then
      code=$(kubectl -n "$NAMESPACE" get pod "$pod" -o jsonpath='{.status.containerStatuses[0].lastState.terminated.exitCode}') || true
      echo "$who restarted ${restarts:-an unknown number of} time(s), last with exit code ${code:-unknown}, and $was before the count; 159 is an end by the kernel for a refused system call. The count of its writes is not whole" >&2
      return 1
    fi
    case "$who" in
      client-*) logged_since_start "$who" ' sandbox=strict, landlock=[1-9][0-9]*, seccomp=on$' || {
        echo "Pod/$pod startup log does not say sandbox=strict with both layers" >&2; return 1;
      } ;;
    esac
    facts=$(process_facts "$pod") || { echo "no facts about the process of $who" >&2; return 1; }
    filters=$(confined_facts "$who" "$wrote" "$facts") || return 1
    carried+="$who $filters"$'\n'
    count=$((count + 1))
  done 3<<<"$before"
  load_probe_image || return 1
  hand_started+=(write-control)
  kubectl apply -f - >/dev/null <<EOF || return 1
apiVersion: v1
kind: Pod
metadata:
  name: write-control
  namespace: $NAMESPACE
  labels: {app: probe}
spec:
  restartPolicy: Never
  securityContext:
    runAsNonRoot: true
    runAsUser: 65532
    runAsGroup: 65532
    seccompProfile: {type: RuntimeDefault}
  containers:
    - name: writer
      image: $PROBE_IMAGE
      imagePullPolicy: Never
      command: ["sh", "-c", "while :; do head -c 4096 /dev/zero >/dev/termination-log; sleep 1; done"]
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
      resources:
        requests: {cpu: 10m, memory: 8Mi}
        limits: {cpu: 100m, memory: 32Mi}
EOF
  kubectl -n "$NAMESPACE" wait pod/write-control --for=condition=Ready --timeout=120s >/dev/null || return 1
  for _ in $(seq 1 10); do
    facts=$(process_facts write-control) || return 1
    written=$(printf '%s\n' "$facts" | sed -n 's/^wrote //p')
    first="${first:-${written:-0}}"
    [ "${written:-0}" -le "$first" ] || break
    sleep "$CHECK_PAUSE"
  done
  stop_hand_started || return 1
  CONTROL_FACTS="$facts"
  plain=$(printf '%s\n' "$facts" | sed -n 's/^thread 1 2 \([1-9][0-9]*\)$/\1/p' | sort -u)
  [[ "$plain" =~ ^[0-9]+$ ]] || { echo "no count of the seccomp filters of the control pod: $facts" >&2; return 1; }
  while read -r who filters; do
    [ "$filters" = "$((plain + 1))" ] || { echo "$who carries $filters seccomp filters, want the $plain of a pod without a sandbox and one more" >&2; return 1; }
  done <<<"${carried%$'\n'}"
  if [ "${written:-0}" -le "$first" ]; then
    echo "the kernel counted no byte of a pod that keeps writing to a disk, so its count of the others proves nothing" >&2
    return 1
  fi
  echo "confined: the kernel counted no byte written to a disk by $count relays and clients, and $((written - first)) by a pod that writes"
}

# the measures of a process as the kernel holds them, whatever its log says.
# The files in /proc of a process that is not dumpable belong to root and those
# of any other to its own user, so the owner tells the flag from outside
hardened_facts() {
  local who="$1" facts="$2" word rest owner="" uid="" locked="" resident="" loose="" swap="" limit="" trace="" threads=0 caps=0
  local none=0000000000000000
  while read -r word rest; do
    case "$word" in
      owner) read -r owner uid <<<"$rest" ;;
      memory) read -r locked resident loose <<<"$rest" ;;
      swap) swap="$rest" ;;
      core-limit) limit="$rest" ;;
      # an empty value is a variable that is not set
      traceback) trace="${rest:-unset}" ;;
      thread)
        [[ "$rest" =~ ^1\ 2(\ |$) ]] || { echo "a thread of $who runs with NoNewPrivs, Seccomp and Seccomp_filters $rest, want 1 2 and a count" >&2; return 1; }
        threads=$((threads + 1))
        ;;
      caps)
        [ "$rest" = "$none $none $none $none $none" ] || {
          echo "a thread of $who holds a capability, the manifests drop all of them; inheritable, permitted, effective, bounding, ambient: $rest" >&2; return 1;
        }
        caps=$((caps + 1))
        ;;
    esac
  done <<<"$facts"
  if ! [[ "$owner $uid $locked $swap $resident $loose" =~ ^[0-9]+\ [0-9]+\ [0-9]+\ [0-9]+\ [1-9][0-9]*\ [0-9]+$ ]] || [ -z "$limit" ] || [ -z "$trace" ] ||
    [ "$threads" -eq 0 ] || [ "$caps" != "$threads" ]; then
    echo "the node says too little about the measures of $who: $facts" >&2
    return 1
  fi
  if [ "$locked" -eq 0 ]; then
    echo "the kernel holds no locked memory of $who" >&2
    return 1
  fi
  if [ "$loose" -ne 0 ]; then
    echo "$who has $resident kB in memory and $loose kB of it in regions without a lock, want none under lockall" >&2
    return 1
  fi
  # a page in swap is not resident, so the count above misses it
  if [ "$swap" -ne 0 ]; then
    echo "$who has $swap kB in swap, want none under lockall" >&2
    return 1
  fi
  [ "$uid" != 0 ] || { echo "$who runs as root, and nothing shows whether it can be dumped" >&2; return 1; }
  [ "$owner" = 0 ] || { echo "$who is dumpable: its files in /proc belong to $owner and not to root" >&2; return 1; }
  [ "$limit" = "0 0" ] || { echo "$who may write a core file: soft and hard limit $limit, want 0 0" >&2; return 1; }
  # every other value prints more stacks with their arguments, and crash ends
  # in a signal that dumps
  case "$trace" in
    unset|=|=none|=single) ;;
    *) echo "$who runs with GOTRACEBACK$trace, want it unset, none or single" >&2; return 1 ;;
  esac
}

# every relay and both clients carry the measures at the end of the run. The
# control pod of check_confined, which has none of them, has to read as
# dumpable and unlocked, or the reading is blind
check_hardened() {
  local who pod facts pattern="" count=0
  if ! [[ "${CONTROL_FACTS:-}" =~ (^|$'\n')owner\ ([1-9][0-9]*)\ ([0-9]+)($'\n'|$) ]] || [ "${BASH_REMATCH[2]}" != "${BASH_REMATCH[3]}" ] ||
    ! [[ "$CONTROL_FACTS" =~ (^|$'\n')memory\ 0\ [1-9][0-9]*\ [1-9] ]]; then
    echo "a pod without the measures does not read as dumpable and unlocked, so the reading proves nothing: ${CONTROL_FACTS:-no facts}" >&2
    return 1
  fi
  for who in $relay_list client-a client-b; do
    pod=$(current_pod "$who") || return 1
    facts=$(process_facts "$pod") || { echo "no facts about the process of $who" >&2; return 1; }
    hardened_facts "$who" "$facts" || return 1
    pattern=$(printf '%s\n' "$facts" | sed -n 's/^core-pattern //p')
    [ -n "$pattern" ] || { echo "the node of $who does not say where its kernel sends a core" >&2; return 1; }
    count=$((count + 1))
  done
  echo "hardened: $count processes with every resident page locked, nothing in swap, not dumpable, no core file, no new privileges, no capability"
  # the kernel does not apply the limit of a core file to a pipe
  case "$pattern" in
    '|'*) echo "core_pattern of the nodes is a program, ${pattern%% *}: only the flag checked above keeps a core from it" ;;
    *) echo "core_pattern of the nodes is a file, $pattern" ;;
  esac
}

# a checkpoint is the memory of a container written to the disk of its node,
# locked pages included. The kubelet takes them by default, so the gate has to
# stand in the configuration it runs with
check_no_checkpoints() {
  local node config
  [ -n "${JIMICHI_HEALTHY_NODES:-}" ] || { echo "no nodes to ask about checkpoints" >&2; return 1; }
  for node in $JIMICHI_HEALTHY_NODES; do
    config=$(kubectl get --raw "/api/v1/nodes/$node/proxy/configz") || { echo "the kubelet of $node does not show its configuration" >&2; return 1; }
    if ! printf '%s' "$config" | tr -d ' \t\r\n' | grep -E '"featureGates":\{[^{}]*"ContainerCheckpoint":false[,}]' >/dev/null; then
      echo "the kubelet of $node checkpoints containers: a cluster takes the gate of deploy/kind when it is created, make down and make up create it anew" >&2
      return 1
    fi
  done
  echo "checkpoints: off at the kubelet of every node"
}

# each relay sends a frame per tick on every circuit, so with cells every
# 200 ms and a tick every 190 ms one tick in twenty finds no cell and sends
# padding: a relay that carried 100 cells between two passes padded. Two
# clients with chains of three that end at the mailbox make at least three such
# relays. The counter adds up both directions of a circuit, so this shows the
# clock on and not which direction has one: that a relay keeps a clock in every
# direction it sends is TestPacedChainKeepsTheClockBothWays in relay
check_paced() {
  local before="$1" after="$2" relay key value moved padded count=0 mailbox=""
  local -A grew
  for relay in $relay_list; do
    for key in forwarded delivered padding; do
      value=$(counter "$after" "$relay" "$key")
      if [ -z "$value" ] || [ -z "$(counter "$before" "$relay" "$key")" ]; then
        echo "$relay shows no $key counter" >&2
        return 1
      fi
      grew[$key]=$((value - $(counter "$before" "$relay" "$key")))
    done
    moved=$((grew[forwarded] + grew[delivered]))
    padded=${grew[padding]}
    [ "$moved" -ge 100 ] || continue
    if [ "$padded" -le 0 ]; then
      echo "$relay carried $moved cells and sent no padding: its circuits have no clock" >&2
      return 1
    fi
    count=$((count + 1))
    [ "$relay" != "$MAILBOX_RELAY" ] || mailbox=yes
  done
  if [ "$count" -lt 3 ] || [ -z "$mailbox" ]; then
    echo "$count relays carried 100 cells, want three with $MAILBOX_RELAY among them: nothing shows their clocks" >&2
    return 1
  fi
  echo "paced: each of the $count relays on the chains sent padding"
}

# the info port is open to the namespace: it answers its four documented paths
# and gives 404 for the paths of the admin ports and of the usual debug
# handlers. A path not asked here would pass, so TestInfoMuxServesItsPathsAlone
# in cmd/relay holds the list of routes. GET on a path that only takes another
# method would be 405
check_info_ports() {
  local relay pod port log path want code
  port=$((CHECK_PORT_BASE + 3))
  for relay in $relay_list; do
    pod=$(current_pod "$relay") || return 1
    log=$(mktemp)
    kubectl_exec -n "$NAMESPACE" port-forward --address 127.0.0.1 "pod/$pod" "$port:9100" >"$log" 2>&1 &
    forwards+=("$!")
    wait_forward "$!" "$log" "$port" || return 1
    rm -f "$log"
    for path in /healthz /descriptor /descriptors /descriptors/peer \
      / /stats /csr /cert /roster /card /contact /status /metrics /debug/vars /debug/pprof/; do
      case "$path" in
        /healthz|/descriptor*) want=200 ;;
        *) want=404 ;;
      esac
      code=$(curl -q --noproxy '*' -sS --max-time 10 -w '\n%{http_code}' "http://127.0.0.1:$port$path" | tail -n 1) || true
      if [ "$code" != "$want" ]; then
        echo "the info port of $relay answers ${code:-nothing} to GET $path, want $want" >&2
        return 1
      fi
    done
    stop_forwards
  done
  echo "info ports: the documented paths answer, the admin and debug paths asked give 404"
}

# the card goes to curl on standard input, not on its command line
put_card() {
  printf '%s' "$2" | curl -q --noproxy '*' -sS --max-time 10 -w '\n%{http_code}' -X PUT --data-binary @- "http://127.0.0.1:$1/contact" | tail -n 1
}

# a client that pinned its contact takes no other card: a card of a key nobody
# holds and then the real card of client-a are both refused with 409, and
# client-b logs the refusal and stays stopped without a restart; $jimichi is
# the binary that makes the card
refuse_other_cards() {
  local foreign pod_a pod_b restarts_b log port_a port_b card_a code refused=""
  foreign=$("$jimichi" keygen-card -suite "$SUITE" -mailbox "$(relay_addr "$MAILBOX_RELAY")") || return 1
  pod_a=$(current_pod client-a) || return 1
  pod_b=$(current_pod client-b) || return 1
  restarts_b=$(restarts_of "$pod_b")
  port_a=$((CHECK_PORT_BASE + 1))
  port_b=$((CHECK_PORT_BASE + 2))
  log=$(mktemp)
  kubectl_exec -n "$NAMESPACE" port-forward --address 127.0.0.1 "pod/$pod_a" "$port_a:9201" >"$log" 2>&1 &
  forwards+=("$!")
  wait_forward "$!" "$log" "$port_a" || return 1
  kubectl_exec -n "$NAMESPACE" port-forward --address 127.0.0.1 "pod/$pod_b" "$port_b:9201" >"$log.b" 2>&1 &
  forwards+=("$!")
  wait_forward "$!" "$log.b" "$port_b" || return 1
  rm -f "$log" "$log.b"
  card_a=$(curl -q --noproxy '*' -fsS --max-time 10 "http://127.0.0.1:$port_a/card") || return 1

  code=$(put_card "$port_b" "$foreign")
  if [ "$code" != 409 ]; then
    echo "client-b answered $code to the card of a key nobody holds, want 409" >&2
    return 1
  fi
  for _ in $(seq 1 10); do
    if logged_since_start client-b "contact card changed, refusing: pinned card_hash="; then
      refused=yes
      break
    fi
    sleep "$CHECK_PAUSE"
  done
  [ -n "$refused" ] || { echo "client-b did not log the refusal" >&2; return 1; }
  code=$(put_card "$port_b" "$card_a")
  if [ "$code" != 409 ]; then
    echo "the stopped client-b answered $code to the card it had pinned, want 409" >&2
    return 1
  fi
  if [ "$(current_pod client-b)" != "$pod_b" ] || [ "$(restarts_of "$pod_b")" != "$restarts_b" ]; then
    echo "client-b restarted after the refusal; it must stay stopped until the operator restarts it" >&2
    return 1
  fi
  stop_forwards
  echo "refusal: client-b answered 409 to another card and to the card it had pinned, and stays stopped"
}

# a network profile of the cluster: every step is a no-op without NET_PROFILE
# or under lan, so e2e.sh runs as before
net_on() { [ -n "${NET_PROFILE:-}" ] && [ "$NET_PROFILE" != lan ]; }

net_netem() { bash "$(dirname "${BASH_SOURCE[0]}")/netem.sh" kind "$@"; }

net_rule() { net_on || return 0; net_netem rule; }

# a new pod gets a new veth without netem, so every rollout is followed by an
# apply; the last apply time on the node clock is kept in NET_APPLIED_AT
net_apply() {
  local out
  net_on || return 0
  out=$(net_netem apply) || return 1
  printf '%s\n' "$out"
  NET_APPLIED_AT=$(printf '%s\n' "$out" | sed -n 's/^applied_at=//p' | tail -1)
  [ -n "$NET_APPLIED_AT" ] || { echo "netem apply printed no time" >&2; return 1; }
}

net_check() { net_on || return 0; net_netem check; }

net_counts() { net_on || return 0; net_netem counts; }

net_show() { net_on || return 0; net_netem show; }

# a Go duration such as 1.5s, 850.5ms, 812µs or 1m2s in seconds; fails on
# anything else
go_seconds() {
  LC_ALL=C awk -v d="$1" 'BEGIN {
    if (d !~ /^([0-9]+(\.[0-9]+)?(h|m|s|ms|us|\302\265s|ns))+$/) exit 1
    s = 0
    while (d != "") {
      match(d, /^[0-9]+(\.[0-9]+)?/)
      v = substr(d, 1, RLENGTH) + 0
      d = substr(d, RLENGTH + 1)
      if (d ~ /^ms/) { s += v / 1e3; d = substr(d, 3) }
      else if (d ~ /^us/) { s += v / 1e6; d = substr(d, 3) }
      else if (d ~ /^\302\265s/) { s += v / 1e6; d = substr(d, 4) }
      else if (d ~ /^ns/) { s += v / 1e9; d = substr(d, 3) }
      else if (d ~ /^h/) { s += v * 3600; d = substr(d, 2) }
      else if (d ~ /^m/) { s += v * 60; d = substr(d, 2) }
      else { s += v; d = substr(d, 2) }
    }
    printf "%.9f\n", s
  }'
}

# reads kubectl logs --timestamps and succeeds on a round trip that started
# after $1, a unix time of the node clock: the time of its line less the
# round trip it reports. A trip begun before netem stood on every veth would
# prove nothing about the profile
round_trip_since() {
  local applied="$1" stamp rest took at took_s
  while read -r stamp rest; do
    case "$rest" in *"e2e round trip in "*) ;; *) continue ;; esac
    took=${rest##*e2e round trip in }
    took=${took%%[[:space:]]*}
    took_s=$(go_seconds "$took") || continue
    at=$(date -u -d "$stamp" +%s.%N 2>/dev/null) || continue
    if awk -v at="$at" -v took="$took_s" -v applied="$applied" 'BEGIN { exit !(at - took >= applied) }'; then
      printf '%s %s\n' "$stamp" "$rest"
      return 0
    fi
  done
  return 1
}

# the packets netem delayed grew for the mailbox relay and both clients
net_grown() {
  local before="$1" after="$2" who b a
  for who in "$MAILBOX_RELAY" client-a client-b; do
    b=$(printf '%s\n' "$before" | awk -v w="$who" '$1 == "counts" && index($2, w "-") == 1 { print $3; exit }')
    a=$(printf '%s\n' "$after" | awk -v w="$who" '$1 == "counts" && index($2, w "-") == 1 { print $3; exit }')
    if [ -z "$a" ] || [ "${a:-0}" -le "${b:-0}" ]; then
      echo "netem delayed no packet of $who during the round trip: ${b:-none} then ${a:-none}" >&2
      return 1
    fi
  done
}
