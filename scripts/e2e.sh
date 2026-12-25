#!/usr/bin/env bash
# deploy the testbed into the current cluster and pass only if client-a and
# client-b, introduced to each other, hold a conversation through the mailbox
# of relay-5 with a put in nearly every request, the mailbox is never an entry,
# a client holding a foreign anchor refuses to build a chain, each client
# asked one relay alone for descriptors, a client that pinned its contact
# refuses another card and stays stopped until it is introduced again, no
# relay wrote a byte to a disk all the while and no client since its last
# introduction, the kernel holds every process to its measures, no kubelet
# checkpoints a container, relays on a chain send padding, the info ports serve
# their documented paths and no admin or debug path, and no other pod reaches a
# cell port
set -euo pipefail

. "$(dirname "$0")/lib.sh"
. "$(dirname "$0")/checks.sh"
. "$(dirname "$0")/deploy.sh"

SUITE="${SUITE:-c25519}"
CLUSTER="${CLUSTER:-jimichi}"
REQUIRE_ISOLATION="${REQUIRE_ISOLATION:-${CI:-false}}"
PROBE_IMAGE="busybox:1.37.0"
# the linux/amd64 manifest, not the multi-platform index: kind load cannot import
# an index whose other platforms were never pulled
PROBE_DIGEST="sha256:66a6306db78bf2dbf3487f293aa8d6990d8e506fdffab9cc43fe422becf886e4"

# with a trap of its own a signal waits for the command in the foreground, so
# a pod still being created exists by the time it is deleted; a second signal
# does not cut the cleanup short
trap 'trap "" HUP INT TERM; stop_forwards; stop_hand_started || true' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
net_rule || exit 1
# asked before the barrier deletes anything: a cluster that fails here keeps
# the testbed it runs
deployment_context || exit 1
check_no_checkpoints || exit 1
deployment_barrier
lift_memlock || exit 1
kubectl create namespace "$NAMESPACE" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
docker image inspect --format '{{.RepoTags}} {{.Id}}' jimichi/relay:dev jimichi/client:dev
kind load docker-image jimichi/relay:dev jimichi/client:dev --name "$CLUSTER" >/dev/null
kubectl -n "$NAMESPACE" create configmap jimichi-config --from-literal=suite="$SUITE" --from-literal=link_kem="$LINK_KEM" \
  --dry-run=client -o yaml | kubectl apply -f - >/dev/null
install_seccomp || exit 1
kubectl apply -f deploy/base/relay.yaml -f deploy/base/network.yaml
relay_list=$(relays)
relay_count=$(printf '%s\n' "$relay_list" | awk 'END { print NR }')
for relay in $relay_list; do
  kubectl -n "$NAMESPACE" rollout status "deployment/$relay" --timeout=180s
done
assert_suite_pods relay 5
writes_0=$(disk_writes $relay_list) || exit 1
net_apply || exit 1
if ! bash scripts/enroll.sh; then
  echo "enrollment failed" >&2
  kubectl -n "$NAMESPACE" get pods -o wide >&2 || true
  kubectl -n "$NAMESPACE" logs -l app=relay --prefix --tail=20 >&2 || true
  exit 1
fi
assert_suite_anchor
# enroll.sh restarts the clients it finds, and a restarted pod has a new veth
net_apply || exit 1

# a round trip of client-a since the start of its container, and under a
# network profile only one that began after the last apply
round_trip_counted() {
  local pod
  if ! net_on; then
    logged_since_start client-a "e2e round trip in "
    return
  fi
  pod=$(current_pod client-a) || return 1
  kubectl -n "$NAMESPACE" logs "pod/$pod" -c client --timestamps 2>/dev/null | round_trip_since "$NET_APPLIED_AT" >/dev/null
}

# the conversation of client-a: a round trip through the mailbox within two
# minutes; the first under a profile also shows netem delayed the packets of
# the mailbox relay and of both clients
NET_COUNTED=""
await_round_trip() {
  local before="" after
  if net_on; then
    net_check || return 1
    before=$(net_counts) || return 1
  fi
  for _ in $(seq 1 40); do
    if round_trip_counted; then
      kubectl -n "$NAMESPACE" logs deployment/client-a --tail=3
      if net_on && [ -z "$NET_COUNTED" ]; then
        after=$(net_counts) || return 1
        net_grown "$before" "$after" || return 1
        NET_COUNTED=yes
        echo "netem: a round trip began after $NET_PROFILE stood on every pod, and netem delayed its packets"
      fi
      return 0
    fi
    sleep 3
  done
  echo "no round trip between the clients" >&2
  kubectl -n "$NAMESPACE" get pods -o wide >&2 || true
  for client in client-a client-b; do
    kubectl -n "$NAMESPACE" logs "deployment/$client" --tail=30 >&2 || true
  done
  return 1
}

# a relay fetches the descriptor of each roster peer once and again from half
# of its life until the peer serves a later one, long after a fresh
# enrollment. Two passes in a row that show every relay with all its
# peers and the same counts of descriptor requests mean those fetches are over:
# a single pass could be read while the last relay is still asking. From here
# the requests a relay answers for its own descriptor stay as they are unless a
# client asks it
all_peers=""
for relay in $relay_list; do all_peers="$all_peers $((relay_count - 1))"; done
all_peers="${all_peers# }"
settled=""
asked=""
for _ in $(seq 1 30); do
  stats=$(bash scripts/stats.sh 2>/dev/null || true)
  seen=""
  if [ "$(column "$stats" peers || true)" = "$all_peers" ]; then
    seen=$(column "$stats" descriptor_requests || true)
  fi
  if [ -n "$seen" ] && [ "$seen" = "$asked" ]; then
    settled=yes
    break
  fi
  asked="$seen"
  sleep 2
done
if [ -z "$settled" ]; then
  echo "the relays did not settle with the descriptors of their $((relay_count - 1)) roster peers" >&2
  bash scripts/stats.sh >&2 || true
  kubectl -n "$NAMESPACE" logs -l app=relay --prefix --tail=20 >&2 || true
  exit 1
fi
stats_0="$stats"
mirror_0=$(column "$stats" mirror_requests)
# the consistency check: relays read each other's mirrors over
# /descriptors/peer, counted apart in peer_mirror_requests, and refuse a peer
# only on a proof of inconsistency, which honest relays never give
cross_0=$(column "$stats" peer_mirror_requests) || { echo "the relays show no peer_mirror_requests counter" >&2; exit 1; }
check_none_refused "$stats" "before the clients started" || exit 1

jimichi="bin/jimichi$(go env GOEXE)"
kubectl apply -f deploy/base/client.yaml
for client in client-a client-b; do
  kubectl -n "$NAMESPACE" rollout status "deployment/$client" --timeout=180s
done
assert_suite_pods client 2
net_apply || exit 1
if ! JIMICHI="$jimichi" RESTART=no bash scripts/introduce.sh; then
  echo "the clients were not introduced" >&2
  for client in client-a client-b; do
    kubectl -n "$NAMESPACE" logs "deployment/$client" --tail=30 >&2 || true
  done
  exit 1
fi
net_apply || exit 1
await_round_trip || exit 1
for relay in $relay_list; do
  pod=$(current_pod "$relay") && kubectl -n "$NAMESPACE" logs "pod/$pod" --tail=1 || true
done

stats=$(stats_pass) || { echo "no counters from the relays after the round trip" >&2; exit 1; }
mirror_1=$(column "$stats" mirror_requests)
starts_1=$(client_starts)
# a rebuild goes through the same entry, so it asks no other relay
entries=$(entries_of "client-a and client-b" "$mirror_0" "$mirror_1" "$starts_1")
check_mailboxes "$stats" || exit 1
check_mailbox_not_entry "$stats_0" "$stats" || exit 1
echo "mailbox: $MAILBOX_RELAY keeps the queues, the clients asked $entries for the descriptors"
put_share || exit 1

# the same relays, verified against the anchor of a CA that certified none of them
foreign=$("bin/jimichi$(go env GOEXE)" keygen-ca -suite "$SUITE")
nodes=""
for relay in $relay_list; do nodes="$nodes,$(relay_addr "$relay")"; done
nodes="${nodes#,}"
mailbox=$(relay_addr "$MAILBOX_RELAY")
# the pod runs under the same restrictions as client-a, so its refusal is the
# one a real client gives; the overrides replace the whole container
overrides=$(cat <<JSON
{
  "apiVersion": "v1",
  "spec": {
    "securityContext": {"runAsNonRoot": true, "runAsUser": 65532, "runAsGroup": 65532, "seccompProfile": {"type": "Localhost", "localhostProfile": "jimichi/client.json"}},
    "dnsConfig": {"options": [{"name": "ndots", "value": "1"}]},
    "containers": [{
      "name": "badca",
      "image": "jimichi/client:dev",
      "imagePullPolicy": "Never",
      "args": ["-nodes", "$nodes", "-suite", "$SUITE", "-link-kem", "$LINK_KEM", "-keymem", "all,lockall", "-ca", "$foreign", "-sandbox", "strict", "-peer", "-mailbox", "$mailbox"],
      "securityContext": {"allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true, "capabilities": {"drop": ["ALL"]}}
    }]
  }
}
JSON
)
hand_started+=(badca)
kubectl -n "$NAMESPACE" run badca --image=jimichi/client:dev --restart=Never --overrides="$overrides" >/dev/null
if ! kubectl -n "$NAMESPACE" wait pod/badca --for=jsonpath='{.status.phase}'=Failed --timeout=120s >/dev/null; then
  echo "a client with a foreign anchor did not fail" >&2
  kubectl -n "$NAMESPACE" logs pod/badca >&2 || true
  exit 1
fi
refusal=$(kubectl -n "$NAMESPACE" logs pod/badca | grep "refusing to build the circuit" | grep "certificate from an unknown CA" || true)
if [ -z "$refusal" ]; then
  echo "a client with a foreign anchor failed without refusing the chain for its unknown CA" >&2
  kubectl -n "$NAMESPACE" logs pod/badca >&2 || true
  exit 1
fi
stop_hand_started || exit 1
echo "foreign anchor: $refusal"

# the refused client ran once and asked one relay as well, and no relay
# answered a request for its own descriptor since the counts taken before the
# clients: a client asks no node for a descriptor of that node alone
stats=$(stats_pass) || { echo "no counters from the relays after the clients" >&2; exit 1; }
mirror_2=$(column "$stats" mirror_requests)
starts_2=$(client_starts)
entry_refused=$(entries_of "the refused client, with the clients restarting $((starts_2 - starts_1)) time(s)," "$mirror_1" "$mirror_2" "$((1 + starts_2 - starts_1))")
asked_after=$(column "$stats" descriptor_requests)
if [ "$asked_after" != "$asked" ]; then
  echo "a relay answered a request for its own descriptor after the relays had settled: a client asked a node other than through the descriptors of its entry" >&2
  echo "descriptor requests per relay before the clients: $asked" >&2
  echo "descriptor requests per relay after the clients:  $asked_after" >&2
  printf '%s\n' "$stats" >&2
  exit 1
fi
echo "entry only: the clients asked $entries for the descriptors, the refused client $entry_refused, and no relay was asked for its own descriptor"
# a pass runs once a minute at each relay, so the growth is waited for up to
# a period and a half
for _ in $(seq 1 9); do
  cross_2=$(column "$stats" peer_mirror_requests)
  if check_every_relay_crossed "$cross_0" "$cross_2" 2>/dev/null; then break; fi
  sleep 10
  stats=$(stats_pass) || { echo "no counters from the relays while waiting for the consistency check" >&2; exit 1; }
done
check_every_relay_crossed "$cross_0" "$cross_2" || exit 1
check_none_refused "$stats" "while the clients ran" || exit 1
echo "consistency: every relay cross-read its peers, none refused"
check_paced "$stats_0" "$stats" || exit 1

# only a new introduction, which restarts both clients, brings the
# conversation back after the refusal
refuse_other_cards || exit 1
JIMICHI="$jimichi" bash scripts/introduce.sh || exit 1
writes_1=$(disk_writes client-a client-b) || exit 1
net_apply || exit 1
await_round_trip || exit 1

check_confined "$writes_0"$'\n'"$writes_1" || exit 1
check_hardened || exit 1
# after the last reading of the counters, which its requests change
check_info_ports || exit 1

# a hardened pod that is neither a client nor a relay must not reach any cell
# port; reaching every info port shows that a refusal comes from the policy and
# not from a probe that cannot reach the relays at all
isolation() {
  local script="" code="" relay host
  load_probe_image
  for relay in $relay_list; do
    host="$relay.$NAMESPACE.svc.cluster.local"
    script="$script nc -z -w 3 $host 9100 || exit 2;"
    script="$script if nc -z -w 3 $host 9000; then exit 1; fi;"
  done
  hand_started+=(isolation-probe)
  kubectl apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: isolation-probe
  namespace: $NAMESPACE
  labels: {app: probe}
spec:
  restartPolicy: Never
  dnsConfig: {options: [{name: ndots, value: "1"}]}
  securityContext:
    runAsNonRoot: true
    runAsUser: 65532
    runAsGroup: 65532
    seccompProfile: {type: RuntimeDefault}
  containers:
    - name: probe
      image: $PROBE_IMAGE
      imagePullPolicy: Never
      command: ["sh", "-c", "$script"]
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
      resources:
        requests: {cpu: 10m, memory: 8Mi}
        limits: {cpu: 100m, memory: 32Mi}
EOF
  for _ in $(seq 1 60); do
    code=$(kubectl -n "$NAMESPACE" get pod isolation-probe \
      -o jsonpath='{.status.containerStatuses[0].state.terminated.exitCode}' 2>/dev/null || true)
    [ -n "$code" ] && break
    sleep 2
  done
  stop_hand_started || return 1
  case "$code" in
    0) echo "isolation: the cell ports of $relay_count relays closed to other pods, info ports open"; return 0 ;;
    1) echo "isolation: NOT ENFORCED, a pod that is neither a client nor a relay reached a cell port; the network plugin of this cluster ignores the policy (kindnet needs nftables queue support in the kernel, which WSL2 lacks)" >&2 ;;
    2) echo "isolation: the probe reached no info port, so it proves nothing" >&2 ;;
    *) echo "isolation: the probe did not finish" >&2 ;;
  esac
  # CI runs on a kernel that enforces the policy, so there a failed probe fails
  # the run; a development host may lack the support and only gets the warning
  [ "$REQUIRE_ISOLATION" = "true" ] && return 1
  echo "isolation: not required here (REQUIRE_ISOLATION=$REQUIRE_ISOLATION), continuing" >&2
  return 0
}

isolation
net_show
