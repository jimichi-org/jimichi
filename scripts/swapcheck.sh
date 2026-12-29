#!/usr/bin/env bash
# whether -keymem lockall keeps a relay out of swap: the same binary runs twice
# in a cgroup of 90 MB, where a ballast beside it pushes out every page that is
# not held. Exit 1 when the relay under lockall has a page in swap, 2 when the
# run shows nothing: the relay without lockall has no page there, or the
# ballast did not fit
set -euo pipefail

IMAGE="busybox@sha256:66a6306db78bf2dbf3487f293aa8d6990d8e506fdffab9cc43fe422becf886e4"
MEMORY="${MEMORY:-90m}"
# memory and swap together, as docker counts them
TOTAL="${TOTAL:-602m}"
BALLAST="${BALLAST:-256m}"

mkdir -p bin
CGO_ENABLED=0 GOOS=linux GOEXPERIMENT=runtimesecret go build -trimpath -o bin/swapcheck-relay ./cmd/relay

# sets swap to the KiB of the relay in swap after the ballast, and ballast to
# its exit code; tail holds its input, one line without an end, in memory
swapped() {
  local out
  out=$(MSYS_NO_PATHCONV=1 docker run --rm --network none --user 65532:65532 --cap-drop ALL --read-only \
    --memory "$MEMORY" --memory-swap "$TOTAL" --ulimit memlock=-1:-1 -v "$(pwd)/bin/swapcheck-relay:/relay:ro" "$IMAGE" sh -ec '
    /relay -auth=false -listen 127.0.0.1:9000 -info 127.0.0.1:9100 -keymem "$1" >&2 &
    pid=$!
    n=0
    until wget -q -O /dev/null http://127.0.0.1:9100/healthz 2>/dev/null; do
      n=$((n + 1))
      kill -0 "$pid"
      [ "$n" -lt 100 ]
      sleep 0.1
    done
    code=0
    head -c "$2" /dev/zero | tail >/dev/null || code=$?
    kill -0 "$pid"
    sed -n "s/^VmSwap:[[:space:]]*\([0-9][0-9]*\) kB$/VmSwap=\1 ballast=$code/p" "/proc/$pid/status"' sh "$1" "$BALLAST") || return 1
  [[ "$out" =~ ^VmSwap=([0-9]+)\ ballast=([0-9]+)$ ]] || { echo "swapcheck: no VmSwap of the relay under -keymem $1: $out" >&2; return 1; }
  swap="${BASH_REMATCH[1]}" ballast="${BASH_REMATCH[2]}"
  echo "swapcheck: -keymem $1, VmSwap $swap kB"
}

swapped all || exit 1
if [ "$swap" -eq 0 ] || [ "$ballast" -ne 0 ]; then
  echo "swapcheck: not valid: nothing of the relay without lockall was swapped, or the ballast did not fit; does the host have swap (swapon --show)?" >&2
  exit 2
fi
swapped all,lockall || exit 1
if [ "$swap" -ne 0 ]; then
  echo "swapcheck: lockall let the relay into swap" >&2
  exit 1
fi
if [ "$ballast" -ne 0 ]; then
  echo "swapcheck: not valid: the ballast beside the relay under lockall did not fit" >&2
  exit 2
fi
