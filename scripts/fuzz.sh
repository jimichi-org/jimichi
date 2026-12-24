#!/usr/bin/env bash
# every fuzz target of this platform in turn, FUZZTIME each with FUZZWORKERS
# processes; the arguments, when given, are the names of the only targets to
# run. FUZZ_PART=2/3 takes the second of three parts: a target keeps its part
# when others are added. A failing input stays in testdata/fuzz of its package.
# With FUZZ_QUIET set the log names the failed target and the kind of failure,
# not the input: the logs of CI are public, and an input that breaks a node is
# not to be published before its fix
set -euo pipefail

FUZZTIME="${FUZZTIME:-30s}"
FUZZWORKERS="${FUZZWORKERS:-3}"
FUZZ_QUIET="${FUZZ_QUIET:-}"
FUZZ_PART="${FUZZ_PART:-1/1}"
if ! [[ "$FUZZ_PART" =~ ^([1-9][0-9]?)/([1-9][0-9]?)$ ]] || ((BASH_REMATCH[1] > BASH_REMATCH[2])); then
  echo "fuzz.sh: FUZZ_PART is $FUZZ_PART, not like 2/3" >&2
  exit 2
fi
part=${BASH_REMATCH[1]} parts=${BASH_REMATCH[2]}

cd "$(dirname "$0")/.."

# "package target" lines, from the test files the build takes here. Any function
# named Fuzz... counts, whatever its parameter is called: go vet, which go test
# runs, fails one of another signature, so none is left out in silence
targets() {
  go list -f '{{$p := .}}{{range .TestGoFiles}}{{$p.ImportPath}} {{$p.Dir}}/{{.}}{{"\n"}}{{end}}{{range .XTestGoFiles}}{{$p.ImportPath}} {{$p.Dir}}/{{.}}{{"\n"}}{{end}}' ./... |
    tr '\\' '/' |
    while read -r pkg file; do
      [ -n "$file" ] || continue
      sed -n "s|^func \(Fuzz[A-Za-z0-9_]*\)(.*|$pkg \1|p" "$file"
    done
}

in_part() {
  local sum
  sum=$(printf '%s' "$1" | cksum)
  ((${sum%% *} % parts == part - 1))
}

# fixed words only, nothing of the log itself. Buffers that an input leaks end
# in a refused lock too, so one kind does not hide the other
kinds() {
  local out=()
  if grep -Eq '^FAIL.*\[(build|setup) failed\]' "$log"; then out+=('build'); fi
  if grep -q 'check RLIMIT_MEMLOCK' "$log"; then out+=('memory lock refused'); fi
  if grep -q 'Failing input written to' "$log"; then out+=('input found'); fi
  if grep -q 'failure while testing seed corpus entry' "$log"; then out+=('seed or kept input'); fi
  if [ "${#out[@]}" -eq 0 ]; then out=('other'); fi
  printf '%s, ' "${out[@]}" | sed 's/, $//'
}

list=$(targets)
for name in "$@"; do
  if ! grep -q " $name\$" <<<"$list"; then
    echo "fuzz.sh: no such target: $name" >&2
    exit 2
  fi
done
log=$(mktemp)
trap 'rm -f "$log"' EXIT
ran=0
failed=()
while read -r pkg target; do
  if [ $# -gt 0 ] && [[ " $* " != *" $target "* ]]; then continue; fi
  if ! in_part "$pkg $target"; then continue; fi
  ran=$((ran + 1))
  # minimizing an input that only adds coverage may take a minute by default,
  # longer than a short run has
  if go test "$pkg" -run '^$' -fuzz "^$target\$" -fuzztime "$FUZZTIME" -fuzzminimizetime 200x -parallel "$FUZZWORKERS" >"$log" 2>&1 </dev/null; then
    printf '%s %s: %s\n' "${pkg##*/jimichi/}" "$target" "$(grep '^fuzz: elapsed' "$log" | tail -n 1 | sed 's/^fuzz: elapsed: [^,]*, //')"
    continue
  fi
  failed+=("${pkg##*/jimichi/} $target")
  printf '%s %s: FAILED (%s)\n' "${pkg##*/jimichi/}" "$target" "$(kinds)"
  [ -n "$FUZZ_QUIET" ] || cat "$log"
done <<<"$list"

if [ "$ran" -eq 0 ]; then
  echo 'fuzz.sh: no targets found' >&2
  exit 2
fi
if [ "${#failed[@]}" -gt 0 ]; then
  printf 'fuzz.sh: %d of %d targets failed\n' "${#failed[@]}" "$ran" >&2
  exit 1
fi
printf '%d targets passed\n' "$ran"
