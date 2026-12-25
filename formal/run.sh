#!/usr/bin/env bash
# runs every model with all protections and once more without each of them;
# usage: run.sh [model...], JOBS sets how many runs go at once, RUN_TIMEOUT
# the limit of one run; each line ends with the seconds the run took
set -euo pipefail
cd "$(dirname "$0")"

# model, protections or assumptions taken out (several joined by commas),
# results of the queries in the order of the file: T true, F false (a trace),
# N not proved, and a trace distinguishes the two sides
cases='
setup -                           TTTFF
setup with_cache                  TTFFF
setup with_cache_kept_with_key    TTFFF
setup with_identity_in_transcript TFTFF
setup with_key_release            FTTFF
kk    -                           TTTTTTFF
kk    with_es                     FFTFTTFF
kk    with_ss                     TTTTTFFF
kk    with_ee                     FTTTTTFF
kk    with_se                     FTFFFTFF
kk    with_cards_in_prologue      TFFTTFFF
kk    with_confirmation           FTTTFTFF
kk    with_directions             TTTFTTFF
kk    with_ratchet                FTFFFTFF
kk    with_ring                   TTTTTFFF
renew -                           TTTTTF
renew with_es                     FFTTFF
renew with_ss                     TTTFTF
renew with_ee                     FTTTTF
renew with_se                     FTFTFF
renew with_cards_in_prologue      TFFFTF
renew with_session_in_prologue    TFFFTF
renew with_attempt_in_prologue    TFFFTF
renew with_switch_on_record       FTTTTF
renew with_directions             TTTTFF
reader -                          TF
reader with_ee                    FF
deny  -                           T
deny  with_unsigned               N
deny  with_receiver_key           N
kkhfs -                           TTTTFF
kkhfs with_dh                     FFTTFF
kkhfs with_kem                    TTTTFF
kkhfs with_dh,with_kem            FFFFFF
kkhfs with_dh,with_ekem1          FFFFFF
kkhfs with_es                     FTTTFF
kkhfs with_ss                     TFTTFF
kkhfs with_se                     FTTTFF
kkhfs with_ee                     TTTTFF
kkhfs with_ekem1                  TTTTFF
kkhfs with_kem,with_ee            FTFFFF
kkhfs with_cards_in_prologue      TFTTFF
kkhfs with_confirmation           FTTTFF
tree  -                           TTFF
tree  with_erasure                FFFF
tree  with_two_children           FFFF
'

run_case() {
	local model=$1 flags=$2 want=$3 dir out got flag files start
	local -a libs args
	start=$SECONDS
	dir=$(mktemp -d)
	trap 'rm -rf "$dir"' RETURN
	cp ./*.pv ./*.pvl "$dir"
	case $model in
	kk | renew | reader | deny) libs=(primitives kk) ;;
	*) libs=(primitives) ;;
	esac
	files=("$dir/$model.pv")
	for lib in "${libs[@]}"; do files+=("$dir/$lib.pvl") args+=(-lib "$lib"); done
	if [ "$flags" != - ]; then
		for flag in ${flags//,/ }; do
			if [ "$(grep -l "^letfun $flag = true\.$" "${files[@]}" | wc -l)" != 1 ]; then
				echo "FAIL $model $flags: no single definition of $flag"
				return 1
			fi
			sed -i "s/^letfun $flag = true\.$/letfun $flag = false./" "${files[@]}"
		done
	fi
	out=$(cd "$dir" && timeout "${RUN_TIMEOUT:-60m}" proverif "${args[@]}" "$model.pv" 2>&1) || {
		[ $? != 124 ] || { echo "FAIL $model $flags: no result in ${RUN_TIMEOUT:-60m}"; return 1; }
	}
	got=$(printf '%s\n' "$out" | sed -n \
		-e 's/^RESULT .* is true\.$/T/p' \
		-e 's/^RESULT .* is false\.$/F/p' \
		-e 's/^RESULT .* cannot be proved\.$/?/p' | tr -d '\n')
	if [ "${#got}" = "${#want}" ] && matches "$want" "$got" &&
		{ [[ $want != *N* ]] || grep -q '^A trace has been found\.$' <<<"$out"; }; then
		printf 'ok   %-6s %-28s %-8s %ss\n' "$model" "$flags" "$got" "$((SECONDS - start))"
		return 0
	fi
	printf 'FAIL %-6s %-28s want %s got %s %ss\n' "$model" "$flags" "$want" "$got" "$((SECONDS - start))"
	printf '%s\n' "$out" | grep -E '^(RESULT|Error)|rror:' | sed 's/^/     /'
	return 1
}

matches() {
	local want=$1 got=$2 i w g
	for ((i = 0; i < ${#want}; i++)); do
		w=${want:i:1} g=${got:i:1}
		case $w in
		N) [ "$g" != T ] || return 1 ;;
		*) [ "$g" = "$w" ] || return 1 ;;
		esac
	done
}

export -f run_case matches
selected=$(printf '%s\n' "$cases" | awk -v only="$*" '
	NF == 3 { if (only == "") { print; next } n = split(only, m, " "); for (i = 1; i <= n; i++) if ($1 == m[i]) print }')
[ -n "$selected" ] || { echo "no such model: $*"; exit 2; }
printf '%s\n' "$selected" | xargs -P "${JOBS:-$(nproc)}" -L 1 bash -c 'run_case "$@"' _ || {
	echo "some runs did not give the results above"
	exit 1
}
echo "all runs gave the expected results"
