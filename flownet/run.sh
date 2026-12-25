#!/usr/bin/env bash
# the learned correlator in its container, without a network and with work/shared
# as the only directory of the host it sees; usage:
#   run.sh test                       known answers
#   run.sh train|freeze|score <work>  a step over a work directory of lab -set flow
# JOBS sets how many models are trained at once, by default as many as the
# threads of the plan leave room for. Exit 2: refused before anything ran
set -euo pipefail
export MSYS_NO_PATHCONV=1

refuse() {
	echo "flownet: $1" >&2
	exit 2
}

usage() { refuse "usage: run.sh test, or run.sh train|freeze|score <work directory>"; }

here=$(cd "$(dirname "$0")" && pwd)
step=${1:-}
args=()
case $step in
test)
	[ $# = 1 ] || usage
	command=(test_known.py)
	;;
train | freeze | score)
	[ $# = 2 ] || usage
	work=$2
	shared=$work/shared
	for dir in "$work" "$shared"; do
		[ ! -L "$dir" ] || refuse "$dir is a symbolic link"
		[ -d "$dir" ] || refuse "$dir is not a directory"
	done
	# the truth lies next door, and what lies here goes to the attacker
	strange=$(cd "$shared" && find . -mindepth 1 ! \( -type d -path ./weights \) ! \( -type f \( -path ./plan.json -o -path ./frozen.json \
		-o -path ./fit.jsonl.gz -o -path ./choose.jsonl.gz -o -path ./test.jsonl.gz -o -path ./scores.jsonl.gz -o -path './weights/*.npz' \) \) \
		-print -quit)
	[ -z "$strange" ] || refuse "$shared/${strange#./} has no place in the directory of the attacker"
	shared=$(cd "$shared" && pwd -P)
	! command -v cygpath >/dev/null || shared=$(cygpath -m "$shared")
	args=(--mount "type=bind,source=$shared,target=/shared")
	if [ "$(uname -s)" = Linux ]; then
		[ "$(id -u)" != 0 ] || refuse "run it as an ordinary user, the container takes the user over"
		args+=(--user "$(id -u):$(id -g)")
	fi
	case $step in
	train) command=(train.py train /shared --jobs "${JOBS:-0}") ;;
	freeze) command=(train.py freeze /shared) ;;
	score) command=(score.py /shared) ;;
	esac
	;;
*) usage ;;
esac

image=$(cd "$here" && docker build -q -t jimichi/flownet:dev .)
[ "$step" != freeze ] || args+=(--env "HOST_CLOCK=$(date +%s)")
exec docker run --rm --init --name "jimichi-flownet-$step-$$" --pull never --network none --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
	${args[@]+"${args[@]}"} "$image" "${command[@]}"
