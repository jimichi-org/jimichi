#!/usr/bin/env bash
# run the correlation sweep inside linux, where the clock is fine grained enough
# to time a round trip through the chain. From Git Bash on Windows the host
# keeps a load record of the whole sweep, scripts/hostload.ps1, in
# $SWEEP_OUT/hostload-<stamp>.log, and the sets with a load mark read it
#
#   SWEEP_OUT      a directory under artifacts for the reports, artifacts by default
#   SWEEP_SETTLE   seconds to wait after the image build, 60 by default
#   HOSTLOAD=off   no host record; HOSTLOAD_WAIT, seconds for its first sample, 15
#   SWEEP_CLOCK_PROBES  probes of the clock offset of the VM, 5 by default
set -euo pipefail

# a revision names the code only on a committed tree: any change outside the
# reports and the documentation, untracked files included, makes it dirty, so a
# package the image context gains later is covered without a list to keep. A
# source that .gitignore hides still goes into the image, so it counts too, but
# only inside the directories .dockerignore lets in: an ignored .dev holding Go
# stays out of the image. A source is what the Go toolchain builds into the
# binary without cgo or embedding, which this module uses neither of: .go, .s
# and .syso. The directories are read the way Docker reads the file, blanks
# around the line and after ! trimmed; with no .dockerignore the sweep stops
# before docker is called. git's * crosses /, so relay/*.go covers relay/core too
image_dirs="$(sed -n 's/^[[:space:]]*![[:space:]]*\([a-z0-9]*\)[[:space:]]*$/\1/p' .dockerignore)"
image_sources=(go.mod go.sum)
for dir in $image_dirs; do
	image_sources+=("$dir/*.go" "$dir/*.s" "$dir/*.syso")
done

# the set takes the record of the host only when it marks load; the record
# and the clock are sweep.sh's to pass
set_name=main
args=("$@")
for i in "${!args[@]}"; do
	arg="${args[$i]}"
	if [[ "$arg" =~ ^--?host-(load|clock)(=|$) ]]; then
		echo "sweep.sh passes -host-load and -host-clock itself" >&2
		exit 2
	fi
	if [[ "$arg" =~ ^--?set(=|$) ]]; then
		if [[ "$arg" == *=* ]]; then set_name="${arg#*=}"; else set_name="${args[$((i + 1))]:-}"; fi
	fi
done
settle="${SWEEP_SETTLE:-60}"
if ! [[ "$settle" =~ ^[0-9]+$ ]]; then
	echo "SWEEP_SETTLE $settle: want whole seconds" >&2
	exit 2
fi
out_dir="${SWEEP_OUT:-artifacts}"
out_dir="${out_dir%/}"
if ! [[ "$out_dir" =~ ^artifacts(/[A-Za-z0-9._-]+)*$ ]] || [[ "/$out_dir/" == */../* ]]; then
	echo "SWEEP_OUT $out_dir: want artifacts or a directory under it" >&2
	exit 2
fi
probes="${SWEEP_CLOCK_PROBES:-5}"
wait_for="${HOSTLOAD_WAIT:-15}"
if ! [[ "$probes" =~ ^[1-9][0-9]*$ && "$wait_for" =~ ^[0-9]+$ ]]; then
	echo "SWEEP_CLOCK_PROBES and HOSTLOAD_WAIT: want whole numbers" >&2
	exit 2
fi

# with NET_PROFILES the run goes into the netns holder of scripts/netem.sh and
# gets -net; the sets that take no profile and a -net of the caller are refused
# before anything is built
netem="$(dirname "$0")/netem.sh"
if [ -n "${NET_PROFILES:-}" ]; then
	known=$(bash "$netem" profiles | cut -d' ' -f1)
	IFS=, read -r -a wanted <<<"$NET_PROFILES"
	for name in "${wanted[@]}"; do
		if ! printf '%s\n' "$known" | grep -qx -- "$name"; then
			echo "NET_PROFILES: unknown profile $name, want a comma list of $(echo $known | tr ' ' ',')" >&2
			exit 2
		fi
	done
	args=("$@")
	for i in "${!args[@]}"; do
		arg="${args[$i]}"
		if [[ "$arg" =~ ^--?net(=|$) ]]; then
			echo "NET_PROFILES gives the profiles, -net is not passed as well" >&2
			exit 2
		fi
		if [[ "$arg" =~ ^--?set(=|$) ]]; then
			if [[ "$arg" == *=* ]]; then value="${arg#*=}"; else value="${args[$((i + 1))]:-}"; fi
			case "$value" in
				main | rates | paced | cover | perf) ;;
				*) echo "NET_PROFILES: -set $value takes no network profile, only main, rates, paced, cover and perf" >&2; exit 2 ;;
			esac
		fi
	done
fi

winpath() {
	if command -v cygpath >/dev/null 2>&1; then cygpath -w "$1"; else printf '%s' "$1"; fi
}

# the offset of the VM's wall clock against the host's, both UTC: each probe
# puts the time of dockerd in the VM between two readings of the host, so the
# offset lies in [g - h1, g - h0]; the bounds of all probes are intersected.
# Prints "lo hi", or fails when a probe failed or the bounds do not meet
clock_probe() {
	local lo="" hi="" h0 g h1 k
	for ((k = 0; k < probes; k++)); do
		h0=$(date -u +%s.%N) || return 1
		g=$(docker info --format '{{.SystemTime}}') || return 1
		h1=$(date -u +%s.%N) || return 1
		g=$(date -u -d "$g" +%s.%N) || return 1
		read -r lo hi < <(awk -v lo="$lo" -v hi="$hi" -v g="$g" -v h0="$h0" -v h1="$h1" 'BEGIN {
			l = g - h1; u = g - h0
			if (lo != "" && lo + 0 > l) l = lo + 0
			if (hi != "" && hi + 0 < u) u = hi + 0
			printf "%.6f %.6f\n", l, u
		}')
	done
	awk -v lo="$lo" -v hi="$hi" 'BEGIN { exit !(lo + 0 <= hi + 0) }' || return 1
	printf '%s %s\n' "$lo" "$hi"
}

mkdir -p "$out_dir"
load_stamp=$(date -u +%Y%m%d-%H%M%S)
host_log="$out_dir/hostload-$load_stamp.log"
host_stop="$out_dir/hostload-$load_stamp.stop"
sampler=""
stamp=""
down=""

# the sampler stops on its stop file and writes "# stop"; one that does not
# within 3 periods is killed
stop_sampler() {
	[ -n "$sampler" ] || return 0
	: >"$host_stop"
	local k
	for ((k = 0; k < 30; k++)); do
		grep -q '^# stop' "$host_log" 2>/dev/null && break
		sleep 0.2
	done
	kill "$sampler" 2>/dev/null || true
	wait "$sampler" 2>/dev/null || true
	rm -f "$host_stop"
	sampler=""
}
# the holder is taken down here only as a fallback: below, its verdict counts
trap 'code=$?; stop_sampler; if [ -n "$stamp" ] && [ -z "$down" ]; then bash "$netem" lab-down "$stamp" >/dev/null 2>&1 || true; fi; exit "$code"' EXIT

if [ "${HOSTLOAD:-on}" != off ]; then
	case "$(uname -s)" in
		MINGW* | MSYS* | CYGWIN*)
			# the sampler stops when this shell is gone, so a sweep killed before its
			# trap does not leave it writing
			parent=$(cat "/proc/$$/winpid" 2>/dev/null || true)
			if ! [[ "$parent" =~ ^[1-9][0-9]*$ ]]; then
				echo "no Windows pid of this shell for the host sampler; HOSTLOAD=off runs without it" >&2
				exit 2
			fi
			rm -f "$host_stop"
			# Bypass holds for this process alone; past a one-time compile into %TEMP%
			# the script only reads counters and writes its record
			powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$(winpath "$(dirname "$0")/hostload.ps1")" \
				-Out "$(winpath "$host_log")" -Stop "$(winpath "$host_stop")" -ParentPid "$parent" </dev/null &
			sampler=$!
			started=""
			for ((k = 0; k < wait_for * 5; k++)); do
				if [ -f "$host_log" ] && head -n 1 "$host_log" | grep -q '^# hostload-v1 ' && grep -qv '^#' "$host_log"; then
					started=yes
					break
				fi
				sleep 0.2
			done
			if [ -z "$started" ]; then
				echo "host sampler did not start; HOSTLOAD=off runs without it" >&2
				exit 2
			fi
			;;
		*)
			if grep -qi microsoft /proc/sys/kernel/osrelease 2>/dev/null; then
				echo "warning: no host record from inside WSL; run sweep.sh from Git Bash for a host record" >&2
			fi
			;;
	esac
fi

docker build -q --build-arg TARGET=lab --build-arg GOEXPERIMENT= -t jimichi/lab:dev . >/dev/null
rev="$(git rev-parse --short HEAD)"
if [ -n "$(git status --porcelain --untracked-files=normal -- . ':(exclude)artifacts' ':(exclude)docs')" ] ||
	[ -n "$(git ls-files --others --ignored --exclude-standard -- "${image_sources[@]}")" ]; then
	rev="$rev-dirty"
fi
if [ -n "${NET_PROFILES:-}" ]; then
	docker build -q --target netem -t jimichi/netem:dev . >/dev/null
	stamp=$(bash "$netem" lab-up)
fi

# the tail of the build shows in the first runs
if [ "$settle" -gt 0 ]; then
	echo "settle $settle s after the image build" >&2
	sleep "$settle"
fi

# a bind mount on Linux keeps the owner of the host directory, and the user of
# the image cannot write there; Docker Desktop maps it by itself
user_args=()
if [ "$(uname -s)" = Linux ]; then
	user_args=(--user "$(id -u):$(id -g)")
fi

load_args=()
lo=""
hi=""
if [ -n "$sampler" ]; then
	if probe=$(clock_probe); then
		read -r lo hi <<<"$probe"
	else
		echo "warning: the clock probe found no offset of the VM, -host-clock is not passed and the host measure is not checked" >&2
	fi
	case "$set_name" in
		main | rates | paced | cover | conversation | silent | events | trace)
			load_args=(-host-load "/out/hostload-$load_stamp.log")
			if [ -n "$lo" ]; then load_args+=(-host-clock "$lo,$hi"); fi
			;;
	esac
fi

lab_code=0
if [ -n "${NET_PROFILES:-}" ]; then
	MSYS_NO_PATHCONV=1 docker run --rm --ulimit memlock=-1 --cap-drop ALL --network container:jimichi-netns ${user_args[@]+"${user_args[@]}"} -v "$(pwd)/$out_dir:/out" jimichi/lab:dev -out /out -rev "$rev" -net "$NET_PROFILES" ${load_args[@]+"${load_args[@]}"} "$@" || lab_code=$?
	down_code=0
	down=yes
	bash "$netem" lab-down "$stamp" || down_code=$?
	if [ "$lab_code" -eq 0 ]; then
		lab_code=$down_code
	fi
else
	# the conversation set locks the keys of every client and relay of a run, more
	# than the default memlock limit of a container; an echo run that passed never
	# reached that limit, so lifting it moves none
	MSYS_NO_PATHCONV=1 docker run --rm --ulimit memlock=-1 ${user_args[@]+"${user_args[@]}"} -v "$(pwd)/$out_dir:/out" jimichi/lab:dev -out /out -rev "$rev" ${load_args[@]+"${load_args[@]}"} "$@" || lab_code=$?
fi

# the offset again after the sets: a record whose clock drifted away from the
# probe before them does not enter a table
if [ -n "$sampler" ]; then
	verdict=drift
	after="(probe failed)"
	if probe=$(clock_probe); then
		read -r lo2 hi2 <<<"$probe"
		after="[$lo2, $hi2]"
		if [ -n "$lo" ] && awk -v a="$lo" -v b="$hi" -v c="$lo2" -v d="$hi2" 'BEGIN { exit !(a + 0 <= d + 0 && c + 0 <= b + 0) }'; then
			verdict=ok
		fi
	fi
	before="[${lo:-none}, ${hi:-none}]"
	printf 'before %s\nafter %s\nverdict %s\n' "$before" "$after" "$verdict" >"$out_dir/hostload-$load_stamp.clock"
	stop_sampler
	if [ "$verdict" = ok ]; then
		echo "clock after: ok $after"
	else
		echo "clock after: drift $after against $before"
	fi
fi
exit "$lab_code"
