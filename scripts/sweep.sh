#!/usr/bin/env bash
# run the correlation sweep inside linux, where the clock is fine grained enough
# to time a round trip through the chain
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

mkdir -p artifacts
docker build -q --build-arg TARGET=lab -t jimichi/lab:dev . >/dev/null
rev="$(git rev-parse --short HEAD)"
if [ -n "$(git status --porcelain --untracked-files=normal -- . ':(exclude)artifacts' ':(exclude)docs')" ] ||
	[ -n "$(git ls-files --others --ignored --exclude-standard -- "${image_sources[@]}")" ]; then
	rev="$rev-dirty"
fi
if [ -n "${NET_PROFILES:-}" ]; then
	docker build -q --target netem -t jimichi/netem:dev . >/dev/null
	stamp=$(bash "$netem" lab-up)
	down=
	# only a fallback: the holder goes down below, where its verdict counts
	trap 'code=$?; [ -n "$down" ] || bash "$netem" lab-down "$stamp" >/dev/null 2>&1 || true; exit "$code"' EXIT
	lab_code=0
	MSYS_NO_PATHCONV=1 docker run --rm --ulimit memlock=-1 --cap-drop ALL --network container:jimichi-netns -v "$(pwd)/artifacts:/out" jimichi/lab:dev -out /out -rev "$rev" -net "$NET_PROFILES" "$@" || lab_code=$?
	down_code=0
	down=yes
	bash "$netem" lab-down "$stamp" || down_code=$?
	if [ "$lab_code" -ne 0 ]; then
		exit "$lab_code"
	fi
	exit "$down_code"
fi
# the conversation set locks the keys of every client and relay of a run, more
# than the default memlock limit of a container; an echo run that passed never
# reached that limit, so lifting it moves none
MSYS_NO_PATHCONV=1 docker run --rm --ulimit memlock=-1 -v "$(pwd)/artifacts:/out" jimichi/lab:dev -out /out -rev "$rev" "$@"
