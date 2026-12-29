#!/usr/bin/env bash
# rebuild the images, push them into kind and verify the chain still works
set -euo pipefail

CLUSTER="${CLUSTER:-jimichi}"
NAMESPACE="${NAMESPACE:-jimichi}"

# make test, not go test: the images are built with the experiment
"${MAKE:-make}" test

docker build -q --build-arg TARGET=relay --build-arg GOEXPERIMENT=runtimesecret -t jimichi/relay:dev . >/dev/null
docker build -q --build-arg TARGET=client --build-arg GOEXPERIMENT=runtimesecret -t jimichi/client:dev . >/dev/null
bash scripts/e2e.sh
