CLUSTER ?= jimichi
NAMESPACE ?= jimichi
SUITE ?= c25519
LINK_KEM ?= suite
NET_PROFILE ?= lan
export CLUSTER NAMESPACE SUITE LINK_KEM NET_PROFILE

.PHONY: check test fuzz lint formal flownet images kind-up kind-load deploy enroll introduce up redeploy start stop down logs stats sweep vault-demo netem-image netem netem-check netem-clear netem-lab-up netem-lab-down sweep-profiles

# the binaries run their secrets under runtime/secret; nodeview and cmd/lab, whose
# accounting is exact to the plain runtime of the published series, and the
# fallback of secmem run without the experiment
check test: export GOEXPERIMENT := runtimesecret
PLAIN := ./crypto/secmem ./lab/nodeview/... ./cmd/lab

check:
	@test -z "$$(gofmt -l .)" || { gofmt -l .; exit 1; }
	go vet ./...
	go test -short $$(go list ./... | grep -v -e /lab/nodeview -e /cmd/lab$$)
	GOEXPERIMENT= go vet ./... && GOEXPERIMENT= go test -short $(PLAIN)

test:
	go vet ./...
	go test -count=1 $$(go list ./... | grep -v -e /lab/nodeview -e /cmd/lab$$)
	GOEXPERIMENT= go vet ./... && GOEXPERIMENT= go test -count=1 $(PLAIN)

# FUZZTIME for each target, FUZZWORKERS processes, TARGETS to run only some
fuzz: export GOEXPERIMENT := runtimesecret
fuzz:
	bash scripts/fuzz.sh $(TARGETS)

lint:
	gofmt -l .

formal:
	docker build -t jimichi/formal:dev formal
	docker run --rm jimichi/formal:dev

flownet:
	bash flownet/run.sh test
	JIMICHI_FLOWNET=1 GOEXPERIMENT= go test -count=1 -timeout=40m -run '^TestFlowPathThroughTheContainer$$' ./cmd/lab

images:
	docker build --build-arg TARGET=relay --build-arg GOEXPERIMENT=runtimesecret -t jimichi/relay:dev .
	docker build --build-arg TARGET=client --build-arg GOEXPERIMENT=runtimesecret -t jimichi/client:dev .

kind-up:
	kind create cluster --config deploy/kind/cluster.yaml
	docker update --restart=no $(CLUSTER)-control-plane $(CLUSTER)-worker $(CLUSTER)-worker2

kind-load: images
	kind load docker-image jimichi/relay:dev --name $(CLUSTER)
	kind load docker-image jimichi/client:dev --name $(CLUSTER)

deploy:
	bash scripts/e2e.sh

enroll:
	bash scripts/enroll.sh

introduce:
	bash scripts/introduce.sh

vault-demo:
	bash scripts/vault.sh

up:
	$(MAKE) kind-up
	$(MAKE) images
	$(MAKE) deploy

redeploy:
	MAKE="$(MAKE)" bash scripts/redeploy.sh

start:
	docker start $(CLUSTER)-control-plane $(CLUSTER)-worker $(CLUSTER)-worker2
	kubectl wait --for=condition=Ready nodes --all --timeout=180s
	bash scripts/e2e.sh

stop:
	docker stop $(CLUSTER)-worker2 $(CLUSTER)-worker $(CLUSTER)-control-plane

down:
	kind delete cluster --name $(CLUSTER)

sweep:
	bash scripts/sweep.sh -flows 10 -duration 30s -repeats 3 -bins 10ms,100ms

logs:
	kubectl logs -n $(NAMESPACE) -l app=relay --prefix --tail=20

stats:
	bash scripts/stats.sh

netem-image:
	docker build -q --target netem -t jimichi/netem:dev .

netem: netem-image
	bash scripts/netem.sh kind apply

netem-check:
	bash scripts/netem.sh kind check

netem-clear:
	bash scripts/netem.sh kind clear

netem-lab-up: netem-image
	bash scripts/netem.sh lab-up

# the stamp reaches netem.sh through the environment, never through the shell
netem-lab-down: export STAMP := $(STAMP)
netem-lab-down:
	bash scripts/netem.sh lab-down

sweep-profiles:
	NET_PROFILES=lan,wan30,wan100 bash scripts/sweep.sh -set main -flows 10 -duration 30s -repeats 5 -bins 10ms,100ms -seed 1
	NET_PROFILES=lan,wan30,wan100 bash scripts/sweep.sh -set rates -flows 10 -duration 30s -repeats 5 -bins 10ms,100ms -seed 1
	NET_PROFILES=lan,wan30,wan100 bash scripts/sweep.sh -set paced -flows 10 -duration 30s -repeats 5 -bins 10ms,100ms -seed 1
