FROM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY crypto/gost/gogost/go.mod crypto/gost/gogost/
# no cache mounts: one is shared by every build on the machine, of any project,
# while a layer is this build's own
RUN go mod download
COPY . .
ARG TARGET=relay
# the relay and the client refuse -keymem all without runtimesecret; the lab is
# built with an empty value, like its published series
ARG GOEXPERIMENT=runtimesecret
RUN go mod verify && \
    CGO_ENABLED=0 GOOS=linux GOEXPERIMENT=${GOEXPERIMENT} go build -trimpath -ldflags="-s -w" -o /out/app ./cmd/${TARGET}

# tc, ip and ethtool for the netns holder of scripts/netem.sh; never the image
# of a relay or a client, and the final stage stays last for --build-arg TARGET
FROM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS netem
# every package exact, dependencies included: a new build in the repository
# fails the build instead of entering an image that holds NET_ADMIN
RUN apk add --no-cache \
    iproute2=7.3.0-r0 iproute2-minimal=7.3.0-r0 iproute2-tc=7.3.0-r0 iproute2-ss=7.3.0-r0 \
    ethtool=7.2-r0 libcap2=2.78-r1 libelf=0.195-r0 libmnl=1.0.5-r2 libxtables=1.8.13-r0 zstd-libs=1.6.0-r1

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/app /app
USER nonroot:nonroot
ENTRYPOINT ["/app"]
