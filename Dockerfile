FROM golang:1.27.4-alpine@sha256:0a5f7fe796599ff487605987432e7619ae45beeb2fba4c2ce0b907879932aebf AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
ARG TARGET=relay
# runtimesecret for the client alone: the relay has no work under Secret
ARG GOEXPERIMENT=
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=linux GOEXPERIMENT=${GOEXPERIMENT} go build -trimpath -ldflags="-s -w" -o /out/app ./cmd/${TARGET}

# tc, ip and ethtool for the netns holder of scripts/netem.sh; never the image
# of a relay or a client, and the final stage stays last for --build-arg TARGET
FROM golang:1.27.4-alpine@sha256:0a5f7fe796599ff487605987432e7619ae45beeb2fba4c2ce0b907879932aebf AS netem
# every package exact, dependencies included: a new build in the repository
# fails the build instead of entering an image that holds NET_ADMIN
RUN apk add --no-cache \
    iproute2=7.0.0-r0 iproute2-minimal=7.0.0-r0 iproute2-tc=7.0.0-r0 iproute2-ss=7.0.0-r0 \
    ethtool=7.0-r0 libcap2=2.78-r0 libelf=0.195-r0 libmnl=1.0.5-r2 libxtables=1.8.13-r0 zstd-libs=1.6.0-r1

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/app /app
USER nonroot:nonroot
ENTRYPOINT ["/app"]
