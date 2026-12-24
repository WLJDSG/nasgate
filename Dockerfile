# syntax=docker/dockerfile:1

FROM golang:1.23-alpine AS go-builder
ARG TARGETOS=linux
ARG TARGETARCH=
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
RUN go mod tidy && \
    ARCH="${TARGETARCH:-$(go env GOARCH)}" && \
    CGO_ENABLED=0 GOOS="${TARGETOS:-linux}" GOARCH="${ARCH}" go build -trimpath -ldflags="-s -w" -o /out/nasgate ./cmd/nasgate

FROM alpine:3.21 AS frp-fetcher
ARG TARGETARCH=
ARG FRP_VERSION=0.61.1
RUN apk add --no-cache curl tar && \
    case "${TARGETARCH:-$(uname -m)}" in \
      amd64|x86_64) FRP_ARCH="amd64" ;; \
      arm64|aarch64) FRP_ARCH="arm64" ;; \
      *) echo "Unsupported arch: ${TARGETARCH:-$(uname -m)}" && exit 1 ;; \
    esac && \
    curl -fsSL "https://github.com/fatedier/frp/releases/download/v${FRP_VERSION}/frp_${FRP_VERSION}_linux_${FRP_ARCH}.tar.gz" -o /tmp/frp.tgz && \
    tar -xzf /tmp/frp.tgz -C /tmp && \
    mkdir -p /out && \
    cp "/tmp/frp_${FRP_VERSION}_linux_${FRP_ARCH}/frps" /out/frps && \
    cp "/tmp/frp_${FRP_VERSION}_linux_${FRP_ARCH}/frpc" /out/frpc && \
    chmod +x /out/frps /out/frpc

FROM caddy:2.8-alpine AS caddy-bin

FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata
COPY --from=go-builder /out/nasgate /usr/local/bin/nasgate
COPY --from=frp-fetcher /out/frps /usr/local/bin/frps
COPY --from=frp-fetcher /out/frpc /usr/local/bin/frpc
COPY --from=caddy-bin /usr/bin/caddy /usr/local/bin/caddy

ENV MODE=server \
    DATA_DIR=/data \
    CADDY_ENABLED=true

VOLUME ["/data"]
ENTRYPOINT ["/usr/local/bin/nasgate"]
