# syntax=docker/dockerfile:1
FROM golang:1.22-bookworm AS build
WORKDIR /src

ARG TARGETOS
ARG TARGETARCH

# No third-party dependencies, so this layer is just the module file.
COPY go.mod ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /out/mdnsproxy ./cmd/mdnsproxy
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /out/mdnsgen ./cmd/mdnsgen

FROM debian:bookworm
LABEL org.opencontainers.image.title="mdnsproxy" \
      org.opencontainers.image.description="Packet-rewriting mDNS proxy for Docker" \
      org.opencontainers.image.version="0.1.0"
COPY --from=build /out/mdnsproxy /mdnsproxy
COPY --from=build /out/mdnsgen /mdnsgen
# Raw AF_PACKET injection runs as root inside the container; drop to a
# different user only if you use --forward-mode=udp.
USER 0:0
ENTRYPOINT ["/mdnsproxy", "run"]
