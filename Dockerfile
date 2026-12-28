# Build on the native platform and cross-compile: static Go, no QEMU needed for multi-arch.
FROM --platform=$BUILDPLATFORM golang:1.24-alpine AS build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go.mod ./
COPY *.go ui.html ./
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w" -o /out/caddy-switch .

FROM scratch
COPY --from=build /out/caddy-switch /caddy-switch
USER 1000:1000
ENV CSW_LISTEN=:8080
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD ["/caddy-switch", "-healthcheck"]
ENTRYPOINT ["/caddy-switch"]
