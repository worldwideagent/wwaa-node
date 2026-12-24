# Build stage: Go standard library only, static binary without build paths.
# Pin this base image to a SHA256 digest before building images for servers.
FROM golang:1.27-alpine AS build

WORKDIR /src
COPY go.mod ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/

RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/wwaa-node ./cmd/wwaa-node \
    && mkdir -p /out-root/data \
    && chmod 0700 /out-root/data

# Final stage: scratch image with only the binary and an empty /data mount point.
# No shell, no package manager, and no extra files.
FROM scratch

COPY --from=build /out/wwaa-node /wwaa-node
COPY --from=build --chown=65532:65532 /out-root /

VOLUME ["/data"]
USER 65532:65532

ENTRYPOINT ["/wwaa-node"]
