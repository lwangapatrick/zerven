# Reusable multi-arch (`linux/amd64`, `linux/arm64`) `FROM scratch` base image for `zerven`
# Zero OS packages, zero C libraries, zero shell, zero third-party Go modules.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine AS build
ARG TARGETOS=linux
ARG TARGETARCH
RUN apk add --no-cache ca-certificates
WORKDIR /src
COPY go.mod *.go ./
COPY internal ./internal
COPY README.md ./README.md
RUN CGO_ENABLED=0 go test ./... && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH:-amd64} \
      go build -trimpath -ldflags="-s -w" -o /zerven . && \
    mkdir -p /srv/www && \
    printf '<!doctype html><meta charset="utf-8"><title>zerven</title><h1>zerven is running</h1>\n' > /srv/www/index.html && \
    chmod 0755 /srv/www && chmod 0644 /srv/www/index.html

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /zerven /zerven
COPY --from=build /srv/www /srv/www
USER 65532:65532
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=3s --start-period=2s --retries=3 CMD ["/zerven", "-probe"]
ENTRYPOINT ["/zerven", "/srv/www", "-port", "8080"]
