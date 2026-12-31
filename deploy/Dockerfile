# syntax=docker/dockerfile:1.7.1@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e
ARG NODE_IMAGE=docker.io/library/node:24.23.0-alpine3.25@sha256:c20202e30389495313c0525dea9595a486ff2b09dda6bdf40bf95706e2498a54
ARG GO_IMAGE=docker.io/library/golang:1.26.10-bookworm@sha256:2dcb1e14f35e4cc1db2186947cba2d19a9fce4d48a27c50658bd203c90fcc183

FROM ${NODE_IMAGE} AS web-build

ARG NPM_CONFIG_REGISTRY=https://registry.npmjs.org/
ENV NPM_CONFIG_REGISTRY=${NPM_CONFIG_REGISTRY} \
    NPM_CONFIG_AUDIT=false \
    NPM_CONFIG_FUND=false \
    CI=true

WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/tsconfig.json web/vite.config.ts web/index.html ./
COPY web/src ./src
RUN npm run build

FROM ${GO_IMAGE} AS build

ARG GOPROXY=https://proxy.golang.org,direct
ENV GOTOOLCHAIN=local \
    GOPROXY=${GOPROXY}

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/hub ./cmd/hub
COPY internal ./internal
COPY deploy/installer/assets.go ./deploy/installer/
COPY deploy/installer/linux/install.sh deploy/installer/linux/ha1bara-remote-mcp-agent.service ./deploy/installer/linux/
COPY deploy/installer/darwin/install.sh ./deploy/installer/darwin/
COPY deploy/installer/windows/Install-AgentTask.ps1 ./deploy/installer/windows/
COPY web/*.go ./web/
COPY --from=web-build /web/dist ./web/dist

ARG TARGETARCH
ARG BUILD_SOURCE_REF=""
ARG BUILD_SOURCE_COMMIT=""
ARG AGENT_RELEASE_VERIFY_KEYS=""
RUN set -eu; \
    case "${AGENT_RELEASE_VERIFY_KEYS}" in \
      *[!A-Za-z0-9:_,=-]*) echo "invalid AGENT_RELEASE_VERIFY_KEYS format" >&2; exit 1 ;; \
    esac; \
    case "${BUILD_SOURCE_REF}" in \
      *[!A-Za-z0-9._/+:-]*) echo "invalid BUILD_SOURCE_REF format" >&2; exit 1 ;; \
    esac; \
    case "${BUILD_SOURCE_COMMIT}" in \
      *[!A-Fa-f0-9]*) echo "invalid BUILD_SOURCE_COMMIT format" >&2; exit 1 ;; \
    esac; \
    BUILD_SOURCE_REF=${BUILD_SOURCE_REF:-dev}; \
    CGO_ENABLED=0 GOOS=linux GOARCH="${TARGETARCH}" go build \
      -mod=readonly -trimpath -buildvcs=false \
      -ldflags="-s -w -X github.com/Ha1baraA1/open-remote-mcp/internal/buildinfo.Version=${BUILD_SOURCE_REF} -X github.com/Ha1baraA1/open-remote-mcp/internal/buildinfo.Commit=${BUILD_SOURCE_COMMIT} -X github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease.defaultVerifyKeys=${AGENT_RELEASE_VERIFY_KEYS}" \
      -o /out/hub ./cmd/hub; \
    /out/hub -build-info >/dev/null

FROM scratch
ARG BUILD_SOURCE_REF=""
ARG BUILD_SOURCE_COMMIT=""
LABEL org.opencontainers.image.title="open-remote-mcp" \
      org.opencontainers.image.source="https://github.com/Ha1baraA1/open-remote-mcp" \
      org.opencontainers.image.version="${BUILD_SOURCE_REF}" \
      org.opencontainers.image.revision="${BUILD_SOURCE_COMMIT}"
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /usr/share/zoneinfo /usr/share/zoneinfo
COPY --from=build /out/hub /hub
USER 65532:65532
ENTRYPOINT ["/hub"]
