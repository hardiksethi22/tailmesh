# Stage 1: build embedded frontend (zero external CDN requests)
FROM node:26-alpine AS web-builder
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

# Stage 2: compile CGO-free static Go binary
FROM golang:1.27-alpine AS go-builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY --from=web-builder /src/internal/server/dist ./internal/server/dist
ARG TARGETOS TARGETARCH
RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH:-amd64} \
    go build -trimpath -ldflags="-s -w" -o /out/tailmesh ./cmd/tailmesh

# Stage 3: minimal non-root runtime
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=go-builder /out/tailmesh /tailmesh
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/tailmesh"]
CMD ["serve", "--listen", "0.0.0.0:8080"]
