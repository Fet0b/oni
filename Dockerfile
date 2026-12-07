# syntax=docker/dockerfile:1

# Estágio 1: compilação estática em Go puro (CGO_ENABLED=0) compatível com go.mod (Go 1.25+)
FROM golang:1.25-alpine AS builder

WORKDIR /src

# Copia primeiro go.mod/go.sum para maximizar cache de dependências entre builds
COPY go.mod go.sum ./
RUN go mod download

COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY configs/policy.example.json ./configs/policy.example.json

ARG TARGETOS=linux
ARG TARGETARCH=amd64

RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/anjo-c2 ./cmd/c2 && \
    chmod 0555 /out/anjo-c2 && \
    chmod 0444 /src/configs/policy.example.json

# Estágio 2: imagem mínima sem shell, executando como usuário não-root (uid 65532)
# Inclui ca-certificates.crt para chamadas HTTPS (ex.: API do Bot Telegram)
FROM gcr.io/distroless/static-debian12:nonroot

WORKDIR /app

COPY --from=builder /out/anjo-c2 /usr/local/bin/anjo-c2
COPY --from=builder /src/configs/policy.example.json /app/configs/policy.example.json

USER nonroot:nonroot

EXPOSE 9090

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/anjo-c2", "--healthcheck"]

ENTRYPOINT ["/usr/local/bin/anjo-c2"]
