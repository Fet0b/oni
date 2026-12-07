#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

export PATH="$HOME/.local/bin:$HOME/.local/go/bin:$PATH"

echo "[1/6] Verificando formatacao (gofmt)..."
UNFORMATTED="$(gofmt -l .)"
if [[ -n "$UNFORMATTED" ]]; then
  echo "ERRO: arquivos nao formatados pelo gofmt:"
  echo "$UNFORMATTED"
  exit 1
fi

echo "[2/6] Executando analise estatica (go vet ./...)..."
go vet ./...

echo "[3/6] Auditando fronteiras DDD (domain e application)..."
while IFS= read -r line; do
  pkg="${line%%: *}"
  imports="${line#*: }"
  if [[ "$imports" == "$line" ]]; then
    imports=""
  fi
  for imp in $imports; do
    if [[ "$imp" == *"internal/application"* || "$imp" == *"internal/infrastructure"* || "$imp" == "net/http" ]]; then
      echo "ERRO DDD: $pkg nao pode importar $imp"
      exit 1
    fi
    first_seg="${imp%%/*}"
    if [[ "$first_seg" == *.* ]]; then
      echo "ERRO DDD: $pkg (domain) nao pode importar dependencia externa $imp"
      exit 1
    fi
  done
done < <(go list -f '{{.ImportPath}}: {{join .Imports " "}}' ./internal/domain/...)

while IFS= read -r line; do
  pkg="${line%%: *}"
  imports="${line#*: }"
  if [[ "$imports" == "$line" ]]; then
    imports=""
  fi
  for imp in $imports; do
    if [[ "$imp" == *"internal/infrastructure"* ]]; then
      echo "ERRO DDD: $pkg (application) nao pode importar $imp"
      exit 1
    fi
    first_seg="${imp%%/*}"
    if [[ "$first_seg" == *.* && "$imp" != "github.com/Fet0b/anjo/"* ]]; then
      echo "ERRO DDD: $pkg (application) nao pode importar dependencia externa $imp"
      exit 1
    fi
  done
done < <(go list -f '{{.ImportPath}}: {{join .Imports " "}}' ./internal/application/...)

echo "[4/6] Executando testes com detector de corrida (go test -race -v ./...)..."
go test -race -v ./...

echo "[5/6] Validando cross-compilation Linux -> Windows (CGO_ENABLED=0 GOOS=windows GOARCH=amd64)..."
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build ./...

echo "[6/6] Compilando binarios locais (agent + c2 com CGO_ENABLED=0)..."
mkdir -p bin
CGO_ENABLED=0 go build -o bin/anjo-agent ./cmd/agent
CGO_ENABLED=0 go build -o bin/anjo-c2 ./cmd/c2

echo "CI local-first concluido com sucesso!"
