APP ?= tailmesh
IMAGE ?= ghcr.io/hardiksethi22/$(APP):latest
BIN := bin/$(APP)

.PHONY: build build-web test lint dev docker clean

build-web:
	cd web && npm ci --no-audit --no-fund && npm run build

build: build-web
	mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $(BIN) ./cmd/$(APP)

test:
	go test -race -count=1 ./...
	cd web && npm test && npx tsc --noEmit

lint:
	go vet ./...
	@if command -v golangci-lint >/dev/null 2>&1; then golangci-lint run; fi

dev:
	go run ./cmd/$(APP) serve --demo --listen 127.0.0.1:8080

docker:
	docker build -t $(IMAGE) .

clean:
	rm -rf bin
