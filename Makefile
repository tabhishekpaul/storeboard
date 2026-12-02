VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
SQLC    := go run github.com/sqlc-dev/sqlc/cmd/sqlc@v1.31.1

.PHONY: all gen build run dev test lint vuln vendor docker clean

all: gen build

## gen: regenerate templ components and sqlc queries
gen:
	go tool templ generate
	$(SQLC) generate

## build: static, CGO-free binary in bin/
build:
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o bin/storeboard ./cmd/storeboard

## run: build and serve on :3000 with data in ./data
run: build
	./bin/storeboard serve

## dev: templ watch mode with live reload proxy on :7331
dev:
	go tool templ generate --watch --proxy="http://localhost:3000" --cmd="go run ./cmd/storeboard serve"

## test: all tests with the race detector
test:
	go test -race ./...

## lint: golangci-lint (bans encoding/json v1, see .golangci.yml)
lint:
	golangci-lint run ./...

## vuln: known-vulnerability scan
vuln:
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

## vendor: re-download and verify pinned frontend libraries
vendor:
	scripts/vendor.sh

docker:
	docker build -t storeboard:$(VERSION) --build-arg VERSION=$(VERSION) .

clean:
	rm -rf bin
