# Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
#
# Kestiro CLI build tasks. Every target wraps a plain `go` command, so
# Windows users without make can run the same commands by hand (or use
# `go run ./scripts/release ...`).

GO        ?= go
VERSION   ?= 0.1.0-dev
COMMIT    ?= $(shell git rev-parse --short=12 HEAD 2>/dev/null || echo none)
DATE      ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
PUBKEY    ?= $(KESTIRO_RELEASE_PUBLIC_KEY)
DIST      ?= dist
MODULE    := github.com/codefreex/kestiro
LDFLAGS   := -s -w \
	-X $(MODULE)/pkg/core.Version=$(VERSION) \
	-X $(MODULE)/pkg/core.Commit=$(COMMIT) \
	-X $(MODULE)/pkg/core.BuildDate=$(DATE) \
	$(if $(PUBKEY),-X $(MODULE)/pkg/update.PublicKey=$(PUBKEY),)
export CGO_ENABLED := 0

.PHONY: all build test test-short vet fmt fmt-check docs docs-check release sign verify installers clean console build-console

all: fmt-check vet test build

## build: build ./kestiro for this machine
build:
	$(GO) build -trimpath -ldflags "$(LDFLAGS)" -o kestiro$(if $(filter windows,$(shell $(GO) env GOOS)),.exe,) ./cmd/kestiro

## console: build the web console into web/console/dist (embedded by the next go build).
## "@kestiro/console..." also builds what it depends on (@kestiro/ui), whose dist/ is not in Git.
console:
	@root="."; if [ -f ../pnpm-workspace.yaml ] && [ ! -f ./pnpm-workspace.yaml ]; then root=".."; fi; \
	cd "$$root" && pnpm install --frozen-lockfile && pnpm --filter "@kestiro/console..." build

## build-console: build the console, then ./kestiro with it embedded (kestiro ui)
build-console: console
	$(MAKE) build

## test: run every test, including the six-target cross-build
test:
	$(GO) test ./...

## test-short: run tests without the slow cross-build
test-short:
	$(GO) test -short ./...

vet:
	$(GO) vet ./...

fmt:
	gofmt -w .

fmt-check:
	@out="$$(gofmt -l .)"; if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

## docs: regenerate the CLI reference from the command tree (CLI-005)
docs:
	$(GO) run ./scripts/gendocs

docs-check:
	$(GO) run ./scripts/gendocs -check

## release: cross-compile linux, darwin, windows x amd64, arm64 into $(DIST)
release:
	$(GO) run ./scripts/release build -version $(VERSION) -commit $(COMMIT) -date $(DATE) -out $(DIST) $(if $(PUBKEY),-pubkey $(PUBKEY),)

## sign: sign $(DIST)/checksums.txt; KEY_FILE is the path of the private key
sign:
	$(GO) run ./scripts/release sign -key-file "$(KEY_FILE)" -in $(DIST)/checksums.txt

verify:
	$(GO) run ./scripts/release verify -pub $(PUBKEY) -in $(DIST)/checksums.txt

## installers: stamp the release public key into install.sh and install.ps1
installers:
	$(GO) run ./scripts/release stamp -pub $(PUBKEY) -in install/install.sh -out $(DIST)/install.sh
	$(GO) run ./scripts/release stamp -pub $(PUBKEY) -in install/install.ps1 -out $(DIST)/install.ps1

clean:
	rm -rf $(DIST) kestiro kestiro.exe
