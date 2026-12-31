# CLI build and development targets for pkit.
# The Wails desktop GUI is built separately via Taskfile.yml (wails3/task).

BINARY_NAME := pkit
BUILD_DIR := bin/cli
CMD_PKG := ./cmd/pkit
GO ?= go
GO_PACKAGES := ./cmd/... ./internal/... ./testutil/...
GO_DIRS := ./cmd ./internal ./testutil

.DEFAULT_GOAL := help

## version: Set VERSION and sync all version references (usage: make version VERSION=x.y.z)
.PHONY: version
version:
	@test -n "$(VERSION)" || (echo "Usage: make version VERSION=x.y.z" >&2; exit 1)
	bash scripts/version.sh -set "$(VERSION)"

## version/check: Fail if version references drift from VERSION
.PHONY: version/check
version/check:
	bash scripts/version.sh -check

## help: Show this help menu
.PHONY: help
help:
	@echo "pkit CLI — make targets"
	@echo ""
	@echo "Usage: make [target] [VAR=value]"
	@echo ""
	@echo "Targets:"
	@awk -F': ' '/^## [a-zA-Z0-9_\/-]+: / { name = $$1; sub(/^## /, "", name); printf "  \033[36m%-14s\033[0m %s\n", name, $$2 }' $(MAKEFILE_LIST)
	@echo ""
	@echo "Examples:"
	@echo "  make build                  # build CLI binary at $(BUILD_DIR)/$(BINARY_NAME)"
	@echo "  make test                   # run all tests with race detector"
	@echo "  make run ARGS=\"init\"        # build and run the CLI"
	@echo "  make build/cross            # cross-compile CLI binaries"
	@echo ""
	@echo "GUI: use \`task dev\` / \`task build\` (Taskfile.yml, Wails 3)."

## build: Build the CLI binary for the current platform
.PHONY: build
build: tidy fmt
	@echo "Building CLI binary..."
	@mkdir -p $(BUILD_DIR)
	$(GO) build -trimpath -ldflags="-s -w" -o $(BUILD_DIR)/$(BINARY_NAME) $(CMD_PKG)
	@echo "Build complete: $(BUILD_DIR)/$(BINARY_NAME)"

## build/cross: Cross-compile CLI binaries for Linux, macOS, Windows, and FreeBSD
.PHONY: build/cross
build/cross: tidy fmt
	@echo "Cross-compiling CLI binaries..."
	@mkdir -p $(BUILD_DIR)
	GOOS=linux GOARCH=amd64 $(GO) build -trimpath -ldflags="-s -w" -o $(BUILD_DIR)/$(BINARY_NAME)-linux-amd64 $(CMD_PKG)
	GOOS=linux GOARCH=arm64 $(GO) build -trimpath -ldflags="-s -w" -o $(BUILD_DIR)/$(BINARY_NAME)-linux-arm64 $(CMD_PKG)
	GOOS=darwin GOARCH=amd64 $(GO) build -trimpath -ldflags="-s -w" -o $(BUILD_DIR)/$(BINARY_NAME)-darwin-amd64 $(CMD_PKG)
	GOOS=darwin GOARCH=arm64 $(GO) build -trimpath -ldflags="-s -w" -o $(BUILD_DIR)/$(BINARY_NAME)-darwin-arm64 $(CMD_PKG)
	GOOS=windows GOARCH=amd64 $(GO) build -trimpath -ldflags="-s -w" -o $(BUILD_DIR)/$(BINARY_NAME)-windows-amd64.exe $(CMD_PKG)
	GOOS=freebsd GOARCH=amd64 $(GO) build -trimpath -ldflags="-s -w" -o $(BUILD_DIR)/$(BINARY_NAME)-freebsd-amd64 $(CMD_PKG)
	@echo "Cross-compilation complete in $(BUILD_DIR)/"

## install: Install the CLI binary into GOBIN (or GOPATH/bin)
.PHONY: install
install:
	@echo "Installing CLI binary..."
	$(GO) install $(CMD_PKG)

## run: Build and run the CLI binary (pass arguments via ARGS)
.PHONY: run
run: build
	@$(BUILD_DIR)/$(BINARY_NAME) $(ARGS)

## tidy: Clean up and download Go module dependencies
.PHONY: tidy
tidy:
	@echo "Tidying Go modules..."
	$(GO) mod tidy

## fmt: Format Go source files
.PHONY: fmt
fmt:
	@echo "Formatting Go source files..."
	$(GO) fmt $(GO_PACKAGES)

## fmt/check: Fail if any Go file is not gofmt-formatted
.PHONY: fmt/check
fmt/check:
	@unformatted=$$(gofmt -l $(GO_DIRS)); \
	if [ -n "$$unformatted" ]; then \
		echo "Unformatted Go files:"; echo "$$unformatted"; exit 1; \
	fi
	@echo "Go formatting is clean."

## vet: Run go vet on CLI and internal packages
.PHONY: vet
vet:
	@echo "Running go vet..."
	$(GO) vet $(GO_PACKAGES)

## lint: Run golangci-lint
.PHONY: lint
lint:
	@echo "Running linter..."
	golangci-lint run $(GO_PACKAGES)

## test: Run all unit tests with the race detector
.PHONY: test
test:
	@echo "Running tests..."
	$(GO) test -v -race ./...

## test/short: Run all unit tests without the race detector
.PHONY: test/short
test/short:
	@echo "Running tests..."
	$(GO) test ./...

## test/cover: Run tests and generate an HTML coverage report
.PHONY: test/cover
test/cover:
	@echo "Running tests with coverage..."
	$(GO) test -coverprofile=coverage.out ./...
	$(GO) tool cover -html=coverage.out

## sqlc: Regenerate sqlc code from internal/store/schema.sql and query.sql
.PHONY: sqlc
sqlc:
	@echo "Generating sqlc code..."
	cd internal/store && sqlc generate

## clean: Remove build outputs, coverage files, and Go build cache entries
.PHONY: clean
clean:
	@echo "Cleaning build artifacts..."
	@rm -rf $(BUILD_DIR)
	@rm -f coverage.out
	@$(GO) clean
