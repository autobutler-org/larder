# Written for GNU Make 3.81, the version macOS ships: no .ONESHELL and no
# .SHELLFLAGS, so a recipe that spans lines joins them with backslashes.
SHELL := /bin/bash
.DEFAULT_GOAL := help
.NOTPARALLEL:
.SILENT: # use make --trace to print commands

ifndef VERBOSE
MAKEFLAGS += --no-print-directory
endif

# The Go version is pinned once, on the go line of go.mod.
GO_VERSION := $(shell awk '$$1 == "go" { print $$2; exit }' go.mod)
export GOTOOLCHAIN := go$(GO_VERSION)+auto
export GOPROXY ?= https://proxy.golang.org,direct
GO := $(shell command -v go)

ifneq ($(filter-out help,$(or $(MAKECMDGOALS),help)),)
ifeq ($(GO),)
$(error go is not on PATH. Install Go from https://go.dev/dl (any Go 1.21 or newer downloads the pinned go$(GO_VERSION) toolchain), then run `make setup`)
endif
endif

EXE ?= ./build/larder
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.date=$(DATE)

# The services in compose.yaml.
export POSTGRES_PORT ?= 15432
export S3_PORT ?= 17070
TEST_DATABASE_URL := postgres://larder:larder@127.0.0.1:$(POSTGRES_PORT)/larder?sslmode=disable
# The speed of the upstream in test/large-pull, in MB/s.
LARGE_PULL_RATE ?= 6
TEST_S3_URL := http://larder:larder-secret@127.0.0.1:$(S3_PORT)

MEMORY_TEST := TestSixteenLargeUploadsStayWithinMemory

# The conformance suite of the OCI distribution specification, v1.1.1. It is a
# test package, so it cannot be a tool in go.mod. Go's checksum database
# vouches for what this version is.
CONFORMANCE := github.com/opencontainers/distribution-spec/conformance@v0.0.0-20250123160558-a139cc423184

##@ General

.PHONY: help
help: ## Show this help
	awk 'BEGIN { FS = ":.*## " } /^##@/ { printf "\n%s\n", substr($$0, 5) } /^[a-zA-Z0-9_\/-]+:.*## / { printf "  %-16s %s\n", $$1, $$2 }' Makefile

.PHONY: setup
setup: ## Download modules and build the dev tools pinned in go.mod
	$(GO) mod download
	$(GO) build tool
	echo "Ready. Run \`make help\` to see the targets."

##@ Build

.PHONY: build
build: ## Build a static ./build/larder with the version stamped in
	mkdir -p ./build
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(EXE) ./cmd/larder

.PHONY: build/linux
build/linux: ## Build static Linux binaries for amd64 and arm64
	mkdir -p ./build
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o ./build/larder-linux-amd64 ./cmd/larder
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o ./build/larder-linux-arm64 ./cmd/larder

# What this machine's Docker runs. GOARCH would be that of a cross build.
IMAGE_ARCH := $(if $(filter arm64 aarch64,$(shell uname -m)),arm64,amd64)
# What test/kind upgrades from: the newest release before this commit, or the
# commit before it while there is none.
PREVIOUS ?= $(shell git describe --tags --abbrev=0 --match 'v*' HEAD^ 2>/dev/null || git rev-parse HEAD^)

.PHONY: image
image: build/linux check/docker ## Build the image larder:test for this machine
	docker buildx build --quiet --file deploy/image/Dockerfile --platform linux/$(IMAGE_ARCH) --provenance=false --load --tag larder:test .

.PHONY: image/previous
image/previous: check/docker ## Build the image larder:previous from the commit or tag PREVIOUS
	rm -rf ./build/previous && mkdir -p ./build/previous/build
	git archive '$(PREVIOUS)' | tar -x -C ./build/previous
	CGO_ENABLED=0 GOOS=linux GOARCH=$(IMAGE_ARCH) $(GO) -C ./build/previous build -trimpath -ldflags '-X main.version=$(PREVIOUS)' -o ./build/larder-linux-$(IMAGE_ARCH) ./cmd/larder
	docker buildx build --quiet --file deploy/image/Dockerfile --platform linux/$(IMAGE_ARCH) --provenance=false --load --tag larder:previous ./build/previous

.PHONY: check/docker
check/docker:
	docker info >/dev/null 2>&1 || { echo "Docker is not running. Start Docker Desktop or the docker daemon, then try again."; exit 1; }

.PHONY: package
package: build/linux ## Pack the Linux archives and the chart into ./build/dist
	command -v helm >/dev/null || { echo "helm is not on PATH. Install it from https://helm.sh, then try again."; exit 1; }
	rm -rf ./build/dist
	./deploy/linux/package.sh '$(patsubst v%,%,$(VERSION))' ./build/dist
	helm package deploy/chart/larder --destination ./build/dist

.PHONY: clean
clean: ## Remove build output
	rm -rf ./build

##@ Test

.PHONY: test
test: ## Run the tests; those that need Postgres and S3 are skipped unless their variables are set
	$(GO) test ./...
	[ -n "$$LARDER_TEST_DATABASE_URL" ] && [ -n "$$LARDER_TEST_S3_URL" ] || \
		echo "Skipped the tests that need Postgres and S3. To run them: make services/up test/services"

.PHONY: test/race
test/race: ## Run the tests under the race detector
	$(GO) test -race ./...

.PHONY: test/services
test/services: ## Run every test, with Postgres and S3 (first: make services/up)
	LARDER_TEST_DATABASE_URL='$(TEST_DATABASE_URL)' LARDER_TEST_S3_URL='$(TEST_S3_URL)' $(GO) test -race -count=1 -skip '^$(MEMORY_TEST)$$' ./...
	# Alone, since it keeps every processor busy and other tests watch the clock.
	LARDER_TEST_DATABASE_URL='$(TEST_DATABASE_URL)' LARDER_TEST_S3_URL='$(TEST_S3_URL)' $(GO) test -v -count=1 -run '^$(MEMORY_TEST)$$' ./internal/store

.PHONY: services/up
services/up: ## Start the test Postgres and S3 server from compose.yaml in the background
	docker info >/dev/null 2>&1 || { echo "Docker is not running. Start Docker Desktop or the docker daemon, then try again."; exit 1; }
	docker compose up --detach --wait

.PHONY: services/down
services/down: ## Remove the test Postgres and S3 server with their data
	docker compose down --volumes

.PHONY: test/docker
test/docker: ## Pull and push with the real docker, buildx, helm and cosign (Linux only, after make services/up; CI runs it)
	[ "$$(uname)" = Linux ] || { echo "Docker Desktop cannot reach a loopback address on this machine. Run this on Linux; CI does."; exit 1; }
	docker info >/dev/null 2>&1 || { echo "Docker is not running. Start the docker daemon, then try again."; exit 1; }
	for tool in helm cosign; do command -v $$tool >/dev/null || { echo "$$tool is not on PATH. Install it, then try again."; exit 1; }; done
	LARDER_TEST_DOCKER=1 LARDER_TEST_DATABASE_URL='$(TEST_DATABASE_URL)' LARDER_TEST_S3_URL='$(TEST_S3_URL)' $(GO) test -count=1 -run 'TestDocker|TestHelmAndCosign' ./internal/server

.PHONY: test/pub
test/pub: ## Get packages with the real dart, or those of PROJECT=<directory> from pub.dev (after make services/up)
	command -v dart >/dev/null || { echo "dart is not on PATH. Install the Dart or Flutter SDK, then try again."; exit 1; }
	LARDER_TEST_DART=1 LARDER_TEST_PUB_PROJECT='$(abspath $(PROJECT))' LARDER_TEST_DATABASE_URL='$(TEST_DATABASE_URL)' LARDER_TEST_S3_URL='$(TEST_S3_URL)' $(GO) test -v -count=1 -run '$(if $(PROJECT),TestPubProject,TestDart)' ./internal/server

.PHONY: test/conformance
test/conformance: ## Run the OCI distribution conformance suite against larder (after make services/up; needs the network once)
	mkdir -p ./build
	dir="$$($(GO) mod download -json $(CONFORMANCE) | sed -n 's/^.*"Dir": "\(.*\)".*$$/\1/p')" && [ -n "$$dir" ] && \
		$(GO) -C "$$dir" test -c -o "$(CURDIR)/build/conformance.test" .
	LARDER_TEST_CONFORMANCE='$(CURDIR)/build/conformance.test' LARDER_TEST_DATABASE_URL='$(TEST_DATABASE_URL)' LARDER_TEST_S3_URL='$(TEST_S3_URL)' $(GO) test -count=1 -run TestConformance ./internal/server

.PHONY: test/github-login
test/github-login: ## Log in with a real GitHub Actions token and pull (only in a job with id-token: write, after make services/up)
	[ -n "$$ACTIONS_ID_TOKEN_REQUEST_URL" ] || { echo "GitHub gives no tokens here. Run this in a GitHub Actions job with the permission id-token: write; CI does."; exit 1; }
	LARDER_TEST_GITHUB_LOGIN=1 LARDER_TEST_DATABASE_URL='$(TEST_DATABASE_URL)' LARDER_TEST_S3_URL='$(TEST_S3_URL)' $(GO) test -v -count=1 -run '^TestGitHubLogin$$' ./internal/server

.PHONY: test/docker-hub
test/docker-hub: ## Check against Docker Hub itself that the tag watch uses no pulls (needs the network, no Docker)
	LARDER_TEST_DOCKER_HUB=1 $(GO) test -v -count=1 -run TestDockerHubCountsNoPulls ./internal/upstream

.PHONY: test/large-pull
test/large-pull: ## Pull an uncached 2 GiB layer from a slow upstream with Docker and containerd, in about 7 minutes (Linux only, after make services/up)
	[ "$$(uname)" = Linux ] || { echo "This needs a Docker daemon and containerd on this machine. Run it on Linux, or in CI: gh workflow run check.yml --ref <branch>"; exit 1; }
	docker info >/dev/null 2>&1 || { echo "Docker is not running. Start the docker daemon, then try again."; exit 1; }
	LARDER_TEST_LARGE_PULL_RATE='$(LARGE_PULL_RATE)' LARDER_TEST_DATABASE_URL='$(TEST_DATABASE_URL)' LARDER_TEST_S3_URL='$(TEST_S3_URL)' $(GO) test -v -count=1 -timeout 30m -run TestLargePull ./internal/server

.PHONY: test/go
test/go: ## Download the modules of PROJECT=<directory> from the public servers through larder (first: make services/up)
	LARDER_TEST_GO_PROJECT='$(abspath $(or $(PROJECT),.))' LARDER_TEST_DATABASE_URL='$(TEST_DATABASE_URL)' LARDER_TEST_S3_URL='$(TEST_S3_URL)' \
		$(GO) test -count=1 -timeout=15m -v -run '^TestGoProject$$' ./internal/server

.PHONY: test/debian
test/debian: build/linux check/docker ## Install the archive on Debian with systemd as docs/linux.md says, and pull through it (needs Docker and the network)
	LARDER_TEST_DEBIAN=1 $(GO) test -v -count=1 -timeout 10m -run '^TestDebian$$' ./deploy

.PHONY: test/kind
test/kind: image image/previous ## Install, scale, kill and upgrade the chart in kind while clients pull and push (needs Docker, kind, helm, kubectl and the network)
	for tool in kind helm kubectl; do command -v $$tool >/dev/null || { echo "$$tool is not on PATH. Install it, then try again."; exit 1; }; done
	chart='$(CURDIR)/build/previous/deploy/chart/larder'; [ -d "$$chart" ] || chart='$(CURDIR)/deploy/chart/larder'; \
		LARDER_TEST_KIND=1 LARDER_TEST_IMAGE=larder:test LARDER_TEST_PREVIOUS_IMAGE=larder:previous LARDER_TEST_PREVIOUS_CHART="$$chart" \
		$(GO) test -v -count=1 -timeout 25m -run '^TestKind$$' ./deploy

.PHONY: test/alerts
test/alerts: ## Test the alerts and the outside check with Prometheus (Linux, or with promtool, prometheus and blackbox_exporter on PATH; after make services/up)
	LARDER_TEST_ALERTS=1 LARDER_TEST_DATABASE_URL='$(TEST_DATABASE_URL)' LARDER_TEST_S3_URL='$(TEST_S3_URL)' $(GO) test -v -count=1 -timeout 10m -run '^(TestAlertRules|TestOutsideCheck)$$' ./deploy

##@ Check

.PHONY: check
check: check/format check/tidy check/generate check/lint test ## Run every check but the vulnerability scan; changes no files

.PHONY: check/format
check/format: ## Fail if any Go file is unformatted
	$(GO) tool golangci-lint fmt --diff || { echo "Run \`make format\` and commit the result."; exit 1; }

.PHONY: check/tidy
check/tidy: ## Fail if go.mod or go.sum is not tidy
	$(GO) mod tidy -diff || { echo "Run \`make tidy\` and commit the result."; exit 1; }

.PHONY: check/generate
check/generate: ## Fail if the generated database code is stale
	$(GO) tool sqlc diff || { echo "Run \`make generate\` and commit the result."; exit 1; }

.PHONY: check/lint
check/lint: ## Lint
	$(GO) tool golangci-lint run ./...

.PHONY: check/vuln
check/vuln: ## Scan for known vulnerabilities (needs the network)
	$(GO) tool govulncheck ./...

##@ Change files

.PHONY: format
format: ## Format the Go files
	$(GO) tool golangci-lint fmt

.PHONY: generate
generate: ## Generate the database code from the SQL
	$(GO) tool sqlc generate

.PHONY: tidy
tidy: ## Tidy go.mod and go.sum
	$(GO) mod tidy
