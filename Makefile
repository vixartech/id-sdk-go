GO_MODULES_DOWNLOAD_MODE ?= readonly
BIN_PATH ?= $(CURDIR)/.bin
GOLANGCI_LINT_VERSION ?= v2.10.1
GOVULNCHECK_VERSION ?= v1.7.0
GOLANGCI_LINT_CONFIG ?= .golangci.yml
GOLANGCI_LINT ?= $(BIN_PATH)/golangci-lint
GOVULNCHECK ?= $(BIN_PATH)/govulncheck

go/format go/lint go/vuln bin/golangci-lint bin/govulncheck: export GOTOOLCHAIN ?= go1.26.12

.PHONY: check go/architecture go/format go/lint go/test go/test/race go/test/cover go/vuln go/vendor
check: go/lint go/test/race

go/architecture:
	@set -e; modules="$$(go list -mod=$(GO_MODULES_DOWNLOAD_MODE) -deps -test -f '{{with .Module}}{{if not .Main}}{{.Path}}{{end}}{{end}}' ./...)"; \
	if echo "$$modules" | grep -i '^github.com/vixartech/'; then echo 'The SDK must build independently of other Vixar repositories'; exit 1; fi

go/format: bin/golangci-lint
	$(GOLANGCI_LINT) fmt --config $(GOLANGCI_LINT_CONFIG) ./...

go/lint: go/architecture bin/golangci-lint
	go vet ./...
	go mod verify
	$(GOLANGCI_LINT) run --allow-serial-runners --config $(GOLANGCI_LINT_CONFIG) --modules-download-mode=$(GO_MODULES_DOWNLOAD_MODE) ./...

go/test:
	go test ./...

go/test/race:
	go test -race ./...

go/test/cover:
	@set -e; profile=$$(mktemp); trap 'rm -f "$$profile"' EXIT; \
	go test -coverprofile="$$profile" ./...; go tool cover -func="$$profile"

go/vuln: bin/govulncheck
	$(GOVULNCHECK) ./...

go/vendor:
	go mod tidy
	go mod vendor

.PHONY: bin/golangci-lint bin/govulncheck
bin/golangci-lint:
	@command -v "$(GOLANGCI_LINT)" >/dev/null || GOBIN="$(abspath $(BIN_PATH))" go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)

bin/govulncheck:
	@command -v "$(GOVULNCHECK)" >/dev/null || GOBIN="$(abspath $(BIN_PATH))" go install golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION)
