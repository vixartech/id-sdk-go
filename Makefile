GO_MODULES_DOWNLOAD_MODE ?= readonly
GOFMT_PATHS ?= $(wildcard *.go)
GOLANGCI_LINT ?= golangci-lint
GOVULNCHECK ?= govulncheck

.PHONY: check go/architecture go/lint go/test go/test/race go/test/cover go/vuln go/vendor
check: go/lint go/test/race

go/architecture:
	@set -e; modules="$$(go list -mod=$(GO_MODULES_DOWNLOAD_MODE) -deps -test -f '{{with .Module}}{{if not .Main}}{{.Path}}{{end}}{{end}}' ./...)"; \
	if echo "$$modules" | grep -i '^github.com/vixartech/'; then echo 'The SDK must build independently of other Vixar repositories'; exit 1; fi

go/lint: go/architecture
	gofmt -w $(GOFMT_PATHS)
	go vet ./...
	go mod verify
	$(GOLANGCI_LINT) run --modules-download-mode=$(GO_MODULES_DOWNLOAD_MODE) --fix ./...

go/test:
	go test ./...

go/test/race:
	go test -race ./...

go/test/cover:
	@set -e; profile=$$(mktemp); trap 'rm -f "$$profile"' EXIT; \
	go test -coverprofile="$$profile" ./...; go tool cover -func="$$profile"

go/vuln:
	$(GOVULNCHECK) ./...

go/vendor:
	go mod tidy
	go mod vendor
