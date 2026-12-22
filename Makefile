# STIT - build, test and acceptance targets.
#
#   make build        Go services and the Rust agent/connector/sandbox
#   make test         every Go and Rust test
#   make acceptance   the T01-T16 acceptance scenarios, with a measured report
#   make ui           console UI: type check, tests, production build
#
# PostgreSQL-backed tests run when STIT_TEST_DATABASE_URL is set, e.g.
#   STIT_TEST_DATABASE_URL="postgres:///stit_test?host=/tmp" make test

GO      ?= go
CARGO   ?= cargo
PNPM    ?= pnpm
REPORT  ?= $(CURDIR)/.lab/report

.PHONY: modules build build-go build-agent test test-go test-agent acceptance lint ui terraform

build: build-agent build-go

build-go:
	$(GO) build -o bin/ ./cmd/...

build-agent:
	cd agent && $(CARGO) build --workspace

# The lab tests start the real connector, so it is built first.
test: test-agent test-go

test-go: build-agent
	$(GO) test -race -count=1 ./...

test-agent:
	cd agent && $(CARGO) test --workspace

# The acceptance scenarios of the specification (chapter 12). T04 is the
# sandbox test and needs Linux; on other systems it compiles to nothing and
# is reported as not run.
acceptance: build-agent
	mkdir -p $(REPORT)
	STIT_REPORT_DIR=$(REPORT) $(GO) test -count=1 -v -run 'TestT[0-9][0-9]|TestScenariosPerProfile' \
		./internal/lab/ ./internal/control/ ./internal/gateway/ | tee $(REPORT)/go.log
	cd agent && $(CARGO) test -p stit-sandbox --test t04_takeover -- --nocapture | tee $(REPORT)/t04.log
	@echo "report: $(REPORT)"

modules:
	cd extauthz && $(GO) vet ./... && $(GO) test -count=1 ./...
	cd sqlproxy && $(GO) vet ./... && $(GO) test -count=1 ./...
	cd hsm && $(GO) vet ./... && $(GO) test -count=1 ./...

terraform:
	cd terraform && $(GO) vet ./... && $(GO) test -count=1 ./...

lint:
	test -z "$$(gofmt -l cmd internal examples test)"
	$(GO) vet ./...
	cd agent && $(CARGO) fmt --all --check && $(CARGO) clippy --workspace --all-targets -- -D warnings

ui:
	cd ui && $(PNPM) install --frozen-lockfile && $(PNPM) typecheck && $(PNPM) test && $(PNPM) build
