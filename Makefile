VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
PKG     := github.com/Parag08/cryptomap/internal/version
LDFLAGS := -X $(PKG).Version=$(VERSION) -X $(PKG).Commit=$(COMMIT)
FIXTURES := test/fixtures/docker-compose.yml

.PHONY: build test test-integration test-rules test-load security fuzz lint fmt generate migrate fixtures-up fixtures-verify fixtures-down

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/cryptomap ./cmd/cryptomap

test:
	go test -race ./...

# Integration tests need Docker and the scan fixtures (`make fixtures-up`).
# They carry the `integration` build tag.
test-integration:
	go test -race -tags=integration ./...

# The Semgrep rule pack: every rule's annotated cases, then the exact matches
# of each sample repository, from Semgrep itself and through the code collector. Needs Semgrep ($(SEMGREP), pinned in CI).
SEMGREP ?= semgrep
test-rules:
	$(SEMGREP) --test --metrics=off --config rules/semgrep test/semgrep/testdata
	CRYPTOMAP_SEMGREP_BIN=$(SEMGREP) go test -tags=semgrep -run 'TestSampleRepos' ./rules/
	CRYPTOMAP_SEMGREP_BIN=$(SEMGREP) go test -tags=semgrep -run 'TestSampleRepos|TestIgnoredPathsAreScanned' ./internal/collector/code/

# The PRD's 500-host external scan target, against local TLS servers at the
# default scan settings; see docs/benchmarks.md. Linux only.
test-load:
	go test -tags=load -run TestLoadExternalScan -count=1 -timeout 20m -v ./cmd/cryptomap/

# gosec on our own code (generated code and the deliberately weak samples under
# test/ are left out) and govulncheck on the dependencies. Versions as in CI.
GOSEC ?= go run github.com/securego/gosec/v2/cmd/gosec@v2.30.0
GOVULNCHECK ?= go run golang.org/x/vuln/cmd/govulncheck@v1.10.0
security:
	$(GOSEC) -quiet -exclude-generated -exclude-dir test ./...
	$(GOVULNCHECK) ./...

# Fuzzes the SSH packet parser; FUZZTIME=5m for a longer run.
FUZZTIME ?= 30s
fuzz:
	go test -run '^$$' -fuzz FuzzParseKexInit -fuzztime $(FUZZTIME) ./internal/collector/external/sshprobe

lint:
	golangci-lint run

fmt:
	golangci-lint fmt

# Regenerates internal/store/postgres/sqlcgen from migrations/ and queries/, and
# internal/web/*_templ.go from the .templ files. Needs sqlc
# (https://docs.sqlc.dev/en/stable/overview/install.html); templ is a Go tool
# pinned in go.mod. Commit the result.
generate:
	sqlc generate
	go tool templ generate

# Applies migrations to the database in CRYPTOMAP_DATABASE_URL (see .env.example).
# For local development: `docker compose up -d --wait postgres` first.
migrate: build
	./bin/cryptomap migrate up

# Scan targets for integration tests; see test/fixtures/README.md.
fixtures-up:
	docker compose -f $(FIXTURES) up -d --build --wait

# Checks each running fixture against its expected behaviour.
fixtures-verify:
	sh test/fixtures/verify.sh

fixtures-down:
	docker compose -f $(FIXTURES) down -v
