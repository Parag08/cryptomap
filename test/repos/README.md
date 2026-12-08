# Sample repositories

One small repository per language for the Semgrep rule pack (`rules/semgrep/`). Each has an `expected.yaml`: the exact matches (path, line, rule) a scan must report, no more and no fewer. `make test-rules` checks them.

They are samples to scan, not code to run: nothing here is built, and no key or secret is real. `go/` has its own `go.mod` so the main module does not compile it.

After changing a sample or a rule, review the new matches and regenerate:

    go test -tags=semgrep ./rules/ -update
