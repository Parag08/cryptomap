# Benchmarks

Measurements against the performance targets in [PRD-phase1.md](PRD-phase1.md) §6. Add a dated row when a number is measured again.

## External scan of 500 hosts

**Target:** under 10 minutes at default concurrency. **Result:** 1 min 21 s to 1 min 27 s.

`make test-load` runs `cryptomap scan domain load.test --i-own-this --hosts <500 hosts> --db=false --format json` with every scan setting at its default (`CRYPTOMAP_SCAN_CONCURRENCY=32`, `CRYPTOMAP_SCAN_RATE_PER_HOST=2`, `CRYPTOMAP_SCAN_TIMEOUT=10s`) and fails if the scan takes longer than 10 minutes, if an answering host is missing from the report, or if a silent host has no scan error. The `load` job in CI runs it on every pull request.

The hosts are Go TLS servers (TLS 1.2 and 1.3, one ECDSA P-256 certificate) on 500 loopback addresses, so each is a host of its own for the per-host rate limit. Each connection is delayed by a set latency before the server answers. A "silent" host accepts the connection and never answers, so the probe of it runs into the timeout.

| Date | Machine | Latency per connection | Silent hosts | Time | Endpoints | Scan errors |
|---|---|---|---|---|---|---|
| 2026-12-07 | 8 vCPU Xeon, 31 GB, Linux 6.8 | 0 ms | 0 | 1 min 20 s | 500 | 0 |
| 2026-12-07 | same | 50 ms (the default of the test) | 25 | 1 min 21 s | 475 | 25 |
| 2026-12-07 | same | 200 ms | 250 | 1 min 27 s | 250 | 250 |

Change the scenario with `LOAD_HOSTS`, `LOAD_SILENT`, `LOAD_LATENCY_MS` and `LOAD_LIMIT_SECONDS`.

What this does not measure:

- **The internet.** Loopback has no packet loss, and all 500 servers answer alike. A host that drops packets on a filtered port costs one timeout per port.
- **One port per host.** The host list names each host's port. Without a port, a host is probed on every port in `CRYPTOMAP_SCAN_PORTS` (three by default).
- **Subdomain discovery** from certificate transparency and DNS, which `--hosts` replaces. Its time depends on crt.sh.
- **SSH and SMTP** probes.
- **Storing the scan** in Postgres (`--db=false`).

## AWS account with 10 regions

**Target:** under 5 minutes. Not measured: no test has run against a real AWS account (see [ROADMAP.md](ROADMAP.md#phase-1-status)).

## Repository of 1M lines

**Target:** under 5 minutes. Not measured. The time is Semgrep's; the sample repositories under `test/repos/` are a few hundred lines each.
