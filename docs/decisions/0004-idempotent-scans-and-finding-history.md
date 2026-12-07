# 0004 Idempotent scans, source provenance, self-contained evidence, finding history

**Decision.**

- `crypto_uses` and `findings` have unique keys and are upserted, so a re-scan never duplicates rows.
- `asset_sources` records which source reported each asset and in which run.
- A finding is resolved only by a fully successful run of a source that previously reported its asset. Partial and failed runs resolve nothing.
- `evidence` stores its own excerpt, so pruning old observations never removes what a finding is based on.
- `finding_crypto_uses` links findings to the uses behind them; `finding_events` records every status change with who, when and why.
- `readiness_snapshots` stores score history; results store the registry and rules versions and the score factors that produced them.

**Why.** The original sketch had none of these, so `first_seen` / `last_seen` could not work, a host that timed out would have "fixed" its findings, evidence would have vanished after 90 days, and auditors (one of three personas) had no trail for accepted risks.

**Cost.** More tables and a stricter store conformance suite.
