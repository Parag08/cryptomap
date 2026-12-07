# 0002 Tunable defaults in an embedded file

**Decision.** Defaults for tunables live in `internal/config/defaults.env`, embedded in the binary and overridable from the environment. `data/*.yaml` and the Semgrep rules are embedded the same way. Only the database URL, the secret key and the listen address are required, and only for `serve`. There are still no defaults in Go code.

**Why.** The original rule made about 25 variables mandatory. That works against the "populated dashboard in 15 minutes" goal and against a CLI scan that runs straight after download. A defaults file keeps every value in one reviewable place without hard-coding it.

**Cost.** A wrong default is now silent rather than a startup error, so `defaults.env` needs review like code.
