# Glossary

| Term | Meaning |
|---|---|
| **Organization (org)** | The customer account that owns sources, assets and findings. All data is scoped to one. |
| **Source** | Something a user connects to be scanned: a domain, an AWS account or a GitHub organization. |
| **Scan run** | One execution of a scan against one source, with status, timings, counts and errors. |
| **Collector** | Code that inspects a target and emits observations. It never classifies or scores. |
| **Observation** | One raw fact from one collector at one time, e.g. a TLS handshake result. Append-only, pruned after the retention period. |
| **Asset** | A thing that uses cryptography: endpoint, certificate, key, cloud resource, repository, code location, dependency. |
| **Natural key** | The stable identity of an asset within an organization, e.g. `host:port` or a certificate hash. |
| **Crypto use** | One use of one algorithm by one asset, for one purpose, in one context. |
| **Quantum status** | `vulnerable`, `weakened`, `safe`, `hybrid` or `unknown`. See [CLASSIFICATION.md](CLASSIFICATION.md). |
| **Hybrid** | A classical and a post-quantum algorithm combined; secure if either holds. |
| **Evidence** | The excerpt that proves a crypto use: handshake result, API field or redacted code snippet. |
| **Finding** | An actionable item produced by a rule for an asset, with a risk score, severity and wave. |
| **Rule** | A named condition that produces a finding. Declared in `data/rules.yaml`. |
| **Wave** | When a finding can be fixed: `Now` (config change), `Next` (code or library change), `Blocked` (vendor or ecosystem). |
| **Quick win** | A classical hygiene finding (expired certificate, TLS 1.0) fixable today; not a quantum issue. |
| **Risk score** | 0–100 per finding: urgency × exposure × doability × confidence. See [RISK_MODEL.md](RISK_MODEL.md). |
| **Secrecy lifetime** | How many years the data protected by an asset must stay secret. Drives urgency. |
| **Mosca ratio** | (secrecy lifetime + migration time) / years until a quantum computer. Above 1.0 the asset is already at risk. |
| **Harvest now, decrypt later** | Recording encrypted traffic today to decrypt once a quantum computer exists. |
| **Readiness score** | 0–100 for the organization: how much quantum risk remains. |
| **Achievable readiness** | The same score ignoring Blocked findings: progress on what the customer can fix today. |
| **CBOM** | Cryptography bill of materials; exported in CycloneDX 1.6. |
| **SPKI** | Subject Public Key Info: the public key part of a certificate. Its hash identifies a key. |
| **Registry** | `data/algorithms.yaml`: every known algorithm, its aliases and its quantum status. |
