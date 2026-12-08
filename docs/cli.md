# Command line

`cryptomap` is one binary. `cryptomap <command> --help` prints the full text for each command; this page shows what there is and how the scan commands fit together.

| Command | What it does |
|---|---|
| `cryptomap scan domain <root>` | Probe the TLS, SSH and mail endpoints of a domain |
| `cryptomap scan aws <account-id>` | Read the KMS keys, certificates and TLS policies of an AWS account |
| `cryptomap scan repo <target>` | Find cryptography in source code, configuration and dependencies |
| `cryptomap scan all --config scan.yaml` | Scan several of the above into one report |
| `cryptomap serve` | Run the web server and the background scan jobs |
| `cryptomap migrate up\|down\|status` | Database migrations |
| `cryptomap admin create-user\|reset-password` | User administration |
| `cryptomap version` | Version and commit |

Configuration comes from `CRYPTOMAP_*` environment variables, all listed in [`.env.example`](../.env.example). The scan commands need none: every variable they read has a default.

## What every scan command shares

| Flag | Meaning |
|---|---|
| `--format table\|json\|cbom\|csv` | `table` (default) is for people. `json` is the full inventory ([output-schema.md](output-schema.md)). `cbom` is a CycloneDX 1.6 cryptography bill of materials. `csv` is the findings with a header row |
| `--out file` | Write the report to a file instead of standard output. Logs always go to standard error |
| `--fail-on <severity\|rule id>` | Exit 2 when a finding has that severity or worse (`critical`, `high`, `medium`, `low`, `info`), or that rule id (such as `pq.kex.classical-only`). Repeat it or separate values with commas |
| `--db` | Also store the scan in the database at `CRYPTOMAP_DATABASE_URL`, where the dashboard shows it. On by default when that variable is set; `--db=false` prints the report only. Not on `scan all` |
| `--push` | Also send the scan to a Cryptomap server, which stores it for its dashboard. See [Sending a scan to a server](#sending-a-scan-to-a-server). Not on `scan all`, and not together with `--db` |

Exit codes:

| Code | Meaning |
|---|---|
| 0 | The scan ran. There may be findings, and errors for single hosts, regions or repositories |
| 1 | The scan could not run, or it found nothing and had errors |
| 2 | The scan ran and a finding matched `--fail-on` |

Nothing a scan command does writes to what it scans.

## `scan domain`

```bash
# Discover the subdomains of example.com and probe them
cryptomap scan domain example.com --i-own-this

# Probe only the listed hosts, and keep the JSON report
cryptomap scan domain example.com --i-own-this --hosts hosts.txt --format json --out report.json

# In CI: fail the job on a high or critical finding
cryptomap scan domain example.com --i-own-this --fail-on high
```

The scan opens real connections, so it runs only with `--i-own-this`: your statement that you own, or are authorized to assess, every host scanned.

| Flag | Meaning |
|---|---|
| `--hosts file` | Hosts to probe, one `host` or `host:port` per line. Replaces discovery |
| `--discover` | Find subdomains in certificate transparency logs. On without `--hosts`, off with it |
| `--ports 443,8443` | Ports for hosts given without one. Default: `CRYPTOMAP_SCAN_PORTS` |

## `scan aws`

```bash
# With the credentials the AWS SDK finds by default (environment, shared config, SSO, instance role)
cryptomap scan aws 123456789012

# A named profile, two regions, JSON to a file
cryptomap scan aws 123456789012 --profile audit --regions eu-west-1,us-east-1 --format json --out aws.json

# Assume the read-only role in another account, and gate on findings
cryptomap scan aws 123456789012 \
  --role-arn arn:aws:iam::123456789012:role/cryptomap-readonly --external-id 7f3c9a \
  --fail-on high
```

It lists KMS keys, ACM and IAM certificates, load balancer listeners with their TLS policies, CloudFront distributions and API Gateway custom domains. Every call is a read. The actions it needs are in [`deploy/aws/readonly-policy.json`](../deploy/aws/readonly-policy.json): attach that policy to the user or role you scan with.

| Flag | Meaning |
|---|---|
| `--profile name` | A profile of the shared AWS config files. Default: the SDK's credential chain |
| `--role-arn arn` | A role to assume with those credentials |
| `--external-id id` | The external id the role's trust policy asks for. Needs `--role-arn` |
| `--regions list` | `all` (every region enabled for the account) or a list. Default: `CRYPTOMAP_AWS_REGIONS`. With `--db`, a scan of a list of regions is stored as partial, so findings in the other regions stay open |

There is no `--i-own-this`. The scan refuses to start unless the credentials belong to `<account-id>`, and being able to read the account is the proof. A region that fails is listed under errors and the others are still read.

## `scan repo`

```bash
# The directory you are in
cryptomap scan repo .

# One GitHub repository: cloned, scanned, and the clone deleted
cryptomap scan repo github.com/acme/payments --format json --out code.json

# Every repository of an organization the token can see
CRYPTOMAP_GITHUB_TOKEN=... cryptomap scan repo github.com/acme --fail-on pq.code.asym-call
```

It runs the Cryptomap rule pack with Semgrep and reads the dependency manifests (`go.mod`, npm, pnpm and yarn lock files, `requirements*.txt`, `poetry.lock`, `pom.xml`, Gradle files). The report has each use of a quantum-vulnerable algorithm with its file and line, and each crypto library whose version has no post-quantum support.

- **Needs** Semgrep (`CRYPTOMAP_SEMGREP_BIN`, default `semgrep`) and, for GitHub targets, git (`CRYPTOMAP_GIT_BIN`). The Docker image has both, with Semgrep pinned to the version the rules are tested with.
- **Private repositories** need `CRYPTOMAP_GITHUB_TOKEN`: a token with read-only access to repository contents. The token is never a flag, so it does not end up in shell history or process lists. Git's credential helpers are switched off for the clone, so nothing else on the machine is used to sign in.
- **With `--db`, a directory is stored under its full path** (and GitHub names in lower case on the server), so two directories are never one source.
- **Snippets are redacted:** values that look like secrets are removed before anything is printed or stored.
- **Memory:** `CRYPTOMAP_SEMGREP_JOBS` (default 1) and `CRYPTOMAP_SEMGREP_MAX_MEMORY_MB` bound a Semgrep run.

There is no `--i-own-this`: the scan reads code you can already read, and connects to nothing the code names.

## `scan all`

```bash
cryptomap scan all --config scan.yaml --i-own-this
cryptomap scan all --config scan.yaml --i-own-this --format cbom --out cbom.json
```

Scans everything in the config file and builds **one** inventory from all of it, so what two sources say about the same thing meets:

- A certificate served by an endpoint and listed by ACM is one asset, with evidence from both.
- An endpoint whose name points at a load balancer is linked to it, and takes its owner tag.

`scan.yaml`:

```yaml
domains:                       # each as `scan domain`
  - name: example.com
    hosts:                     # optional: replaces discovery
      - www.example.com
      - api.example.com:8443
    ports: [443, 8443]         # optional: default CRYPTOMAP_SCAN_PORTS
    discover: true             # optional: default true without hosts, false with them
aws:                           # each as `scan aws`
  - account: "123456789012"    # quoted, so a leading zero is kept
    profile: audit             # optional
    role_arn: arn:aws:iam::123456789012:role/cryptomap-readonly   # optional
    external_id: 7f3c9a        # optional, with role_arn
repos:                         # each as `scan repo`
  - .
  - github.com/acme
```

- A key the file does not know is an error, so a misspelt one does not silently scan less.
- `--i-own-this` is required when the file lists a domain, and covers every host scanned.
- Secrets do not belong in the file. The GitHub token is `CRYPTOMAP_GITHUB_TOKEN`; AWS credentials come from the SDK's chain or a profile.
- A target that cannot be scanned at all (credentials refused, a repository that does not exist) is listed under `errors` with source `scan`, and the others are still scanned.
- In the JSON report `scan.target_kind` is `all` and `scan.target` lists the targets.
- The result is not stored in the database, and there is no `--db`: a stored scan run belongs to one source. To fill the dashboard, use the per-source commands or add the sources there.

## Sending a scan to a server

`--push` sends what the scan observed to a Cryptomap server, for hosts, accounts and repositories the server cannot reach itself (a CI job, an internal network).

```sh
export CRYPTOMAP_SERVER_URL=https://cryptomap.example.com
export CRYPTOMAP_API_TOKEN=cmt_...   # from the dashboard: Settings, scope "push"
cryptomap scan repo . --push --fail-on high
```

- Create the token on the server's **Settings** page with the `push` scope. It is shown once. Keep it in the CI system's secret store, not in a file in the repository.
- The server classifies and scores the observations with its own rules and stores them as a scan run of the source (created when it is new) in the token's organization. The report printed locally is scored by the CLI's rules, so the two can differ when the versions do.
- A domain created by a push is not verified: the server shows its results but does not scan it itself until the TXT record or the file is verified.
- The server must be reached over `https`. Plain `http` is accepted only for `localhost` and loopback addresses. A redirect is not followed.
- When the push fails the report is still written and the command exits 1. `CRYPTOMAP_PUSH_TIMEOUT` (2m) bounds the request; the server refuses a scan larger than its `CRYPTOMAP_HTTP_MAX_PUSH_BYTES`.
- The server refuses (409) a scan that started before one it already holds for the same source, so a late upload cannot close findings a newer scan reported. Re-run the scan.
- With `--push` the scan is not also written to `CRYPTOMAP_DATABASE_URL`.

## The same scans from the dashboard

`cryptomap serve` runs these scans as background jobs. On the Sources page:

- **Domain:** add it, publish the TXT record shown, verify, scan. Without access to the DNS settings (a host name from a hosting provider, for example `myapp.vercel.app`), serve the file shown at `/.well-known/cryptomap-verify.txt` instead; such a source is scanned as that one host, without subdomain discovery.
- **AWS account:** give the account id, the ARN of a role Cryptomap can assume and its external id. The page links the policy JSON to attach to that role. The server never uses its own AWS identity's permissions on your account: it only assumes the role you name.
- **GitHub organization or repository:** give `github.com/<org>` or `github.com/<org>/<repo>` and, for private repositories, a read-only token.

Role, external id and token are stored encrypted and are never shown again. The server does not use `CRYPTOMAP_GITHUB_TOKEN` for these scans; each source is read with its own token only.
