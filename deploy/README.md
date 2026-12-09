# `deploy`

Deployment, container image, reverse proxy, database backup, AWS IAM policy, and VM provisioning artifacts for Cryptomap. See [`docs/deploy.md`](../docs/deploy.md) for the full operational guide.

## Topology (`docker-compose.yml`)

The root [`docker-compose.yml`](../docker-compose.yml) runs four services on a fixed `172.28.5.0/24` subnet sized for a 1 GB VM:

| Service | Image / Build | Role & key settings |
|---|---|---|
| `proxy` | `caddy:2` | TLS front door on ports `80`/`443` mounting `deploy/caddy/Caddyfile` read-only. Proxies to `cryptomap:8080`. |
| `cryptomap` | `deploy/docker/Dockerfile` | Runs `/usr/local/bin/cryptomap serve` with read-only rootfs, `cap_drop: [ALL]`, `no-new-privileges:true`, `/tmp` on `scan_tmp` volume, and `/readyz` healthcheck. |
| `migrate` | `deploy/docker/Dockerfile` | One-shot `cryptomap migrate up`; `cryptomap` waits for it to succeed. |
| `postgres` | `postgres:16` | Tuned for 1 GB host (`mem_limit: 384m`, `shared_buffers=128MB`, `max_connections=30`), exposed only on `127.0.0.1:${POSTGRES_HOST_PORT:-5432}`. |

`CRYPTOMAP_HTTP_TRUSTED_PROXIES` is pinned to `172.28.5.0/24` so only `proxy` may supply `X-Forwarded-For` for login rate limiting.

## Directory map

### `docker/Dockerfile`
Multi-stage, multi-arch (`linux/amd64`, `linux/arm64`) container build (build context is the repository root):
- **Build stage (`golang:1.26-alpine`)**: cross-compiles a static `CGO_ENABLED=0` binary of `./cmd/cryptomap` with embedded UI assets, migrations, and config defaults (`VERSION` and `COMMIT` build args).
- **Runtime stage (`alpine:3.22`)**: installs `ca-certificates`, `git`, `python3`, and pinned `semgrep==1.188.0` in `/opt/semgrep` (linked to `/usr/local/bin/semgrep`). Runs as non-root `cryptomap` (`10001:10001`) with `HOME=/tmp`, `SEMGREP_SEND_METRICS=off`, and `PYTHONDONTWRITEBYTECODE=1`. Exposes `8080`, `ENTRYPOINT ["/usr/local/bin/cryptomap"]`, `CMD ["serve"]`.

### `caddy/Caddyfile`
TLS and reverse-proxy configuration for `proxy`:
- Listens on `{$CRYPTOMAP_SITE_ADDRESS:localhost}` (Let's Encrypt for real hostnames; local CA for `localhost` or IP addresses).
- Prefers hybrid post-quantum key exchange (`curves x25519mlkem768 x25519 secp256r1 secp384r1`) and proxies to `cryptomap:8080`.

### `backup/pg-backup.sh`
POSIX `sh` cron script that runs `docker compose exec -T postgres pg_dump -U cryptomap -d cryptomap --format=custom`.
- Required env vars: `CRYPTOMAP_DIR`, `CRYPTOMAP_BACKUP_DIR`, `CRYPTOMAP_BACKUP_KEEP_DAYS` (integer).
- Sets `umask 077`, writes to `cryptomap-<UTC>.dump.part` before atomic `mv`, removes empty/failed dumps, and deletes `cryptomap-*.dump` files older than `CRYPTOMAP_BACKUP_KEEP_DAYS`.
- Stored connector credentials remain encrypted in the dump; restoring requires the matching `CRYPTOMAP_SECRET_KEY`.

### `aws/`
- `readonly-policy.json` — least-privilege read-only IAM policy for AWS account scans (ACM, CloudFront, `ec2:DescribeRegions`, ELB/ALB listeners/policies/tags, IAM server certificates, KMS metadata/rotation/aliases/tags, and API Gateway `apigateway:GET` on `/domainnames`).
- `policy.go` (`package awspolicy`) — embeds `readonly-policy.json` as `awspolicy.ReadOnly` so the dashboard serves the exact policy tested against the AWS collector.

### `azure/`
- `create-vm.sh` — creates an Azure for Students `Standard_B2ats_v2` Ubuntu 24.04 VM (64 GB `Premium_LRS`, SSH NSG rule) in the first region with capacity among `southindia`, `westindia`, `southeastasia`, `eastasia`.
- `bootstrap-vm.sh "<deploy public key>"` — idempotent VM setup installing `docker.io` + `docker-compose-v2`, configuring a 2 GB `/swapfile`, creating `/opt/cryptomap` with a `0600` `.env`, and adding the deploy SSH key to `~/.ssh/authorized_keys`.

### `oracle/`
- `a1-retry.env.example` — template environment variables (`OCI_REGION`, `OCI_COMPARTMENT_ID`, `OCI_AD`, `OCI_SUBNET_ID`, `OCI_IMAGE_ID`, `OCI_SHAPE=VM.Standard.A1.Flex`, `OCI_OCPUS`, `OCI_MEMORY_GB`, `OCI_SSH_PUBKEY_FILE`, `OCI_DISPLAY_NAME`, `RETRY_INTERVAL_SECONDS`) for provisioning an OCI ARM instance. Copy to `a1-retry.env` locally; do not commit real OCIDs or secrets.

## Invariants & verification

- **Semgrep pin**: `SEMGREP_VERSION` in `deploy/docker/Dockerfile` (`1.188.0`) must match the version pinned in `.github/workflows/ci.yml`'s `rules` job.
- **Read-only AWS policy**: Every action in `deploy/aws/readonly-policy.json` must be read-only and cover all calls made by `internal/collector/aws`:
  ```sh
  go test -race ./internal/collector/aws/...
  ```
- **Image build check** (from repository root):
  ```sh
  docker build -f deploy/docker/Dockerfile .
  ```
