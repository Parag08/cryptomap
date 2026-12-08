# Deploying Cryptomap

## Environments

| Environment | Host | Notes |
|---|---|---|
| production (interim) | Azure for Students, `Standard_B2ats_v2` (2 vCPU, 1 GB RAM + 2 GB swap), East Asia | Ubuntu 24.04, user `azureuser`, app dir `/opt/cryptomap`. Ports 22, 80, 443 open. |
| production (target) | Oracle Cloud Always Free `VM.Standard.A1.Flex`, Mumbai | Not created yet: Mumbai A1 capacity is scarce, so `deploy/oracle/a1-retry.sh` keeps retrying. Switch by changing the `DEPLOY_*` secrets. Note it is **arm64**: add `linux/arm64` to the build platforms. |

## Deploying on one server by hand

This is the whole deploy for a single VPS, without the workflow below. It needs Docker with the Compose plugin, ports 80 and 443 open, and 1 GB of RAM (plus swap; `deploy/azure/bootstrap-vm.sh` sets up both on Ubuntu).

```bash
sudo install -d -o "$USER" -m 750 /opt/cryptomap && cd /opt/cryptomap
ref=v0.1.0   # the release to run, from https://github.com/Parag08/cryptomap/releases
base=https://raw.githubusercontent.com/Parag08/cryptomap/$ref
mkdir -p deploy/caddy deploy/backup
curl -fsSLo docker-compose.yml "$base/docker-compose.yml"
curl -fsSLo deploy/caddy/Caddyfile "$base/deploy/caddy/Caddyfile"
curl -fsSLo deploy/backup/pg-backup.sh "$base/deploy/backup/pg-backup.sh"

( umask 077; cat > .env <<EOF
CRYPTOMAP_IMAGE=ghcr.io/parag08/cryptomap:${ref#v}
CRYPTOMAP_SECRET_KEY=$(openssl rand -base64 32)
POSTGRES_PASSWORD=$(openssl rand -hex 24)
CRYPTOMAP_SITE_ADDRESS=cryptomap.example.com
EOF
)

docker compose up -d --no-build --wait
docker compose exec cryptomap cryptomap admin create-user --email you@example.com
```

- `CRYPTOMAP_SITE_ADDRESS` is the hostname whose DNS record points at the server. Then open `https://<that hostname>/login`.
- The last command creates the first user; the password is read from the prompt, never a flag.
- If the image is private, run `docker login ghcr.io` first, with a token that has `read:packages`.
- Every other setting has a default; [`.env.example`](../.env.example) lists them all.

### TLS and post-quantum key exchange

`deploy/caddy/Caddyfile` puts the hybrid group X25519MLKEM768 first, so a client that offers it gets a key exchange that a recording of the session cannot be broken from later. Other clients fall back to X25519 or a NIST curve. Check it with Cryptomap itself:

```bash
echo cryptomap.example.com:443 > hosts.txt
cryptomap scan domain cryptomap.example.com --i-own-this --hosts hosts.txt --db=false
```

The scan must not report `pq.kex.classical-only`. It does report `pq.cert.classical`, since the certificate is a classical one.

### Backups

`deploy/backup/pg-backup.sh` writes a `pg_dump` of the database to a dated file and deletes dumps older than the number of days you give. Run it from cron, for example nightly at 02:30:

```bash
chmod +x /opt/cryptomap/deploy/backup/pg-backup.sh
crontab -e
```

```cron
30 2 * * * CRYPTOMAP_DIR=/opt/cryptomap CRYPTOMAP_BACKUP_DIR=/var/backups/cryptomap CRYPTOMAP_BACKUP_KEEP_DAYS=14 /opt/cryptomap/deploy/backup/pg-backup.sh >> /var/log/cryptomap-backup.log 2>&1
```

- The cron user must be allowed to run `docker` and to write to the backup directory and the log file.
- The dumps stay on the same server. Copy them elsewhere (object storage, another host) to survive losing the disk.
- **Back up `CRYPTOMAP_SECRET_KEY` separately.** The dump holds connector credentials only in encrypted form, and they cannot be read without that key.

To restore a dump into a running stack:

```bash
cd /opt/cryptomap
docker compose stop cryptomap proxy
docker compose exec -T postgres pg_restore -U cryptomap -d cryptomap --clean --if-exists --single-transaction --exit-on-error < /var/backups/cryptomap/cryptomap-<time>.dump
docker compose up -d --no-build --wait
```

The restore runs in one transaction: if it fails, the database is left as it was. Run the last command only after it succeeds.

### Upgrades

Take a backup, set `CRYPTOMAP_IMAGE` in `.env` to the new version, fetch that version's `docker-compose.yml` and `deploy/caddy/Caddyfile` as above, then:

```bash
docker compose pull && docker compose up -d --no-build --wait
```

The `migrate` container runs `cryptomap migrate up` before the app starts. If a migration fails, `docker compose logs migrate` shows why. Going back to an older version after its migrations ran needs the backup.

## Releases

Pushing a tag `v*` runs `.github/workflows/release.yml`:

1. It builds the image from `deploy/docker/Dockerfile` for `linux/amd64` and `linux/arm64` and pushes it to GHCR as `ghcr.io/parag08/cryptomap:<version>` (a tag `v1.2.3` gives `1.2.3`), and as `:latest` unless the tag has a pre-release part such as `-rc.1`.
2. It runs goreleaser (`.goreleaser.yaml`), which attaches the `cryptomap` binary for Linux, macOS and Windows (amd64 and arm64) and a `checksums.txt` to a GitHub release.

```bash
git tag v0.1.0 && git push origin v0.1.0
```

On every pull request the same workflow runs as a dry run: it builds all binaries and both image platforms and publishes nothing. Locally: `goreleaser release --snapshot --clean`.

## Continuous deploy (GitHub Actions)

`.github/workflows/deploy.yml` runs on every push to `main` (and manually via *Run workflow*):

1. **build**: if `deploy/docker/Dockerfile` and `docker-compose.yml` exist, builds a `linux/amd64` image and pushes it to GHCR as `ghcr.io/parag08/cryptomap:<commit sha>` and `:main`.
2. **deploy**: SSHes to the VM with a dedicated deploy key, copies `docker-compose.yml` and `deploy/caddy/` to `/opt/cryptomap`, writes `CRYPTOMAP_IMAGE=<image>` into `/opt/cryptomap/.env`, then `docker compose pull && docker compose up -d`.

### What runs on the VM

`docker-compose.yml` starts four containers, sized for 1 GB RAM:

| Service | What it does | Memory limit |
|---|---|---|
| `postgres` | Postgres 16 with `shared_buffers=128MB`, 30 connections | 384 MB |
| `migrate` | Runs `cryptomap migrate up`, then exits. The app starts only after it succeeds | 128 MB |
| `cryptomap` | The app, non-root (uid 10001), read-only filesystem with a volume at `/tmp` for clones. Runs Semgrep (pinned in the Dockerfile) and git for code scans. Healthcheck: `/readyz` | 640 MB (`CRYPTOMAP_APP_MEMORY`) |
| `proxy` | Caddy on ports 80 and 443, terminates TLS (X25519MLKEM768 first, see `deploy/caddy/Caddyfile`) and forwards to the app | 128 MB |

The app is reachable only through the proxy. It needs HTTPS because its cookies are `Secure`.

### One-time values in `/opt/cryptomap/.env` (set by hand)

The first deploy fails until these exist. They are never committed.

```bash
CRYPTOMAP_SECRET_KEY=<openssl rand -base64 32>
POSTGRES_PASSWORD=<openssl rand -hex 24>
CRYPTOMAP_SITE_ADDRESS=<hostname pointing at the VM, or its public IP>
```

Keep `CRYPTOMAP_SECRET_KEY` for the life of the database: it encrypts the stored connector credentials, and a new key cannot read them.

- With a hostname, Caddy gets a Let's Encrypt certificate. With an IP address it uses its own local CA, so browsers show a certificate warning.
- `CRYPTOMAP_DATABASE_URL`, `CRYPTOMAP_HTTP_ADDR` and `CRYPTOMAP_HTTP_TRUSTED_PROXIES` are set by `docker-compose.yml` inside the containers; do not set them on the VM.
- `POSTGRES_PASSWORD` takes effect only when the database volume is first created.

Then create the first user (the password is read from the prompt, never a flag):

```bash
cd /opt/cryptomap && docker compose exec cryptomap cryptomap admin create-user --email you@example.com
```

### Contract the app follows (W2-09)

- Dockerfile at `deploy/docker/Dockerfile`, build context = repo root.
- Root `docker-compose.yml`; the app service has `image: ${CRYPTOMAP_IMAGE}` and `build:` (for local dev, where `.env` sets `CRYPTOMAP_IMAGE=cryptomap:dev`). The VM never builds: it runs `docker compose up -d --no-build`.
- All runtime config comes from `/opt/cryptomap/.env` on the VM (Compose reads it automatically; pass it to the app with `env_file: .env`). The workflow manages only `CRYPTOMAP_IMAGE`; every other value is set by hand on the VM and never committed.
- Keep memory low: the VM has 1 GB RAM. Tune Postgres (`shared_buffers=128MB`, etc.) and keep Semgrep scans bounded.

### Secrets and variables (GitHub repo settings)

| Name | Kind | Value |
|---|---|---|
| `DEPLOY_HOST` | secret | VM public IP |
| `DEPLOY_USER` | secret | `azureuser` |
| `DEPLOY_SSH_KEY` | secret | private half of the deploy key (`~/.ssh/cryptomap_deploy` on the maintainer's Mac) |
| `DEPLOY_KNOWN_HOSTS` | secret | `ssh-keyscan <host>` output (pins the VM host key) |
| `DEPLOY_DIR` | variable | `/opt/cryptomap` |

## Setting up a new VM

```bash
scp deploy/azure/bootstrap-vm.sh <user>@<host>:/tmp/
ssh <user>@<host> "bash /tmp/bootstrap-vm.sh '$(cat ~/.ssh/cryptomap_deploy.pub)'"
```

The script installs Docker + Compose, adds 2 GB swap, creates `/opt/cryptomap` with an empty `.env` (mode 600) and authorizes the deploy key. Then update the `DEPLOY_*` secrets.

## Rollback

Re-run an earlier successful **deploy** workflow run, or on the VM set `CRYPTOMAP_IMAGE` in `/opt/cryptomap/.env` to an older `ghcr.io/parag08/cryptomap:<sha>` and run `docker compose up -d`.
