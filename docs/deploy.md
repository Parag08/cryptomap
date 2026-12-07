# Deploying Cryptomap

## Environments

| Environment | Host | Notes |
|---|---|---|
| production (interim) | Azure for Students, `Standard_B2ats_v2` (2 vCPU, 1 GB RAM + 2 GB swap), East Asia | Ubuntu 24.04, user `azureuser`, app dir `/opt/cryptomap`. Ports 22, 80, 443 open. |
| production (target) | Oracle Cloud Always Free `VM.Standard.A1.Flex`, Mumbai | Not created yet: Mumbai A1 capacity is scarce, so `deploy/oracle/a1-retry.sh` keeps retrying. Switch by changing the `DEPLOY_*` secrets. Note it is **arm64**: add `linux/arm64` to the build platforms. |

## Continuous deploy (GitHub Actions)

`.github/workflows/deploy.yml` runs on every push to `main` (and manually via *Run workflow*):

1. **build**: if `deploy/docker/Dockerfile` and `docker-compose.yml` exist, builds a `linux/amd64` image and pushes it to GHCR as `ghcr.io/parag08/cryptomap:<commit sha>` and `:main`.
2. **deploy**: SSHes to the VM with a dedicated deploy key, copies `docker-compose.yml` (and `deploy/caddy/` if present) to `/opt/cryptomap`, writes `CRYPTOMAP_IMAGE=<image>` into `/opt/cryptomap/.env`, then `docker compose pull && docker compose up -d`.

### What runs on the VM

`docker-compose.yml` starts four containers, sized for 1 GB RAM:

| Service | What it does | Memory limit |
|---|---|---|
| `postgres` | Postgres 16 with `shared_buffers=128MB`, 30 connections | 384 MB |
| `migrate` | Runs `cryptomap migrate up`, then exits. The app starts only after it succeeds | 128 MB |
| `cryptomap` | The app, non-root (uid 10001), read-only filesystem with a volume at `/tmp` for clones. Runs Semgrep (pinned in the Dockerfile) and git for code scans. Healthcheck: `/readyz` | 640 MB (`CRYPTOMAP_APP_MEMORY`) |
| `proxy` | Caddy on ports 80 and 443, terminates TLS and forwards to the app | 128 MB |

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
