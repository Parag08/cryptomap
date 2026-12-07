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

Until W2-09 adds the Dockerfile and compose file, the build is skipped and the deploy job only verifies it can reach the VM.

### Contract the app must follow (W2-09)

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
