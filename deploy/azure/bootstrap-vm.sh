#!/usr/bin/env bash
# One-time setup of a fresh Ubuntu 24.04 VM as a Cryptomap deploy target.
# Run on the VM as the admin user:  bash bootstrap-vm.sh "<deploy public key>"
# Idempotent: safe to run again.
set -euo pipefail

DEPLOY_PUBKEY="${1:?usage: bootstrap-vm.sh \"<deploy public key>\"}"
APP_DIR=/opt/cryptomap
SWAP_SIZE=2G   # the free B2ats v2 has ~1 GB RAM; Postgres + app need swap headroom

# Docker engine + compose plugin from Ubuntu's repo
if ! command -v docker >/dev/null; then
  sudo apt-get update -y
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y docker.io docker-compose-v2
  sudo systemctl enable --now docker
fi
sudo usermod -aG docker "$USER"

# Swap
if ! swapon --show | grep -q /swapfile; then
  sudo fallocate -l "$SWAP_SIZE" /swapfile
  sudo chmod 600 /swapfile
  sudo mkswap /swapfile >/dev/null
  sudo swapon /swapfile
  grep -q '^/swapfile' /etc/fstab || echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab >/dev/null
fi

# App directory (holds docker-compose.yml, .env, deploy state)
sudo mkdir -p "$APP_DIR"
sudo chown "$USER:$USER" "$APP_DIR"
touch "$APP_DIR/.env"
chmod 600 "$APP_DIR/.env"

# Authorize the GitHub Actions deploy key
mkdir -p ~/.ssh && chmod 700 ~/.ssh
touch ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys
grep -qF "$DEPLOY_PUBKEY" ~/.ssh/authorized_keys || echo "$DEPLOY_PUBKEY" >> ~/.ssh/authorized_keys

echo "bootstrap done: $(docker --version 2>/dev/null || sudo docker --version), swap $(swapon --show=SIZE --noheadings)"
