#!/usr/bin/env bash
# Creates the free-tier (Azure for Students) B2ats v2 Ubuntu VM in the first nearby region with capacity.
set -uo pipefail
export AZURE_CORE_ONLY_SHOW_ERRORS=1 PYTHONWARNINGS=ignore
for r in southindia westindia southeastasia eastasia; do
  echo "== $r"
  az group create -n "cryptomap-$r" -l "$r" -o none || continue
  if ip=$(az vm create -g "cryptomap-$r" -n cryptomap-az --image Ubuntu2404 --size Standard_B2ats_v2 \
      --admin-username azureuser --ssh-key-values ~/.ssh/oracle_cryptomap.pub \
      --storage-sku Premium_LRS --os-disk-size-gb 64 --public-ip-sku Standard --nsg-rule SSH \
      --query publicIpAddress -o tsv 2>/tmp/azerr.txt); then
    echo "OK in $r — public IP $ip"
    echo "ssh -i ~/.ssh/oracle_cryptomap azureuser@$ip"
    exit 0
  fi
  grep -oE '"code":"[A-Za-z]+"' /tmp/azerr.txt | sort -u
  az group delete -n "cryptomap-$r" --yes --no-wait
done
echo "No region had capacity"; exit 1
