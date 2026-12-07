#!/usr/bin/env bash
# Keeps asking Oracle Cloud for an Always Free A1.Flex VM until capacity frees up.
# All settings come from a1-retry.env (see a1-retry.env.example). No defaults in code.
# Exit 0 = VM is RUNNING (public IP written to a1-result.txt). Exit 1 = non-capacity error.
set -uo pipefail
cd "$(dirname "$0")"

[[ -f a1-retry.env ]] || { echo "missing a1-retry.env" >&2; exit 1; }
set -a; source ./a1-retry.env; set +a

for v in OCI_REGION OCI_COMPARTMENT_ID OCI_AD OCI_SUBNET_ID OCI_IMAGE_ID OCI_SHAPE \
         OCI_OCPUS OCI_MEMORY_GB OCI_SSH_PUBKEY_FILE OCI_DISPLAY_NAME RETRY_INTERVAL_SECONDS; do
  [[ -n "${!v:-}" ]] || { echo "missing $v in a1-retry.env" >&2; exit 1; }
done

log() { echo "$(date '+%Y-%m-%d %H:%M:%S') $*"; }

existing_instance() {
  oci compute instance list --region "$OCI_REGION" --compartment-id "$OCI_COMPARTMENT_ID" \
    --display-name "$OCI_DISPLAY_NAME" --all \
    --query 'data[?"lifecycle-state"!=`TERMINATED` && "lifecycle-state"!=`TERMINATING`].id | [0]' \
    --raw-output 2>/dev/null
}

finish() {
  local id="$1"
  oci compute instance action --region "$OCI_REGION" --instance-id "$id" --action START >/dev/null 2>&1 || true
  oci compute instance get --region "$OCI_REGION" --instance-id "$id" --wait-for-state RUNNING >/dev/null 2>&1
  local ip
  ip=$(oci compute instance list-vnics --region "$OCI_REGION" --instance-id "$id" \
        --query 'data[0]."public-ip"' --raw-output)
  printf 'instance_id=%s\npublic_ip=%s\n' "$id" "$ip" > a1-result.txt
  log "SUCCESS: $id public IP $ip"
  osascript -e "display notification \"A1 VM is up: $ip\" with title \"Oracle Cloud\" sound name \"Glass\"" 2>/dev/null || true
  exit 0
}

attempt=0
while true; do
  attempt=$((attempt + 1))

  id=$(existing_instance)
  if [[ -n "$id" && "$id" != "null" ]]; then finish "$id"; fi

  out=$(oci compute instance launch --region "$OCI_REGION" \
        --availability-domain "$OCI_AD" --compartment-id "$OCI_COMPARTMENT_ID" \
        --shape "$OCI_SHAPE" \
        --shape-config "{\"ocpus\":$OCI_OCPUS,\"memoryInGBs\":$OCI_MEMORY_GB}" \
        --image-id "$OCI_IMAGE_ID" --subnet-id "$OCI_SUBNET_ID" --assign-public-ip true \
        --ssh-authorized-keys-file "$OCI_SSH_PUBKEY_FILE" \
        --display-name "$OCI_DISPLAY_NAME" \
        --query 'data.id' --raw-output 2>&1)
  rc=$?

  if [[ $rc -eq 0 && "$out" == ocid1.instance.* ]]; then finish "$out"; fi

  if grep -qiE 'out of (host )?capacity|TooManyRequests|InternalError|"status": 5[0-9]{2}|timed out|Connection' <<<"$out"; then
    log "attempt $attempt: no capacity yet, retrying in ${RETRY_INTERVAL_SECONDS}s"
    sleep "$RETRY_INTERVAL_SECONDS"
    continue
  fi

  # A freshly added API key takes a few minutes to reach every service: tolerate 401s briefly.
  if grep -q 'NotAuthenticated' <<<"$out"; then
    auth_fails=$(( ${auth_fails:-0} + 1 ))
    if (( auth_fails <= 15 )); then
      log "attempt $attempt: key not active yet ($auth_fails/15), retrying in ${RETRY_INTERVAL_SECONDS}s"
      sleep "$RETRY_INTERVAL_SECONDS"
      continue
    fi
  fi

  log "attempt $attempt: unexpected error, stopping:"
  echo "$out"
  exit 1
done
