#!/usr/bin/env bash
# Lab: an emulation target reached over SSH (compose profile emulation-ssh, 127.0.0.1:2222).
#
#   lab/setup_emulation_ssh.sh         create the key pair (once), start the container, pin its
#                                      host key in var/lab-secrets/emulation_known_hosts, test login
#   lab/setup_emulation_ssh.sh --down  stop and remove the container
#
# Prints the `emulation` config lines to use. The key never leaves var/lab-secrets (git-ignored).
set -euo pipefail
cd "$(dirname "$0")/.."
KEY=var/lab-secrets/emulation_ssh
KNOWN=var/lab-secrets/emulation_known_hosts
COMPOSE=(docker compose -f docker-compose.lab.yml --profile emulation-ssh)

if [[ "${1:-}" == "--down" ]]; then
  "${COMPOSE[@]}" rm -sf victim-ssh
  exit 0
fi
mkdir -p var/lab-secrets
[[ -f "$KEY" ]] || ssh-keygen -q -t ed25519 -N "" -C ogar-lab-emulation -f "$KEY"
"${COMPOSE[@]}" up -d victim-ssh
for _ in $(seq 60); do
  if ssh-keyscan -p 2222 -t ed25519 127.0.0.1 2>/dev/null | grep -q ssh-ed25519; then break; fi
  sleep 1
done
# pin the host key now, so OGAR can keep StrictHostKeyChecking=yes
ssh-keyscan -p 2222 -t ed25519 127.0.0.1 2>/dev/null > "$KNOWN"
[[ -s "$KNOWN" ]] || { echo "sshd did not come up on 127.0.0.1:2222" >&2; exit 1; }
ssh -i "$KEY" -p 2222 -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$KNOWN" \
  lab@127.0.0.1 'echo "login ok: $(whoami)@$(hostname)"'
cat <<CFG

emulation:
  hosts:
    - {name: lab-victim-ssh, runner: ssh, target: lab@127.0.0.1, platform: linux}
  ssh_options: ["-i", "$KEY", "-p", "2222", "-o", "BatchMode=yes",
                "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=$KNOWN"]
CFG
