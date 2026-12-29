#!/usr/bin/env bash
# Lab-only attack simulation script.
# SAFETY: Run ONLY against an isolated local VM you own on a host-only network.
set -euo pipefail

TARGET_IP="${1:-127.0.0.1}"
TARGET_USER="${2:-admin}"

echo "[!] Lab-only simulation targeting ${TARGET_IP} (user=${TARGET_USER})"
echo "[*] Step 1: Simulating 12 failed SSH attempts..."
for i in $(seq 1 12); do
  ssh -o BatchMode=yes -o ConnectTimeout=2 -o StrictHostKeyChecking=no \
    "${TARGET_USER}@${TARGET_IP}" "exit" 2>/dev/null || true
done

echo "[*] Done. Inspect /var/log/auth.log or replay captured logs with:"
echo "    minisoc replay tests/fixtures/auth_attack.log"
