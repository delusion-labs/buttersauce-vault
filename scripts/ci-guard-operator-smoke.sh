#!/bin/sh
set -eu

: "${BSV_CI_ENTITLEMENT:?BSV_CI_ENTITLEMENT is required}"
: "${BSV_CI_APPROVER_KEY:?BSV_CI_APPROVER_KEY is required}"
: "${BSV_CI_APPROVER_KEY_ID:?BSV_CI_APPROVER_KEY_ID is required}"
: "${BSV_CI_REPO:?BSV_CI_REPO is required}"
: "${BSV_CI_BRANCH:?BSV_CI_BRANCH is required}"
: "${BSV_CI_JOB_ID:?BSV_CI_JOB_ID is required}"
: "${BSV_CI_COMMAND:?BSV_CI_COMMAND is required}"

deb=${1:-}
proof=${BSV_CI_PROOF:-bsv-ci-operator.bsvproof}
lease=${BSV_CI_LEASE:-bsv-ci-lease.json}
signed_lease=${BSV_CI_SIGNED_LEASE:-bsv-ci-signed-lease.json}
start=$(date +%s)

if [ -n "$deb" ]; then
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y "$deb"
fi
bsv ci preflight
bsv ci init-policy \
    --preset agent-strict-hooks \
    --out "$lease" \
    --repo "$BSV_CI_REPO" \
    --branch "$BSV_CI_BRANCH" \
    --job-id "$BSV_CI_JOB_ID" \
    --approval-key-id "$BSV_CI_APPROVER_KEY_ID" \
    --agent-config "$BSV_CI_COMMAND" \
    -- "$BSV_CI_COMMAND"
bsv ci sign-lease \
    --lease "$lease" \
    --key-file "$BSV_CI_APPROVER_KEY" \
    --out "$signed_lease"
bsv ci run \
    --lease "$signed_lease" \
    --entitlement "$BSV_CI_ENTITLEMENT" \
    --proof-out "$proof" \
    -- "$BSV_CI_COMMAND"
bsv ci verify-proof "$proof" --pubkey "$(bsv ci pubkey)"
elapsed=$(($(date +%s) - start))
printf 'operator_smoke_seconds=%s\n' "$elapsed"
