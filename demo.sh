#!/usr/bin/env bash
# Starts a server with a throwaway ledger and shows revocation working.
set -euo pipefail
export GOTOOLCHAIN=go1.27.5
export PQ_TOKEN="$(openssl rand -hex 32)"
export PQ_LEDGER_DIR="$(mktemp -d)"
bin="$(mktemp -d)/pq"
go build -o "$bin" ./cmd/pq
rm -rf certs
"$bin" certs
"$bin" server &
trap 'kill $!' EXIT
sleep 2
echo "--- alice before revocation"; "$bin" client random
echo "--- admin issues, then revokes alice"
"$bin" id issue alice
"$bin" id revoke alice
"$bin" id status alice
echo "--- alice after revocation (should be refused)"
if "$bin" client random; then echo "DEMO FAILED"; exit 1; fi
echo "DEMO PASSED"
