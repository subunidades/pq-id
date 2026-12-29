#!/usr/bin/env bash
# Runs all checks with the Go version this project was written for.
set -euo pipefail
export GOTOOLCHAIN=go1.27.5
go version
go vet ./...
go test ./...
echo "ALL TESTS PASSED"
