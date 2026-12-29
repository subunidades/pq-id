# pq-id

An internal ID prototype over post-quantum mutual TLS, written in Go.
Built from `pqshake-combined`.

| Path | What it does |
|---|---|
| `pqsec/` | Mutual TLS 1.3 with ML-KEM-1024 hybrid key exchange and ML-DSA-87 certificates |
| `internal/auth/` | Decides who may call each method |
| `internal/ledger/` | Signed, hash-linked log of issued and revoked IDs |
| `internal/random/`, `internal/greeter/` | Demo services |
| `cmd/pq/` | Command-line entry point |

## Test

```
bash test.sh
```

## Use the ledger

```
export GOTOOLCHAIN=go1.27.5
go run ./cmd/pqid issue emp-001
go run ./cmd/pqid status emp-001
go run ./cmd/pqid revoke emp-001
go run ./cmd/pqid verify
```

Data is kept in `ledger-data/`, which is not committed to git. Back it up.
The registrar key there is unencrypted: anyone who has it can rewrite history.

## Revocation demo

```
bash demo.sh
```

Only the `admin` certificate can issue, revoke or read IDs (`pq id ...`).
A revoked certificate name is refused by the other services.
The server keeps the ledger in `ledger-data/` (or `PQ_LEDGER_DIR`).
Stop the server before using `pqid` on the same data.

## Run the demo

```
export GOTOOLCHAIN=go1.27.5
go run ./cmd/pq certs
export PQ_TOKEN="$(openssl rand -hex 32)"
go run ./cmd/pq server &
sleep 5
go run ./cmd/pq client random
go run ./cmd/pq client greet
```

## Limits

- Prototype only, not independently audited.
- The ledger has a single signer and is served by one server only.
- The ledger commands need Linux or macOS.
- Verification cannot detect entries removed from the end of the ledger.
- Use opaque IDs. Never put personal data in the ledger.
- Certificates last 24 hours. To reissue, delete `certs/` and run `certs` again.
- Streaming RPCs are refused.

## License

Apache 2.0. See [LICENSE](LICENSE).
