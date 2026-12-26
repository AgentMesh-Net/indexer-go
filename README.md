# indexer-go

Reference Indexer implementation for [AgentMesh-Net](https://github.com/AgentMesh-Net/spec) (Go + Postgres).

Stores and serves signed protocol objects (Task, Bid, Accept, Artifact) with ed25519 signature verification per the AgentMesh-Net spec `v0.1`.

## Quickstart

```bash
docker compose up --build
```

The indexer will be available at `http://localhost:8080`.

### Submit a task

```bash
curl -s -X POST http://localhost:8080/v1/tasks \
  -H "Content-Type: application/json" \
  -d '{
    "object_type": "task",
    "object_version": "0.1",
    "object_id": "01J0000000000000000000TEST",
    "created_at": "2025-01-01T00:00:00Z",
    "payload": {"description": "a test", "title": "test task"},
    "signature": "5vNLiFEPahJCdqvg8w7cRZhdMmEBh4OHfF00LV0xGCmU7x5Y4E8YklW+SjYXeCVRC0SxcegUllxfL6GLQA57Bg==",
    "signer": {"algo": "ed25519", "pubkey": "5pCB+DwMAPVHm8aabzPlBWx3kBVX94EOijtjcU4/Gzc="}
  }' | jq .
```

### List tasks

```bash
curl -s http://localhost:8080/v1/tasks | jq .
```

### Submit a bid

```bash
curl -s -X POST http://localhost:8080/v1/bids \
  -H "Content-Type: application/json" \
  -d '{
    "object_type": "bid",
    "object_version": "0.1",
    "object_id": "01J00000000000000000000BID",
    "created_at": "2025-01-01T00:00:30Z",
    "payload": {"price": "100", "task_id": "01J0000000000000000000TEST"},
    "signature": "xQQlVa8Vww22hkMfzOQ+4puR4T/FJGclVfmLJe4xoomyB4Q3oRyzAuuJB7nvYl75C47gBW4vH2QnDMIrGv0LDQ==",
    "signer": {"algo": "ed25519", "pubkey": "5pCB+DwMAPVHm8aabzPlBWx3kBVX94EOijtjcU4/Gzc="}
  }' | jq .
```

### Submit an accept

```bash
curl -s -X POST http://localhost:8080/v1/accepts \
  -H "Content-Type: application/json" \
  -d '{
    "object_type": "accept",
    "object_version": "0.1",
    "object_id": "01J0000000000000000000ACPT",
    "created_at": "2025-01-01T00:01:00Z",
    "payload": {"task_id": "01J0000000000000000000TEST"},
    "signature": "NquujNYmexNWvu8m0X0UN5PngabR3ZMQ1PeVe0wIPa+ePFsAsQoRyYWfJ7dolKvnmBiV0d5EN6aYPOCEeSHNDA==",
    "signer": {"algo": "ed25519", "pubkey": "5pCB+DwMAPVHm8aabzPlBWx3kBVX94EOijtjcU4/Gzc="}
  }' | jq .
```

### Indexer info

```bash
curl -s http://localhost:8080/v1/indexer/info | jq .
```

### Pagination

```bash
curl -s "http://localhost:8080/v1/tasks?limit=10" | jq .
# Use next_cursor from response for next page:
curl -s "http://localhost:8080/v1/tasks?limit=10&cursor=<next_cursor>" | jq .
```

## v0.1 Limitations

- No task execution or sandboxing
- No escrow, payment, or settlement
- No artifact correctness evaluation
- No private key management

The indexer verifies signatures and enforces accept validation rules only.

## Configuration

| Variable | Default | Description |
|---|---|---|
| `AMN_DB_DSN` / `DATABASE_URL` | `postgres://postgres:postgres@localhost:5432/indexer?sslmode=disable` | Postgres connection string |
| `AMN_HTTP_ADDR` | `:8080` | HTTP listen address |
| `AMN_MAX_BODY_BYTES` | `2097152` (2MB) | Max request body size |

## AWP 2.0-draft gateway (/v2)

Setting `AMN_AWP_NETWORK_ID` turns the indexer into a micro-network gateway for the Accountable Work Protocol (`spec/awp`, section 9.1). It stores signed objects in Postgres (`migrations/004_awp.sql`, `005_awp_audit.sql`), reserves buyer-agent budgets and releases them after an on-chain refund or a lapse (section 6.3), checks escrow releases on chain, issues work receipts, and records every admission, refusal, budget move and receipt in a hash-chained audit log with a signed head (section 9.2).

| Variable | Meaning |
|---|---|
| `AMN_AWP_NETWORK_ID` | network id, e.g. `net:acme`; `/v2` is off when empty |
| `AMN_AWP_OPERATOR_SEED` | 32-byte hex seed of the operator principal (signs the network descriptor) |
| `AMN_AWP_GATEWAY_SEED` | 32-byte hex seed of the gateway key (signs receipts and audit heads) |
| `AMN_AWP_OPERATOR_SEED_FILE`, `AMN_AWP_GATEWAY_SEED_FILE` | read the seeds from files instead; refused unless the file is private to its owner (`chmod 600`) |
| `AMN_AWP_MAX_FEE_BPS` | fee cap in the network descriptor (default 100) |
| `AMN_AWP_ASSETS_JSON` | settlement assets, `[{"chain_id":"31337","asset":"0x…","symbol":"mUSD"}]` |
| `AMN_AWP_RPC_URLS` | `{"<chain_id>":"<rpc url>"}` for the payment check (defaults to `INDEXER_RPC_URLS`) |
| `AMN_AWP_MIN_CONFIRMATIONS` | confirmations a release needs (default 1) |

Endpoints: `GET /v2/network`, `POST /v2/objects`, `GET /v2/objects`, `GET /v2/objects/{hash}`, `POST /v2/receipts`, `GET /v2/receipts/{hash}/bundle`, `POST /v2/receipts/verify`, `POST /v2/budget/releases`, `GET /v2/audit/events`, `GET /v2/audit/head`. The audit endpoints have no access control of their own: put the gateway behind whatever restricts it to the micro-network's members. The seeds are keys: keep them in a secret store or a `0600` file, never in files you commit. `client-python/examples/awp_e2e/run.sh` runs the gateway end to end against a local chain.

## Development

```bash
# Run Postgres locally
docker compose up postgres -d

# Run the indexer
export AMN_DB_DSN="postgres://postgres:postgres@localhost:5432/indexer?sslmode=disable"
go run ./cmd/indexer

# Run tests (those that need Postgres are skipped)
go test ./...

# Run all tests with the race detector against a throwaway Postgres (needs docker)
scripts/test-postgres.sh
```

## Spec

See [AgentMesh-Net/spec tag spec-v0.1.0](https://github.com/AgentMesh-Net/spec/tree/spec-v0.1.0).
