# Phalanx

> **A lightweight, high-performance, identity-aware TLS/mTLS network proxy written in Go.**

Phalanx terminates mutual TLS (mTLS) at the edge, validates client certificates and workload identities (SPIFFE URI SAN / DNS SAN + `clientAuth` EKU), and routes TCP streams dynamically by normalized SNI across backend endpoints with bounded concurrency, half-close propagation, and graceful draining.

## Capabilities

- **Zero-Trust mTLS (TLS 1.3)**: Enforces `tls.RequireAndVerifyClientCert`, strict `clientAuth` Extended Key Usage checks, and per-route SPIFFE URI or DNS SAN allowlists.
- **SNI Normalization & Early Rejection**: Case-insensitive, trailing-dot-tolerant SNI matching that rejects unknown or empty SNI in `GetConfigForClient` before expensive handshake work.
- **Atomic Certificate Hot-Reload**: Rotates server certificates and CA bundles via `SIGHUP` or file modification polling without dropping active connections.
- **Immutable Atomic Routing**: Lock-free `atomic.Pointer[RouteTable]` snapshots with round-robin endpoint selection, passive health ejection, and dial retry across healthy endpoints.
- **Bounded Concurrency & Lifecycle**: Configurable connection and concurrent-handshake limits, handshake/dial/idle timeouts, TCP keepalive, `CloseWrite` half-close propagation, and `SIGINT`/`SIGTERM` graceful draining.

## Architecture

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the package layout, request lifecycle, concurrency model, and security boundaries.

## Getting Started

### Prerequisites

- Go 1.25+
- OpenSSL (for generating local test certificates)

### Build

```bash
CGO_ENABLED=0 go build -trimpath -o ./bin/phalanx ./cmd/phalanx
./bin/phalanx -version
```

### Generate Local Certificates & Run

```bash
# Generates certs/ca.crt, certs/server.{crt,key} (serverAuth), and certs/client.{crt,key} (clientAuth)
bash ./generate-certs.sh

# Run Phalanx
./bin/phalanx -conf ./config.yaml
```

### Test with `curl`

Start two local test backends (or `docker compose up -d`), then send an mTLS request:

```bash
curl -v \
  --cacert certs/ca.crt \
  --cert certs/client.crt \
  --key certs/client.key \
  --resolve service1.local:8443:127.0.0.1 \
  https://service1.local:8443
```

## Configuration

Phalanx uses strict YAML decoding (`KnownFields(true)`), so unknown keys fail fast at startup.

```yaml
listen_addr: ":8443"

services:
  "service1.local": "localhost:8081"
  "service2.local": "localhost:8082"

# Optional structured routes with multiple backends and identity allowlists:
# routes:
#   - sni: "billing.internal"
#     backends:
#       - "10.0.0.1:8080"
#       - "10.0.0.2:8080"
#     allow:
#       - "spiffe://phalanx/ns/default/svc/checkout"

limits:
  max_connections: 10000
  max_handshakes: 256
  handshake_timeout: 10s
  dial_timeout: 5s
  idle_timeout: 5m
  drain_timeout: 15s

tls:
  cert_file: "./certs/server.crt"
  key_file: "./certs/server.key"
  ca_cert_file: "./certs/ca.crt"
```

### Signals

- `SIGINT` / `SIGTERM`: Stop accepting new connections, drain active streams up to `limits.drain_timeout`, then close remaining sockets.
- `SIGHUP`: Immediately reload server certificate, key, and CA bundle atomically.

## Testing & Verification

```bash
go vet ./...
go test -race -count=1 ./...
```

## Container Build

```bash
docker build -t phalanx:local .
docker run --rm -p 8443:8443 \
  -v "$(pwd)/config.yaml:/etc/phalanx/config.yaml:ro" \
  -v "$(pwd)/certs:/app/certs:ro" \
  phalanx:local -conf /etc/phalanx/config.yaml
```
