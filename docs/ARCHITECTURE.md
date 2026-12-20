# Phalanx Architecture

## Overview

Phalanx is a Layer 4 TLS/mTLS terminating proxy designed around explicit resource ownership, lock-free hot-path lookups, and zero-trust workload identity verification.

## Package Responsibilities

| Package | Responsibility |
|---|---|
| `cmd/phalanx` | CLI flags (`-conf`, `-version`), signal handling (`SIGINT`, `SIGTERM`, `SIGHUP`), startup wiring, and graceful shutdown orchestration. |
| `internal/config` | Strict YAML loading (`KnownFields(true)`), limit/timeout defaults, SNI normalization, and startup validation. |
| `internal/sni` | SNI canonicalization (`TrimSpace`, `ToLower`, trailing `.` removal). |
| `internal/identity` | Leaf certificate `clientAuth` EKU enforcement and per-route SPIFFE URI SAN / DNS SAN allowlist authorization. |
| `internal/cert` | Atomic `certBundle` storage (`atomic.Pointer`), `SIGHUP`/file-watch hot-reload, and `GetConfigForClient` early SNI rejection. |
| `internal/router` | Immutable `RouteTable` snapshots (`atomic.Pointer`), round-robin endpoint selection, and lock-free passive endpoint health tracking. |
| `internal/tunnel` | Bidirectional `io.Copy` splicing with `CloseWrite` half-close propagation, per-read idle-deadline refresh, and teardown error filtering. |
| `internal/listener` | `Server` (`Serve(ctx, ln)`, `Shutdown(ctx)`), accept backoff, bounded connection/handshake semaphores, TCP keepalive, dial retry, and connection draining. |
| `internal/proxy` | High-level `Start` / `Serve` facade over `listener.Server`. |

## Request Lifecycle

1. **Accept & Limit**: `listener.Server.Serve` accepts a TCP connection, applies exponential backoff (`5ms` to `1s`) on transient errors, and acquires a slot from `max_connections` (dropping immediately if full).
2. **TLS Handshake & Early SNI Rejection**: `tls.Server` acquires a `max_handshakes` semaphore slot and applies `handshake_timeout`. `GetConfigForClient` normalizes the SNI and rejects unknown or empty SNI before asymmetric key exchange.
3. **Authentication & Authorization**: `RequireAndVerifyClientCert` verifies the certificate chain against the active CA pool, and `identity.VerifyClientConnection` enforces `ExtKeyUsageClientAuth` plus any route-specific SPIFFE/DNS SAN allowlist.
4. **Route Selection & Dial**: `router.Router.Lookup` reads the current immutable `RouteTable` without locks. `dialRoute` tries healthy endpoints in round-robin order with `dial_timeout` and marks failed endpoints unhealthy passively.
5. **Bidirectional Splice & Half-Close**: `tunnel.Splice` runs two goroutines with `idle_timeout` refreshed on each read, propagates `CloseWrite` on EOF, and waits for both directions before returning.
6. **Graceful Drain**: On `SIGINT`/`SIGTERM`, `Shutdown` closes the listener, waits on active connections up to `drain_timeout`, and force-closes any remaining sockets if the deadline expires.

## Planned Extensions

- **Dynamic Service Discovery**: Nomad native service watcher (`/v1/service` blocking queries) publishing new `RouteTable` snapshots into `router.Router`.
- **Observability**: Separate administrative HTTP listener (`/healthz`, `/readyz`, Prometheus `/metrics`) and structured `log/slog` access logs.
- **Passthrough & Identity Forwarding**: Per-route TLS passthrough via `ClientHello` peek/replay and PROXY protocol v2 / backend mTLS identity forwarding.
