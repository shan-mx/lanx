# Architecture

`lanx` ships as a single static Go binary serving both controller (CLI) and target (daemon) roles with strictly layered internal packages and no circular dependencies.

## Package Dependency Graph

```mermaid
flowchart TD
    CMD["cmd/lanx"] --> CLI["internal/cli (Cobra)"]
    CLI --> CLIENT["internal/client"]
    CLI --> CONTROL["internal/control"]
    CLI --> SERVICE["internal/service"]
    CLI --> DAEMON["internal/daemon"]
    CLI --> STORE["internal/store"]
    CLI --> SKILL["skill (embedded)"]

    DAEMON --> CONTROL
    DAEMON --> SERVER["internal/server"]
    DAEMON --> EXEC["internal/server/exec"]
    DAEMON --> TRANSFER["internal/server/transfer"]
    DAEMON --> SFWD["internal/server/forward"]
    DAEMON --> FWD["internal/forward (Manager)"]
    DAEMON --> TRANSPORT["internal/transport"]
    DAEMON --> NOISE["internal/noise"]
    DAEMON --> STORE

    FWD --> CLIENT
    CLIENT --> TRANSPORT
    CLIENT --> STORE
    TRANSPORT --> NOISE
    NOISE --> IDENTITY["internal/identity"]
    NOISE --> PROTOCOL["internal/protocol"]
    STORE --> IDENTITY
    STORE --> PROTOCOL
    CONTROL --> STORE
    CONTROL --> PROTOCOL
    SERVER --> NOISE
    SERVER --> STORE
    SERVER --> PROTOCOL
```

## Package Ownership

| Package | Responsibility |
|---|---|
| `internal/protocol` | Wire header (`LNX1`), JSON-line and 5-byte TLV framing, RPC schemas, error codes, `ExecutionState`, and half-close loopback relay. |
| `internal/identity` | Single X25519 static device keypair (`~/.lanx/identity.json`), deterministic `DeviceID`, SHA-256 fingerprints, and Noise SAS formatting. |
| `internal/noise` | `Noise_XX` (pairing) and `Noise_IK` (1-RTT RPC) encrypted `Conn` using `X25519 + ChaCha20-Poly1305 + BLAKE2s`. |
| `internal/store` | Atomic `0600` JSON persistence split by role: controller `devices.json`, target `authorized_peers.json` (monotonic epochs), and controller `forwards.json`. |
| `internal/transport` | LAN TCP listener (`:54117`), `_lanx._tcp` mDNS, virtual bridge & proxy-range filtering, and coalesced `/24` IP-drift recovery. Decoupled from `store`. |
| `internal/server` | Target-side static RPC router with peer epoch checks and `slog` operational logging, plus `exec/`, `transfer/`, and `forward/` handlers. |
| `internal/client` | Controller-side dialing (with authenticated LAN cache refresh), file transfer streaming, and forward dialing. |
| `internal/forward` | Daemon-hosted persistent local loopback listeners (`ForwardManager`) backed by `client.DialAndRelayForward`. |
| `internal/control` | Local Unix domain socket HTTP API and typed client, decoupled from `daemon` so CLI commands do not import server internals. |
| `internal/daemon` | Exclusive state-lock acquisition before loading mutable state, connection lifecycle tracking, pairing state machine, and deterministic shutdown. |
| `internal/service` | OS autostart registration (`launchd` on macOS, `systemd --user` on Linux) referencing the user's installed binary path without owning or deleting it. |
| `internal/cli` | Thin `spf13/cobra` command tree, uniform `--json` envelope formatting, and exit-code propagation. |

## Daemon Startup & Shutdown Invariants

1. `daemon.New` validates config and loads/creates the immutable `identity.json` without reading mutable stores.
2. `daemon.Run` acquires the exclusive `.daemon.lock` **before** loading `authorized_peers.json`, `forwards.json`, restoring `jobs/`, or cleaning abandoned upload temporaries.
3. Every accepted TCP connection is tracked in `Daemon` so cancellation (`SIGINT`/`SIGTERM`) closes in-flight handshakes, pairing slots, active RPC streams, and managed process groups cleanly before releasing the lock.
