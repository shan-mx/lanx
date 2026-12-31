# Protocol & Automation Contract

## 1. Wire Framing (`LNX1`)

Every LAN TCP connection begins with a 6-byte header bound directly into the Noise handshake prologue:

```text
Offset  Size  Field
0       4     Magic: "LNX1"
4       1     Version: 0x01
5       1     Mode: 0x01 (Noise_XX pairing) | 0x02 (Noise_IK RPC)
```

Handshake cipher suite: `Noise_{XX,IK}_25519_ChaChaPoly_BLAKE2s`.
All handshake and transport messages are framed with a 2-byte big-endian length prefix (`<= 65535` bytes).

## 2. RPC Flows (One Operation per `Noise_IK` Connection)

Inside an authenticated `Noise_IK` stream, the client writes one newline-delimited JSON `Request` (`<= 64 KiB`):

```json
{"method":"exec.run","request_id":"req_...","params":{...}}
```

### Supported Methods

| Method | Flow |
|---|---|
| `host.status` | `Request` → `StatusResponse` |
| `exec.run` | `Request` → `ExecReady` → (if foreground) 5-byte TLV stream (`0x00` stdin, `0x01` stdout, `0x02` stderr, `0x03` stdin EOF, `0x04` signal) → `0x05` `ExecResult` |
| `exec.pty` | `Request` → `ExecReady` → bidirectional TLV stream (`0x00`/`0x01`/`0x03`/`0x04` resize or signal) → `0x05` `ExecResult` |
| `jobs.list` | `Request` → `JobsListResponse` |
| `jobs.status` | `Request` → `JobStatusResponse` |
| `jobs.logs` | `Request` → `JobLogsResponse` (bounded UTF-8 tail, max 48 KiB) |
| `jobs.kill` | `Request` → `JobStatusResponse` |
| `transfer.put` | `Request` → `BasicResponse` (ready) → raw `Size` bytes → 32-byte SHA-256 → `PutCommitResponse` |
| `transfer.get` | `Request` → `GetReadyResponse` → raw `Size` bytes → 32-byte SHA-256 |
| `forward.dial` | `Request` → `ForwardDialResponse` → bidirectional TLV stream (`0x10` data, `0x11` explicit half-close EOF) |

5-byte TLV format: `[1B tag][4B big-endian length <= 1 MiB][payload]`.
For `forward.dial`, only an explicit `0x11` (`TagForwardEOF`) frame represents a clean TCP half-close; an unexpected underlying stream EOF aborts the relay with an error.

### Temporary Access Lock Semantics

When a paired peer is in `temporary` access mode and has no active grant:

- `Noise_IK` still authenticates the peer's pinned X25519 key (allowing LAN IP-drift recovery to keep cached addresses fresh while unauthenticated keys are still dropped silently during handshake).
- Any RPC (including `host.status`) is rejected at the router with `PERMISSION_DENIED`, `execution_state: "not_started"`, the echoed `request_id`, and a `next` hint containing the target-host `lanx peers allow <peer_id> --for 30m` command.
- For `forward` (`add` / `run`), local loopback listeners remain registered while a target is locked: active forwarded streams close when a grant expires or locks, new connections fail with `PERMISSION_DENIED`, and traffic resumes automatically once a new grant is opened.

## 3. Automation & `--json` Contract

All non-interactive commands (except `shell`, which rejects `--json`) support `--json`, emitting a single-line JSON `Envelope` on `stdout`:

- **Streaming exception**: `lanx pair invite --json --auto-approve` emits the initial `invite` `PairEvent` line followed by a single terminal `Envelope` line once pairing completes or fails.

```json
{
  "schema_version": 1,
  "ok": true,
  "command": "run",
  "device": "workstation",
  "transport": "lan",
  "data": {
    "job_id": "job_abc123",
    "request_id": "build-42",
    "status": "exited",
    "exit_code": 0,
    "duration_ms": 42,
    "stdout": "ok\n",
    "stderr": ""
  }
}
```

### Exit-Code Semantics

- **`lanx run` (plain & `--json`)**: When the RPC completes (`ok: true`), the CLI exits with the remote process's `exit_code`. Foreground retries that deduplicate to an already-completed job propagate that job's `exit_code`. Detached submission (`-d`) exits `0`.
- **Argument / usage errors**: Exit `2` (`code: INVALID_ARGS`).
- **Transport / auth / runtime errors**: Exit `1` with `ok: false` and structured `error`.

### Execution Uncertainty & Idempotency

RPC errors carry `execution_state` when execution uncertainty matters:

| State | Meaning | Safe Retry Guidance |
|---|---|---|
| `not_started` | Confirmed remote side effect never began. | Safe to retry directly. |
| `unknown` | Connection dropped after request dispatch or process start. | Inspect `lanx jobs status <device> <request_id>` before retrying. |

Reusing `--request-id` for the **same** normalized command within the retention window (100 completed jobs / 24 hours) returns the existing job (`deduplicated: true`). Reusing `--request-id` for a **different** command fails loudly with `REQUEST_ID_CONFLICT`.

In `--json` mode, `run` caps captured `stdout` and `stderr` at 4 MiB each (setting `stdout_truncated` / `stderr_truncated`) to prevent unbounded memory growth. On the target host, each job log retains up to the first 2 MiB (`log_truncated: true` when exceeded), and `jobs logs --tail` returns the trailing UTF-8 slice of that retained log (bounded so the JSON-escaped response fits within the 64 KiB line limit). Use `-d` and redirect high-volume output to a file when full logs are required.
