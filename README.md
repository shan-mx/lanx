# lanx

> **Run commands, manage jobs, open shells, transfer files, and forward ports across your LAN.**
>
> Pair once. Connect by name, even when DHCP IP addresses change. Encrypted by default with Noise, with structured JSON output and managed execution for humans and AI agents.

[中文文档](README.zh-CN.md) · [Architecture](docs/architecture.md) · [Protocol](docs/protocol.md) · [Security](docs/security.md)

---

```sh
lanx run workstation uname -a
lanx run -d --request-id train-1 workstation ./train.sh
lanx jobs logs workstation train-1
lanx shell workstation
lanx cp ./model.gguf workstation:~/models/model.gguf
lanx forward add workstation 8000:8000
```

## Why `lanx`?

If you run multiple machines on the same LAN — such as a MacBook, a Linux/WSL GPU workstation, and sandboxed VMs or containers running AI agents — both SSH and overlay VPNs leave practical gaps:

- **vs. raw SSH**: No `sshd` configuration, no `authorized_keys` juggling, no broken `.local` hostnames behind VM NAT, and no fragile `nohup`/`tmux` wrappers. `lanx` gives you one-command pairing, automatic IP-drift recovery, daemon-managed detached jobs, process-group cleanup on disconnect, idempotent `--request-id` retries, and structured `--json` responses.
- **vs. Tailscale / overlay VPNs**: Pure local peer-to-peer LAN traffic with no external account, no control server, and no TUN/VPN interface fighting your local proxy stack.
- **Built for AI agents and humans**: Non-interactive commands support `--json` with explicit `execution_state` (`not_started`, `unknown`) and embed a ready-to-use agent skill prompt (`lanx skills get`).

| Feature | `lanx` | Raw SSH | Overlay VPN + SSH |
|---|---|---|---|
| Single static binary (controller + target) | Yes | No (`sshd` + client) | No |
| Zero-certificate E2EE pairing | Noise_XX / Noise_IK | Manual key files | Account / control plane |
| Automatic LAN IP-drift recovery (even across VM NAT) | Cache → mDNS → `/24` probe | Manual IP / DNS | Overlay IP |
| No TUN/VPN routing conflicts with local proxies | Yes | Yes | Often conflicts |
| Daemon-managed detached jobs + idempotent retries | Built-in | DIY (`tmux`/`nohup`) | DIY |
| Built-in AI agent `--json` contract & embedded skill | Built-in | No | No |

## Installation

### Prebuilt binaries (macOS & Linux)

```sh
curl -fsSL https://raw.githubusercontent.com/shan-mx/lanx/main/scripts/install.sh | sh
```

Install a specific version:

```sh
curl -fsSL https://raw.githubusercontent.com/shan-mx/lanx/main/scripts/install.sh | sh -s -- v0.1.0
```

The installer verifies the binary against `SHA256SUMS` and places it in `~/.local/bin/lanx` (override with `LANX_INSTALL_DIR`).

### With Go (`go 1.24+`)

```sh
go install github.com/shan-mx/lanx/cmd/lanx@latest
```

### Platform support

- **macOS** (`arm64`, `amd64`) — includes `launchd` user service integration
- **Linux & WSL2** (`arm64`, `amd64`) — includes `systemd --user` service integration *(note: WSL2 LAN reachability depends on Windows networking mode, such as mirrored networking)*
- **Windows native daemon**: not supported in v0.1 (planned on roadmap)

## Quick Start

### 1. Start the daemon on the target machine

Run in the foreground:

```sh
lanx daemon --name workstation
```

Or install OS autostart (`launchd` on macOS, `systemd --user` on Linux):

```sh
lanx service install
lanx service status
```

The daemon listens on TCP port `54117` by default. Use `--listen :54118` for a custom port, or `--listen none` on a controller-only machine that only hosts persistent outbound port forwards. Uninstalling the service (`lanx service uninstall`) removes only the OS autostart entry and keeps your `lanx` binary intact.

### 2. Pair controller and target

On the target machine:

```sh
lanx pair invite
# Or lock this peer by default and require explicit time-limited grants:
lanx pair invite --temporary
```

On the controller machine (prefer `--stdin` to keep invite tokens out of shell history):

```sh
printf '%s\n' '<invite-token>' | lanx pair join --stdin --slug workstation
```

Verify that the 8-character SAS code (`XXXX-XXXX`) matches on both screens and approve (`y`) on the target machine.

### Temporary access (optional, per peer)

For personal laptops or sensitive hosts that should stay locked unless explicitly opened for a short window:

```sh
# Switch an existing peer to temporary mode (immediately locks & drops active sessions)
lanx peers mode <peer> temporary

# Open a time-limited window on the target host (default 30m; repeat to extend without dropping sessions)
lanx peers allow <peer> --for 30m

# Inspect peer modes and remaining grant time
lanx peers list
lanx daemon status

# Close early (immediately disconnects active sessions and stops managed jobs)
lanx peers lock <peer>
```

Temporary grants live only in daemon memory (restarting the daemon resets them to locked) and enforce wall-clock deadlines even across host sleep.

### 3. Run commands, jobs, shells, transfers, and port forwards

```sh
# Check paired hosts & refresh cached addresses
lanx devices
lanx status workstation

# Direct literal argv execution (default — all local flags come before <device>)
lanx run workstation uname -a
lanx run --timeout 30s workstation git -C /repo status --short

# Explicit shell expression (-s) or login shell (-l)
lanx run -s workstation 'ls -la | head -n 5'
lanx run -l -s workstation 'command -v uv'

# Run a local script file or stdin script (up to 48 KiB UTF-8)
lanx run -f ./build.sh workstation
printf 'echo "$HOME"\n' | lanx run -f - workstation

# Detached background jobs with idempotency & log inspection
lanx run -d --request-id build-42 workstation make -j8
lanx jobs list workstation
lanx jobs status workstation build-42
lanx jobs logs workstation build-42
lanx jobs kill workstation build-42

# Interactive login PTY shell (~. closes session)
lanx shell workstation

# Binary-safe file copy with end-to-end SHA-256 verification
lanx cp ./artifact.tar.gz workstation:~/artifact.tar.gz
lanx cp -n workstation:~/artifact.tar.gz ./artifact.tar.gz

# Persistent loopback port forwarding (managed by local daemon)
lanx forward add workstation 18000:8000
lanx forward list
lanx forward remove 18000

# Foreground-only port forwarding (Ctrl-C stops)
lanx forward run workstation 18000:8000
```

## How Automatic IP-Drift Recovery Works

When you address a target by slug (without `--addr`):

1. `lanx` races its cached LAN endpoint(s) first (`150 ms` head start).
2. If unreachable, it queries mDNS (`<device_id>._lanx._tcp.local.`).
3. If mDNS cannot cross your network boundary (for example, a VM behind NAT), `lanx` probes the target's remembered private IPv4 `/24` outward from the last known host octet on its remembered port, coalescing concurrent callers per device.
4. Every probe runs a real 1-RTT **Noise_IK** handshake against the target's pinned X25519 public key. Wrong hosts fail silently without leaking credentials; only an authenticated endpoint updates `devices.json`.

Passing `--addr host:port` dials that endpoint strictly without fallback so network diagnostics stay predictable.

## Using `lanx` with AI Agents

Print the built-in agent instruction prompt and drop it into your agent's skills or system context:

```sh
lanx skills get
```

Pass `--json` to any non-interactive command for a uniform single-line JSON envelope (`schema_version`, `ok`, `command`, `device`, `data`, `error`). For `lanx run --json`, `ok: true` indicates the RPC completed while the CLI still propagates the remote process exit code.

## Security Model (Summary)

- **Single X25519 device identity** stored in `~/.lanx/identity.json` (`0600`).
- **Noise_XX pairing** pins the target fingerprint before releasing `msg3` or the single-use `pair_code`, with SAS confirmation.
- **Noise_IK authenticated RPC** binds the 6-byte `LNX1` wire header into the Noise prologue; unknown static keys are dropped during handshake.
- **Pairing grants trusted OS-user access** (comparable to SSH `authorized_keys`). Revoke any controller immediately with `lanx peers revoke <peer>` to drop active sessions, forwards, and running jobs.
- **Loopback-only port forwarding**: `forward.dial` strictly dials literal `127.0.0.1` / `::1` / `localhost` without DNS lookups.

See [docs/security.md](docs/security.md) for the full threat model and operational boundaries.

## License

[MIT](LICENSE)
