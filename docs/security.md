# Security Model

## Trust Model

`lanx` is designed for **personal trusted LAN hosts** (similar in trust scope to SSH `authorized_keys`).

- Pairing a controller with a target grants that controller full command execution, interactive login shell, file transfer, and loopback port forwarding as the OS user running `lanx daemon`.
- `lanx` intentionally does not implement a multi-tenant permission sandbox; if a controller should not have OS-user access to a machine, do not pair it.
- To withdraw trust immediately, run `lanx peers revoke <peer>` on the target machine. Revocation removes the peer's X25519 key, rejects future handshakes, closes active sessions, and terminates running jobs and PTYs owned by that peer.

## Temporary Access (Per-Peer On-Demand Grants)

For sensitive machines (such as a personal laptop or sandbox host) that should not remain continuously controllable by a paired peer, configure that peer in `temporary` access mode:

- Pair directly in temporary mode with `lanx pair invite --temporary` (starts locked), or switch an existing `always` peer with `lanx peers mode <peer> temporary` (immediately locks and terminates active sessions; setting `temporary` on an already-temporary peer is a no-op and preserves any open grant).
- Grant a time-bounded window on the target host with `lanx peers allow <peer> --for 30m` (repeating `allow` before expiry resets the deadline to `now + duration` without dropping active sessions), or close early with `lanx peers lock <peer>`.
- Normal re-pairing (`lanx pair invite`) preserves an existing peer's `temporary` restriction; only explicit `lanx peers mode <peer> always` promotes a peer back to permanent access.
- **In-memory grants & sleep handling**: Temporary grants live only in daemon memory and reset to `locked` across daemon restarts. Expiry tracks both wall-clock and monotonic deadlines so host sleep/suspend cannot extend an authorization window beyond real elapsed time: after wake, new RPCs are rejected immediately and any active streaming sessions/jobs are reaped within seconds by the wall-clock sweeper.
- **Teardown contract**: Expiration or `lanx peers lock` immediately rejects new RPCs, closes active connections (including active `forward` streams), and initiates termination of managed jobs and PTYs (`SIGTERM` → 2s grace → `SIGKILL`).
- **Scope boundary**: Temporary access bounds **when** a peer may connect via `lanx`; during an open grant, the peer still executes with the daemon's full OS user permissions. Closing a window does not undo system changes already made during the grant, nor can it guarantee cleanup of detached processes that escape process groups. Do not downgrade a daemon to a version that lacks `access_mode` support after configuring `temporary` peers.

## Why Encryption Matters on a LAN

1. **Safe IP-drift recovery**: Active `/24` rediscovery probes unknown hosts on the LAN. With `Noise_IK`, each probe encrypts to the target's pinned X25519 public key — wrong hosts fail handshake silently without ever receiving a password or token, and cannot spoof a paired device.
2. **Untrusted network exposure**: Laptops running `lanx service install` frequently join hotel, cafe, or office Wi-Fi networks. Strong cryptographic mutual authentication prevents unauthorized LAN peers from executing commands.
3. **Zero certificate administration**: Noise requires no CA, no expiring TLS certificates, and no IP-bound SANs.

## Pairing & Authentication Guarantees

- **Single X25519 Identity**: Stored at `~/.lanx/identity.json` with `0600` permissions inside a `0700` state directory. `DeviceID` is deterministically derived from `SHA-256("lanx-id-v1" || x25519_pub)`.
- **MITM Protection during Pairing (`Noise_XX`)**: The out-of-band invite token carries the full 256-bit X25519 fingerprint and a 128-bit single-use `pair_code`. The controller verifies the remote static key immediately after `msg2` and aborts with `FINGERPRINT_MISMATCH` before transmitting `msg3` or `pair_code`. Both sides additionally display a handshake-bound 8-hex SAS (`XXXX-XXXX`).
- **Single-Use Atomic Claim**: Only one pairing window can be open at a time, and the first valid request atomically consumes the slot.
- **Monotonic Authorization Epochs**: `authorized_peers.json` assigns a strictly increasing `epoch` across pairings and revocations so a revoked-then-re-paired peer never reuses an old authorization epoch.

## Network & Local Boundaries

- **Loopback-Only Port Forwarding**: `forward.dial` only connects to literal `127.0.0.1`, `::1`, or `localhost` without invoking system DNS, preventing SSRF/pivoting to arbitrary remote hosts.
- **Control-Only Daemon Mode**: On controller machines that only need persistent outbound port forwarding, run `lanx daemon --listen none` (or `lanx service install --listen none`) to skip opening an inbound LAN TCP listener completely.
- **Private Control Socket**: The local daemon control socket is created with `0600` permissions inside `~/.lanx/run/` (`0700`, falling back to `/tmp/lanx-<uid>` only if the path exceeds Unix `sun_path` limits). Both server and client validate directory ownership and permissions.
- **Data Integrity on File Transfers**: Uploads and downloads stream into exclusive same-directory `.lanx-tmp-*` files, verify end-to-end 32-byte SHA-256 digests, `fsync`, strip special permission bits (`setuid`/`setgid`/`sticky`), and commit atomically via `rename` (or `link` for `-n/--no-clobber`).

## Known Limitations

- **Unix Process-Group Teardown**: Foreground disconnect and `jobs kill` terminate the command's process group (`SIGTERM` → 2s grace → `SIGKILL`). A child process that explicitly calls `setsid()` to leave its process group can outlive teardown.
- **Daemon Restarts**: Orderly daemon shutdown terminates managed jobs cleanly; crash restarts mark previously running records as `interrupted`. Processes are not re-attached across daemon restarts.
- **Job Metadata & Logs**: Commands and logs (retaining up to the first 2 MiB per job, pruned on daemon startup, job completion, and `jobs list` beyond 24 hours / 100 completed jobs) are stored under `~/.lanx/jobs/` (`0600`). Avoid placing plaintext secrets in command arguments.
