# Changelog

All notable changes to `lanx` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Clean-slate `lanx` architecture with single X25519 identity and `LNX1` Noise_XX / Noise_IK wire protocol.
- Automatic LAN IP-drift recovery (cached addresses → `_lanx._tcp` mDNS → coalesced `/24` private IPv4 probe).
- Cobra-based CLI with grouped help, shell completions, and uniform `--json` envelopes (`schema_version: 1`).
- Remote command execution (`run`) with strict SSH-style argument passthrough, script files (`-f`), login shell (`-l`), stdin forwarding, and process-group teardown on disconnect.
- Managed detached jobs (`jobs list/status/logs/kill`) with request-fingerprint idempotency (`REQUEST_ID_CONFLICT`) and crash-restart `interrupted` recovery.
- Interactive login PTY shell (`shell`) with `SIGWINCH` resize, `~.` escape, and TCP keepalive.
- End-to-end SHA-256 verified file transfer (`cp`) with atomic commit and `-n/--no-clobber`.
- Loopback-only TCP port forwarding (`forward list/add/remove/run`) with daemon-managed persistence and `--listen none` control-only daemon mode.
- macOS (`launchd`) and Linux (`systemd --user`) OS autostart management (`service install/uninstall/status`).
- Embedded AI agent skill prompt (`lanx skills get`) and public verified installer (`scripts/install.sh`).
