# Contributing to `lanx`

Thank you for your interest in contributing to `lanx`!

## Development Setup

- Go `1.24+`
- macOS or Linux (WSL2 supported)

```sh
git clone https://github.com/shan-mx/lanx.git
cd lanx
go test -race ./...
go build -o bin/lanx ./cmd/lanx
```

## Code Quality Checks

Before opening a pull request, please ensure:

```sh
gofmt -l .
go vet ./...
go test -race -count=1 ./...
golangci-lint run
```

## Architectural Guidelines

- Keep package boundaries strictly layered (see [docs/architecture.md](docs/architecture.md)).
- Keep `internal/transport` decoupled from `internal/store`, and `internal/control` decoupled from `internal/daemon`.
- Preserve `lanx run`'s single unambiguous CLI grammar (`SetInterspersed(false)` — all local flags before `<device>`).
- Use [Conventional Commits](https://www.conventionalcommits.org/) for commit messages and PR titles (e.g., `feat(cli): ...`, `fix(transport): ...`).
- Update `docs/` and `skill/SKILL.md` whenever user-facing CLI flags, wire frames, or `--json` contracts change.
