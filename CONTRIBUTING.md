# Contributing to jwtpeek

Contributions are welcome! `jwtpeek` is designed to stay small, fast, strictly offline, and free of external dependencies.

## Design Principles

- **Zero external dependencies:** Go standard library only (`go.mod` must remain dependency-free).
- **Strictly offline:** Never add network calls or automatic remote JWKS fetching.
- **Script-friendly:** Keep exit codes deterministic (`0` ok, `1` verification/expiry/claim failure, `2` usage/parse/I/O error).

## Local Development

Requires Go 1.22 or newer.

```sh
git clone https://github.com/rfc1180/jwtpeek.git
cd jwtpeek
go vet ./...
go test -v -race ./...
go build -o jwtpeek .
```

## Pull Requests

1. Open an issue first for non-trivial features or breaking CLI changes.
2. Keep commits focused and atomic with clear messages.
3. Add unit and CLI tests for new flags, subcommands, or edge cases.
4. Ensure `go vet ./...` and `go test -v -race ./...` pass before opening a PR.
5. Never commit real secrets, private keys, or production tokens (use synthetic test-only fixtures).
