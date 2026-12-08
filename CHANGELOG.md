# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Offline JWKS signature verification via `--jwks <file.json>` supporting RSA (`RS256/384/512`) and EC (`ES256/384/512`) keys with `kid` matching and single-key fallback.
- `jwtpeek sign` subcommand for generating local development HMAC (`HS256/384/512`) tokens with `--secret`, `--claim`, `--exp`, and `--kid`.
- `--raw` flag to print the raw JSON payload for piping directly to `jq`.
- Explicit `NO_COLOR` environment variable support and unit/CLI tests.
- Synthetic test-only JWKS and token fixtures in `examples/`.

## [0.1.0] - 2026-12-08

### Added

- Initial offline JWT decoder with automatic `Bearer ` prefix stripping and stdin support.
- Human-readable timestamp evaluation (`iat`, `nbf`, `exp`) and `--check-exp` CI exit code.
- Offline signature verification for HMAC (`--secret`) and PEM public keys/certificates (`--pub`).
- `--json`, `--claim`, `--no-color`, `--version`, and `--help` flags.
- Automated multi-platform release workflow and Homebrew/Go installation instructions.
