# jwtpeek

[![CI](https://github.com/rfc1180/jwtpeek/actions/workflows/ci.yml/badge.svg)](https://github.com/rfc1180/jwtpeek/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Safe, offline JWT decoder, expiry checker, and signature verifier. Zero external dependencies — Go standard library only. Never sends tokens over the network.

```text
$ jwtpeek --secret my-dev-secret "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c3JfNDJkIiwiZW1haWwiOiJkZXZAZXhhbXBsZS5jb20iLCJyb2xlIjoiYWRtaW4iLCJpYXQiOjE3NzAwMDAwMDAsImV4cCI6MTc3MDM1NjQwMH0.4aBc..."
HEADER
{
  "alg": "HS256",
  "typ": "JWT"
}

PAYLOAD
{
  "sub": "usr_42d",
  "email": "dev@example.com",
  "role": "admin",
  "iat": 1770000000,
  "exp": 1770356400
}

TIMESTAMPS
  iat: 2026-02-02T02:40:00Z  (issued 1h ago)
  exp: 2026-02-06T05:40:00Z  (valid for 4d 3h)

SIGNATURE
  VALID (HS256)
```

## Install

```bash
# Homebrew (macOS / Linux)
brew install rfc1180/tap/jwtpeek

# Or Go
go install github.com/rfc1180/jwtpeek@latest
```

Prebuilt macOS/Linux binaries are also available on [GitHub Releases](https://github.com/rfc1180/jwtpeek/releases/latest).

Or build from source:

```sh
git clone https://github.com/rfc1180/jwtpeek.git
cd jwtpeek
go build -o jwtpeek .
```

## Usage

```sh
# Decode a token (optional "Bearer " prefix is stripped automatically)
jwtpeek "$TOKEN"

# Read from stdin
echo "$TOKEN" | jwtpeek
pbpaste | jwtpeek

# Verify HMAC signature (HS256 / HS384 / HS512)
jwtpeek --secret "$JWT_SECRET" "$TOKEN"

# Verify RSA or ECDSA signature (RS256/384/512, ES256/384/512) using a PEM public key or certificate
jwtpeek --pub ./public.pem "$TOKEN"

# Extract a single claim for scripting
jwtpeek --claim sub "$TOKEN"

# Fail in CI or shell scripts if expired or not yet valid (nbf)
jwtpeek --check-exp "$TOKEN"

# Machine-readable JSON output
jwtpeek --json "$TOKEN"
```

## Flags

| Flag | Description |
| --- | --- |
| `--secret <key>` | Verify HMAC signature (`HS256`, `HS384`, `HS512`) |
| `--pub <file.pem>` | Verify public-key signature (`RS256/384/512`, `ES256/384/512`) |
| `--json` | Output structured JSON (`header`, `payload`, `timestamps`, `signature`) |
| `--claim <key>` | Print a single payload claim value (raw string or JSON value) |
| `--check-exp` | Exit with code `1` if token is expired (`exp`) or not yet valid (`nbf`) |
| `--no-color` | Disable ANSI colors (also respects `NO_COLOR` and non-TTY stdout) |
| `--version` | Print version and exit |
| `--help`, `-h` | Show usage |

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Success (and all requested checks passed) |
| `1` | Signature invalid, token expired/not-yet-valid (`--check-exp`), or `--claim` not found |
| `2` | Invalid usage, malformed JWT, or I/O error |

## Related

- [certwatch](https://github.com/rfc1180/certwatch) — bulk TLS/SSL certificate & expiry monitor
- [envguard](https://github.com/rfc1180/envguard) — `.env` validator & secret-leak catcher

## License

[MIT](LICENSE)
