# Examples

> **Note:** Every key and token in this directory is a **synthetic, test-only fixture** generated solely for local demonstrations. The corresponding private key was discarded immediately after generating the sample token. Never use test fixtures in production.

## Files

- `jwks.json` — sample offline JWKS containing a single synthetic P-256 (`ES256`) public key (`kid: "test-only-ec-256"`).
- `token.jwt` — sample `ES256` JWT signed with that test-only key.

## Try It Locally

```sh
# Decode and verify the sample token offline against the sample JWKS
jwtpeek --jwks examples/jwks.json "$(cat examples/token.jwt)"

# Output raw JSON payload for jq
jwtpeek --raw "$(cat examples/token.jwt)" | jq .sub

# Generate a fresh local dev HS256 token and verify it
TOKEN=$(jwtpeek sign --secret dev-only-secret --claim sub=123 --claim role=admin --exp 1h)
jwtpeek --secret dev-only-secret --check-exp "$TOKEN"
```
