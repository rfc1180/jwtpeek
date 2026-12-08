package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"hash"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func b64(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}

func makeHMACToken(t *testing.T, alg string, payload map[string]any, secret []byte) string {
	t.Helper()
	hdr, _ := json.Marshal(map[string]any{"alg": alg, "typ": "JWT"})
	pl, _ := json.Marshal(payload)
	input := b64(hdr) + "." + b64(pl)

	var h func() hash.Hash
	switch alg {
	case "HS256":
		h = sha256.New
	case "HS384":
		h = sha512.New384
	case "HS512":
		h = sha512.New
	default:
		return input + "."
	}
	mac := hmac.New(h, secret)
	mac.Write([]byte(input))
	return input + "." + b64(mac.Sum(nil))
}

func makeRSAToken(t *testing.T, alg string, payload map[string]any, priv *rsa.PrivateKey) string {
	t.Helper()
	hdr, _ := json.Marshal(map[string]any{"alg": alg, "typ": "JWT"})
	pl, _ := json.Marshal(payload)
	input := b64(hdr) + "." + b64(pl)

	var hashAlg crypto.Hash
	var digest []byte
	switch alg {
	case "RS256":
		sum := sha256.Sum256([]byte(input))
		hashAlg, digest = crypto.SHA256, sum[:]
	case "RS384":
		sum := sha512.Sum384([]byte(input))
		hashAlg, digest = crypto.SHA384, sum[:]
	case "RS512":
		sum := sha512.Sum512([]byte(input))
		hashAlg, digest = crypto.SHA512, sum[:]
	}
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, hashAlg, digest)
	if err != nil {
		t.Fatalf("rsa sign: %v", err)
	}
	return input + "." + b64(sig)
}

func makeECDSAToken(t *testing.T, alg string, payload map[string]any, priv *ecdsa.PrivateKey) string {
	t.Helper()
	hdr, _ := json.Marshal(map[string]any{"alg": alg, "typ": "JWT"})
	pl, _ := json.Marshal(payload)
	input := b64(hdr) + "." + b64(pl)

	_, digest := hashInput(alg, input)
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest)
	if err != nil {
		t.Fatalf("ecdsa sign: %v", err)
	}
	_, keySize := ecParams(alg)
	sig := make([]byte, 2*keySize)
	r.FillBytes(sig[:keySize])
	s.FillBytes(sig[keySize:])
	return input + "." + b64(sig)
}

func TestParseAndBearerStrip(t *testing.T) {
	raw := makeHMACToken(t, "HS256", map[string]any{"sub": "user-42", "role": "admin"}, []byte("s3cr3t"))

	cases := []string{
		raw,
		"Bearer " + raw,
		"bearer " + raw,
		"  BEARER   " + raw + "\n",
	}
	for _, in := range cases {
		tok, err := Parse(in)
		if err != nil {
			t.Fatalf("Parse(%q) unexpected error: %v", in, err)
		}
		if tok.Alg != "HS256" {
			t.Fatalf("got alg %q, want HS256", tok.Alg)
		}
		if tok.Payload["sub"] != "user-42" {
			t.Fatalf("got sub %v, want user-42", tok.Payload["sub"])
		}
	}

	badCases := []string{"", "not-a-jwt", "a.b", "a.b.c.d", "!!!.!!!.!!!"}
	for _, bad := range badCases {
		if _, err := Parse(bad); err == nil {
			t.Fatalf("Parse(%q) expected error, got nil", bad)
		}
	}
}

func TestVerifyHMAC(t *testing.T) {
	secret := []byte("top-secret-key")
	for _, alg := range []string{"HS256", "HS384", "HS512"} {
		raw := makeHMACToken(t, alg, map[string]any{"sub": "123"}, secret)
		tok, err := Parse(raw)
		if err != nil {
			t.Fatalf("Parse %s: %v", alg, err)
		}
		if err := VerifyHMAC(tok, secret); err != nil {
			t.Fatalf("VerifyHMAC %s failed: %v", alg, err)
		}
		if err := VerifyHMAC(tok, []byte("wrong-secret")); err == nil {
			t.Fatalf("VerifyHMAC %s accepted wrong secret", alg)
		}
	}

	noneRaw := makeHMACToken(t, "none", map[string]any{"sub": "123"}, nil)
	noneTok, err := Parse(noneRaw)
	if err != nil {
		t.Fatalf("Parse none: %v", err)
	}
	if err := VerifyHMAC(noneTok, secret); err == nil {
		t.Fatal("VerifyHMAC accepted alg=none")
	}
}

func TestVerifyRSA(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa generate: %v", err)
	}
	otherPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa generate other: %v", err)
	}

	pkixDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("marshal pkix: %v", err)
	}
	pkixPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pkixDER})
	pkcs1PEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: x509.MarshalPKCS1PublicKey(&priv.PublicKey)})

	otherDER, _ := x509.MarshalPKIXPublicKey(&otherPriv.PublicKey)
	otherPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: otherDER})

	for _, alg := range []string{"RS256", "RS384", "RS512"} {
		raw := makeRSAToken(t, alg, map[string]any{"sub": "rsa-user"}, priv)
		tok, err := Parse(raw)
		if err != nil {
			t.Fatalf("Parse %s: %v", alg, err)
		}
		if err := VerifyPublicKey(tok, pkixPEM); err != nil {
			t.Fatalf("VerifyPublicKey %s (PKIX) failed: %v", alg, err)
		}
		if err := VerifyPublicKey(tok, pkcs1PEM); err != nil {
			t.Fatalf("VerifyPublicKey %s (PKCS1) failed: %v", alg, err)
		}
		if err := VerifyPublicKey(tok, otherPEM); err == nil {
			t.Fatalf("VerifyPublicKey %s accepted wrong RSA key", alg)
		}
	}
}

func TestVerifyECDSA(t *testing.T) {
	curves := []struct {
		alg   string
		curve elliptic.Curve
	}{
		{"ES256", elliptic.P256()},
		{"ES384", elliptic.P384()},
		{"ES512", elliptic.P521()},
	}

	for _, tc := range curves {
		priv, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
		if err != nil {
			t.Fatalf("ecdsa generate %s: %v", tc.alg, err)
		}
		otherPriv, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
		if err != nil {
			t.Fatalf("ecdsa generate other %s: %v", tc.alg, err)
		}

		pubDER, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
		pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})

		otherDER, _ := x509.MarshalPKIXPublicKey(&otherPriv.PublicKey)
		otherPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: otherDER})

		raw := makeECDSAToken(t, tc.alg, map[string]any{"sub": "ec-user"}, priv)
		tok, err := Parse(raw)
		if err != nil {
			t.Fatalf("Parse %s: %v", tc.alg, err)
		}
		if err := VerifyPublicKey(tok, pubPEM); err != nil {
			t.Fatalf("VerifyPublicKey %s failed: %v", tc.alg, err)
		}
		if err := VerifyPublicKey(tok, otherPEM); err == nil {
			t.Fatalf("VerifyPublicKey %s accepted wrong key", tc.alg)
		}
	}
}

func TestTimeChecks(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

	expiredRaw := makeHMACToken(t, "HS256", map[string]any{
		"iat": now.Add(-5 * time.Hour).Unix(),
		"exp": now.Add(-2 * time.Hour).Unix(),
	}, []byte("k"))
	tok, _ := Parse(expiredRaw)
	ts := CheckTime(tok, now)
	if !ts.Expired || ts.Valid() {
		t.Fatalf("expected expired token, got %+v", ts)
	}
	if ts.Exp.Relative != "expired 2h ago" {
		t.Fatalf("got exp relative %q, want %q", ts.Exp.Relative, "expired 2h ago")
	}

	validRaw := makeHMACToken(t, "HS256", map[string]any{
		"iat": now.Add(-1 * time.Hour).Unix(),
		"nbf": now.Add(-30 * time.Minute).Unix(),
		"exp": now.Add(4*24*time.Hour + 3*time.Hour).Unix(),
	}, []byte("k"))
	tok2, _ := Parse(validRaw)
	ts2 := CheckTime(tok2, now)
	if ts2.Expired || ts2.NotYetValid || !ts2.Valid() {
		t.Fatalf("expected valid token, got %+v", ts2)
	}
	if ts2.Exp.Relative != "valid for 4d 3h" {
		t.Fatalf("got exp relative %q, want %q", ts2.Exp.Relative, "valid for 4d 3h")
	}

	futureRaw := makeHMACToken(t, "HS256", map[string]any{
		"nbf": now.Add(15 * time.Minute).Unix(),
		"exp": now.Add(2 * time.Hour).Unix(),
	}, []byte("k"))
	tok3, _ := Parse(futureRaw)
	ts3 := CheckTime(tok3, now)
	if !ts3.NotYetValid || ts3.Valid() {
		t.Fatalf("expected not-yet-valid token, got %+v", ts3)
	}
	if ts3.Nbf.Relative != "valid in 15m" {
		t.Fatalf("got nbf relative %q, want %q", ts3.Nbf.Relative, "valid in 15m")
	}
}

func TestCLIFlagsAndStdin(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }
	secret := "cli-secret"

	validTok := makeHMACToken(t, "HS256", map[string]any{
		"sub":   "usr_99",
		"admin": true,
		"exp":   now.Add(1 * time.Hour).Unix(),
	}, []byte(secret))

	expiredTok := makeHMACToken(t, "HS256", map[string]any{
		"sub": "usr_old",
		"exp": now.Add(-10 * time.Minute).Unix(),
	}, []byte(secret))

	// 1. Stdin + Bearer prefix + --claim
	var out, errBuf bytes.Buffer
	code := run([]string{"--claim", "sub"}, strings.NewReader("Bearer "+validTok+"\n"), &out, &errBuf, nowFn)
	if code != 0 || strings.TrimSpace(out.String()) != "usr_99" {
		t.Fatalf("stdin --claim sub: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// 2. Missing --claim exits 1
	out.Reset()
	errBuf.Reset()
	code = run([]string{"--claim", "nonexistent", validTok}, strings.NewReader(""), &out, &errBuf, nowFn)
	if code != 1 {
		t.Fatalf("missing --claim: got code %d, want 1", code)
	}

	// 3. --json + --secret valid (flags after token)
	out.Reset()
	errBuf.Reset()
	code = run([]string{validTok, "--json", "--secret", secret}, strings.NewReader(""), &out, &errBuf, nowFn)
	if code != 0 {
		t.Fatalf("--json --secret valid: code=%d err=%q", code, errBuf.String())
	}
	var parsed jsonOutput
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid --json output: %v\n%s", err, out.String())
	}
	if parsed.Signature == nil || !parsed.Signature.Verified {
		t.Fatalf("expected verified signature in JSON output: %+v", parsed.Signature)
	}

	// 4. --secret invalid exits 1
	out.Reset()
	errBuf.Reset()
	code = run([]string{"--secret", "wrong", "--no-color", validTok}, strings.NewReader(""), &out, &errBuf, nowFn)
	if code != 1 || !strings.Contains(out.String(), "INVALID") {
		t.Fatalf("--secret invalid: code=%d out=%q", code, out.String())
	}

	// 5. --check-exp on valid vs expired
	out.Reset()
	errBuf.Reset()
	code = run([]string{"--check-exp", "--no-color", validTok}, strings.NewReader(""), &out, &errBuf, nowFn)
	if code != 0 {
		t.Fatalf("--check-exp valid: got code %d, want 0", code)
	}
	out.Reset()
	errBuf.Reset()
	code = run([]string{"--check-exp", "--no-color", expiredTok}, strings.NewReader(""), &out, &errBuf, nowFn)
	if code != 1 || !strings.Contains(out.String(), "expired 10m ago") {
		t.Fatalf("--check-exp expired: code=%d out=%q", code, out.String())
	}

	// 6. --pub with temporary PEM file (ES256)
	ecPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecPubDER, _ := x509.MarshalPKIXPublicKey(&ecPriv.PublicKey)
	ecPubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: ecPubDER})
	pemPath := filepath.Join(t.TempDir(), "pub.pem")
	if err := os.WriteFile(pemPath, ecPubPEM, 0600); err != nil {
		t.Fatalf("write pem: %v", err)
	}
	ecTok := makeECDSAToken(t, "ES256", map[string]any{"sub": "ec-cli"}, ecPriv)
	out.Reset()
	errBuf.Reset()
	code = run([]string{"--pub", pemPath, "--no-color", ecTok}, strings.NewReader(""), &out, &errBuf, nowFn)
	if code != 0 || !strings.Contains(out.String(), "VALID (ES256)") {
		t.Fatalf("--pub valid: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// 7. --version and --help
	out.Reset()
	code = run([]string{"--version"}, strings.NewReader(""), &out, &errBuf, nowFn)
	if code != 0 || !strings.Contains(out.String(), "jwtpeek v") {
		t.Fatalf("--version: code=%d out=%q", code, out.String())
	}
	out.Reset()
	code = run([]string{"--help"}, strings.NewReader(""), &out, &errBuf, nowFn)
	if code != 0 || !strings.Contains(out.String(), "Usage:") {
		t.Fatalf("--help: code=%d out=%q", code, out.String())
	}
}
