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
	"math/big"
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

func makeRSATokenWithKid(t *testing.T, alg, kid string, payload map[string]any, priv *rsa.PrivateKey) string {
	t.Helper()
	hdrMap := map[string]any{"alg": alg, "typ": "JWT"}
	if kid != "" {
		hdrMap["kid"] = kid
	}
	hdr, _ := json.Marshal(hdrMap)
	pl, _ := json.Marshal(payload)
	input := b64(hdr) + "." + b64(pl)
	hashAlg, digest := hashInput(alg, input)
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, hashAlg, digest)
	if err != nil {
		t.Fatalf("rsa sign: %v", err)
	}
	return input + "." + b64(sig)
}

func makeECDSATokenWithKid(t *testing.T, alg, kid string, payload map[string]any, priv *ecdsa.PrivateKey) string {
	t.Helper()
	hdrMap := map[string]any{"alg": alg, "typ": "JWT"}
	if kid != "" {
		hdrMap["kid"] = kid
	}
	hdr, _ := json.Marshal(hdrMap)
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

func rsaToJWK(kid, alg string, pub *rsa.PublicKey) JWK {
	eBytes := big.NewInt(int64(pub.E)).Bytes()
	return JWK{
		Kty: "RSA",
		Kid: kid,
		Use: "sig",
		Alg: alg,
		N:   b64(pub.N.Bytes()),
		E:   b64(eBytes),
	}
}

func ecToJWK(kid, crv, alg string, pub *ecdsa.PublicKey) JWK {
	byteLen := (pub.Curve.Params().BitSize + 7) / 8
	xBuf := make([]byte, byteLen)
	yBuf := make([]byte, byteLen)
	pub.X.FillBytes(xBuf)
	pub.Y.FillBytes(yBuf)
	return JWK{
		Kty: "EC",
		Kid: kid,
		Use: "sig",
		Alg: alg,
		Crv: crv,
		X:   b64(xBuf),
		Y:   b64(yBuf),
	}
}

func TestVerifyJWKS(t *testing.T) {
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa generate: %v", err)
	}
	ec256Priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ec384Priv, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	ec521Priv, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)

	multiJWKS, _ := json.Marshal(JWKS{
		Keys: []JWK{
			{Kty: "RSA", Kid: "enc-key", Use: "enc", N: b64(rsaPriv.N.Bytes()), E: b64(big.NewInt(int64(rsaPriv.E)).Bytes())},
			rsaToJWK("rsa-1", "", &rsaPriv.PublicKey),
			ecToJWK("ec-256", "P-256", "ES256", &ec256Priv.PublicKey),
			ecToJWK("ec-384", "P-384", "ES384", &ec384Priv.PublicKey),
			ecToJWK("ec-521", "P-521", "ES512", &ec521Priv.PublicKey),
		},
	})

	for _, alg := range []string{"RS256", "RS384", "RS512"} {
		tok, err := Parse(makeRSATokenWithKid(t, alg, "rsa-1", map[string]any{"sub": "u1"}, rsaPriv))
		if err != nil {
			t.Fatalf("Parse %s: %v", alg, err)
		}
		if err := VerifyJWKS(tok, multiJWKS); err != nil {
			t.Fatalf("VerifyJWKS %s failed: %v", alg, err)
		}
	}

	ecCases := []struct {
		alg  string
		kid  string
		priv *ecdsa.PrivateKey
	}{
		{"ES256", "ec-256", ec256Priv},
		{"ES384", "ec-384", ec384Priv},
		{"ES512", "ec-521", ec521Priv},
	}
	for _, tc := range ecCases {
		tok, err := Parse(makeECDSATokenWithKid(t, tc.alg, tc.kid, map[string]any{"sub": "u2"}, tc.priv))
		if err != nil {
			t.Fatalf("Parse %s: %v", tc.alg, err)
		}
		if err := VerifyJWKS(tok, multiJWKS); err != nil {
			t.Fatalf("VerifyJWKS %s failed: %v", tc.alg, err)
		}
	}

	// Single-key JWKS fallback when token has no kid
	singleJWKS, _ := json.Marshal(JWKS{Keys: []JWK{ecToJWK("only-key", "P-256", "ES256", &ec256Priv.PublicKey)}})
	noKidTok, _ := Parse(makeECDSATokenWithKid(t, "ES256", "", map[string]any{"sub": "nokid"}, ec256Priv))
	if err := VerifyJWKS(noKidTok, singleJWKS); err != nil {
		t.Fatalf("VerifyJWKS single-key fallback failed: %v", err)
	}

	// Token without kid against multi-key JWKS should fail
	if err := VerifyJWKS(noKidTok, multiJWKS); err == nil {
		t.Fatal("expected error when token has no kid and JWKS has multiple signing keys")
	}

	// Unknown kid should fail
	unknownKidTok, _ := Parse(makeECDSATokenWithKid(t, "ES256", "missing-kid", map[string]any{"sub": "u"}, ec256Priv))
	if err := VerifyJWKS(unknownKidTok, multiJWKS); err == nil {
		t.Fatal("expected error for unknown kid")
	}

	// JWK alg mismatch should fail (ec-256 has alg=ES256, token claims ES384)
	algMismatchTok, _ := Parse(makeECDSATokenWithKid(t, "ES384", "ec-256", map[string]any{"sub": "u"}, ec384Priv))
	if err := VerifyJWKS(algMismatchTok, multiJWKS); err == nil {
		t.Fatal("expected error for JWK alg mismatch")
	}

	// Wrong key signature should fail
	otherEC, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	wrongSigTok, _ := Parse(makeECDSATokenWithKid(t, "ES256", "ec-256", map[string]any{"sub": "u"}, otherEC))
	if err := VerifyJWKS(wrongSigTok, multiJWKS); err == nil {
		t.Fatal("expected signature mismatch for wrong EC key")
	}

	// Invalid JWKS JSON and empty JWKS
	if err := VerifyJWKS(noKidTok, []byte("{bad json")); err == nil {
		t.Fatal("expected error for invalid JWKS JSON")
	}
	if err := VerifyJWKS(noKidTok, []byte(`{"keys":[]}`)); err == nil {
		t.Fatal("expected error for empty JWKS")
	}
}

func TestCLIFlagsJWKS(t *testing.T) {
	nowFn := func() time.Time { return time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC) }
	ecPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	jwksBytes, _ := json.Marshal(JWKS{Keys: []JWK{ecToJWK("k1", "P-256", "ES256", &ecPriv.PublicKey)}})
	jwksPath := filepath.Join(t.TempDir(), "jwks.json")
	if err := os.WriteFile(jwksPath, jwksBytes, 0600); err != nil {
		t.Fatalf("write jwks: %v", err)
	}

	validTok := makeECDSATokenWithKid(t, "ES256", "k1", map[string]any{"sub": "jwks-cli"}, ecPriv)
	var out, errBuf bytes.Buffer
	code := run([]string{"--jwks", jwksPath, "--no-color", validTok}, strings.NewReader(""), &out, &errBuf, nowFn)
	if code != 0 || !strings.Contains(out.String(), "VALID (ES256)") {
		t.Fatalf("--jwks valid: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// Mutual exclusion: --jwks and --secret
	out.Reset()
	errBuf.Reset()
	code = run([]string{"--jwks", jwksPath, "--secret", "s", validTok}, strings.NewReader(""), &out, &errBuf, nowFn)
	if code != 2 {
		t.Fatalf("--jwks + --secret: got code %d, want 2", code)
	}

	// Missing JWKS file exits 2
	out.Reset()
	errBuf.Reset()
	code = run([]string{"--jwks", filepath.Join(t.TempDir(), "missing.json"), validTok}, strings.NewReader(""), &out, &errBuf, nowFn)
	if code != 2 {
		t.Fatalf("--jwks missing file: got code %d, want 2", code)
	}
}

func TestSignHMACAndCLI(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }

	// Unit test SignHMAC across HS256/384/512
	for _, alg := range []string{"HS256", "HS384", "HS512"} {
		raw, err := SignHMAC(alg, map[string]any{"kid": "dev-1"}, map[string]any{"sub": "123"}, []byte("sec"))
		if err != nil {
			t.Fatalf("SignHMAC %s: %v", alg, err)
		}
		tok, err := Parse(raw)
		if err != nil {
			t.Fatalf("Parse signed %s: %v", alg, err)
		}
		if tok.Alg != alg || tok.Kid != "dev-1" {
			t.Fatalf("signed header mismatch: alg=%q kid=%q", tok.Alg, tok.Kid)
		}
		if err := VerifyHMAC(tok, []byte("sec")); err != nil {
			t.Fatalf("VerifyHMAC %s: %v", alg, err)
		}
	}

	if _, err := SignHMAC("HS256", nil, nil, nil); err == nil {
		t.Fatal("SignHMAC accepted empty secret")
	}
	if _, err := SignHMAC("RS256", nil, nil, []byte("sec")); err == nil {
		t.Fatal("SignHMAC accepted non-HMAC alg")
	}

	// CLI sign subcommand
	var out, errBuf bytes.Buffer
	code := run([]string{"sign", "--secret", "dev-secret", "--claim", "sub=123", "--claim", "role=admin", "--exp", "1h", "--kid", "k-local"}, strings.NewReader(""), &out, &errBuf, nowFn)
	if code != 0 {
		t.Fatalf("sign CLI failed: code=%d err=%q", code, errBuf.String())
	}
	signed := strings.TrimSpace(out.String())
	tok, err := Parse(signed)
	if err != nil {
		t.Fatalf("Parse CLI-signed token: %v", err)
	}
	if tok.Payload["sub"] != "123" || tok.Payload["role"] != "admin" || tok.Kid != "k-local" {
		t.Fatalf("unexpected signed claims/kid: payload=%+v kid=%q", tok.Payload, tok.Kid)
	}
	ts := CheckTime(tok, now)
	if !ts.Valid() || ts.Exp == nil || ts.Exp.Unix != now.Add(1*time.Hour).Unix() || ts.Iat == nil || ts.Iat.Unix != now.Unix() {
		t.Fatalf("unexpected timestamps on signed token: %+v", ts)
	}

	// Verify signed token via CLI
	out.Reset()
	errBuf.Reset()
	code = run([]string{"--secret", "dev-secret", "--check-exp", "--no-color", signed}, strings.NewReader(""), &out, &errBuf, nowFn)
	if code != 0 || !strings.Contains(out.String(), "VALID (HS256)") {
		t.Fatalf("verify CLI-signed token: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// Error cases for sign subcommand
	errCases := [][]string{
		{"sign"},
		{"sign", "--secret", "s", "--claim", "badclaim"},
		{"sign", "--secret", "s", "--exp", "notaduration"},
		{"sign", "--secret", "s", "extra-arg"},
	}
	for _, args := range errCases {
		out.Reset()
		errBuf.Reset()
		if c := run(args, strings.NewReader(""), &out, &errBuf, nowFn); c != 2 {
			t.Fatalf("sign %v: got code %d, want 2", args, c)
		}
	}

	// sign --help exits 0
	out.Reset()
	if c := run([]string{"sign", "--help"}, strings.NewReader(""), &out, &errBuf, nowFn); c != 0 || !strings.Contains(out.String(), "jwtpeek sign") {
		t.Fatalf("sign --help: code=%d out=%q", c, out.String())
	}
}

func TestCLIRawOutput(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }
	tok := makeHMACToken(t, "HS256", map[string]any{"sub": "raw-42", "exp": now.Add(1 * time.Hour).Unix()}, []byte("s"))

	var out, errBuf bytes.Buffer
	code := run([]string{"--raw", "--secret", "s", tok}, strings.NewReader(""), &out, &errBuf, nowFn)
	if code != 0 {
		t.Fatalf("--raw valid: code=%d err=%q", code, errBuf.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(out.Bytes(), &payload); err != nil {
		t.Fatalf("--raw output is not valid JSON: %v\n%s", err, out.String())
	}
	if payload["sub"] != "raw-42" {
		t.Fatalf("--raw payload sub=%v, want raw-42", payload["sub"])
	}

	// --raw with invalid secret still exits 1 while printing raw payload
	out.Reset()
	errBuf.Reset()
	code = run([]string{"--raw", "--secret", "wrong", tok}, strings.NewReader(""), &out, &errBuf, nowFn)
	if code != 1 {
		t.Fatalf("--raw wrong secret: got code %d, want 1", code)
	}

	// Conflicting output flags exit 2
	out.Reset()
	errBuf.Reset()
	if c := run([]string{"--raw", "--json", tok}, strings.NewReader(""), &out, &errBuf, nowFn); c != 2 {
		t.Fatalf("--raw --json: got code %d, want 2", c)
	}
}

func TestNoColor(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	if shouldUseColor(false, true) {
		t.Fatal("shouldUseColor returned true when NO_COLOR=1")
	}

	t.Setenv("NO_COLOR", "")
	if !shouldUseColor(false, true) {
		t.Fatal("shouldUseColor returned false on TTY when NO_COLOR is empty")
	}
	if shouldUseColor(true, true) {
		t.Fatal("shouldUseColor returned true when --no-color is set")
	}
	if shouldUseColor(false, false) {
		t.Fatal("shouldUseColor returned true when stdout is not a TTY")
	}

	raw := makeHMACToken(t, "HS256", map[string]any{"sub": "c1"}, []byte("s"))
	tok, _ := Parse(raw)
	ts := CheckTime(tok, time.Now())

	var noColorBuf, colorBuf bytes.Buffer
	printPretty(&noColorBuf, tok, ts, sigResult{}, false)
	if strings.Contains(noColorBuf.String(), "\033[") {
		t.Fatalf("unexpected ANSI escape sequence when color=false: %q", noColorBuf.String())
	}
	printPretty(&colorBuf, tok, ts, sigResult{}, true)
	if !strings.Contains(colorBuf.String(), "\033[") {
		t.Fatalf("expected ANSI escape sequence when color=true: %q", colorBuf.String())
	}
}
