package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
	"math"
	"math/big"
	"strconv"
	"strings"
	"time"
)

// Token represents a parsed JWT.
type Token struct {
	Raw          string
	SigningInput string
	HeaderRaw    []byte
	PayloadRaw   []byte
	Signature    []byte
	Header       map[string]any
	Payload      map[string]any
	Alg          string
}

// TimestampInfo holds a decoded Unix timestamp claim and its human-readable forms.
type TimestampInfo struct {
	Unix     int64  `json:"unix"`
	UTC      string `json:"utc"`
	Relative string `json:"relative"`
}

// TimeStatus summarizes exp, iat, and nbf claims relative to a reference time.
type TimeStatus struct {
	Exp         *TimestampInfo `json:"exp,omitempty"`
	Iat         *TimestampInfo `json:"iat,omitempty"`
	Nbf         *TimestampInfo `json:"nbf,omitempty"`
	Expired     bool           `json:"expired"`
	NotYetValid bool           `json:"not_yet_valid"`
}

// Valid reports whether the token is neither expired nor before its nbf time.
func (ts TimeStatus) Valid() bool { return !ts.Expired && !ts.NotYetValid }

// Parse decodes a JWT string (stripping optional "Bearer " prefix and whitespace).
func Parse(input string) (*Token, error) {
	raw := strings.TrimSpace(input)
	if len(raw) >= 7 && strings.EqualFold(raw[:7], "bearer ") {
		raw = strings.TrimSpace(raw[7:])
	}
	if raw == "" {
		return nil, errors.New("empty token")
	}

	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("expected 3 dot-separated segments, got %d", len(parts))
	}

	headerBytes, err := decodeB64URL(parts[0])
	if err != nil {
		return nil, fmt.Errorf("invalid header encoding: %w", err)
	}
	payloadBytes, err := decodeB64URL(parts[1])
	if err != nil {
		return nil, fmt.Errorf("invalid payload encoding: %w", err)
	}
	sigBytes, err := decodeB64URL(parts[2])
	if err != nil {
		return nil, fmt.Errorf("invalid signature encoding: %w", err)
	}

	header, err := decodeJSONObject(headerBytes)
	if err != nil {
		return nil, fmt.Errorf("invalid header JSON: %w", err)
	}
	payload, err := decodeJSONObject(payloadBytes)
	if err != nil {
		return nil, fmt.Errorf("invalid payload JSON: %w", err)
	}

	alg, _ := header["alg"].(string)
	return &Token{
		Raw: raw, SigningInput: parts[0] + "." + parts[1],
		HeaderRaw: headerBytes, PayloadRaw: payloadBytes, Signature: sigBytes,
		Header: header, Payload: payload, Alg: alg,
	}, nil
}

func decodeB64URL(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

func decodeJSONObject(b []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	if m == nil {
		return nil, errors.New("JSON value is null, expected object")
	}
	return m, nil
}

// VerifyHMAC verifies an HS256, HS384, or HS512 signature using secret.
func VerifyHMAC(tok *Token, secret []byte) error {
	var h func() hash.Hash
	switch tok.Alg {
	case "HS256":
		h = sha256.New
	case "HS384":
		h = sha512.New384
	case "HS512":
		h = sha512.New
	default:
		return fmt.Errorf("algorithm %q is not HMAC (expected HS256, HS384, or HS512)", tok.Alg)
	}
	mac := hmac.New(h, secret)
	mac.Write([]byte(tok.SigningInput))
	if !hmac.Equal(tok.Signature, mac.Sum(nil)) {
		return errors.New("signature mismatch")
	}
	return nil
}

// VerifyPublicKey verifies RS256/384/512 or ES256/384/512 using a PEM public key or certificate.
func VerifyPublicKey(tok *Token, pemData []byte) error {
	pub, err := parsePEMPublicKey(pemData)
	if err != nil {
		return err
	}
	switch tok.Alg {
	case "RS256", "RS384", "RS512":
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok {
			return fmt.Errorf("algorithm %s requires an RSA public key, got %T", tok.Alg, pub)
		}
		hashAlg, digest := hashInput(tok.Alg, tok.SigningInput)
		if rsa.VerifyPKCS1v15(rsaPub, hashAlg, digest, tok.Signature) != nil {
			return errors.New("signature mismatch")
		}
		return nil
	case "ES256", "ES384", "ES512":
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return fmt.Errorf("algorithm %s requires an ECDSA public key, got %T", tok.Alg, pub)
		}
		wantCurve, keyBytes := ecParams(tok.Alg)
		if ecPub.Curve != wantCurve {
			return fmt.Errorf("algorithm %s requires curve %s, got %s", tok.Alg, wantCurve.Params().Name, ecPub.Curve.Params().Name)
		}
		if len(tok.Signature) != 2*keyBytes {
			return fmt.Errorf("invalid %s signature length: got %d, want %d", tok.Alg, len(tok.Signature), 2*keyBytes)
		}
		r := new(big.Int).SetBytes(tok.Signature[:keyBytes])
		s := new(big.Int).SetBytes(tok.Signature[keyBytes:])
		_, digest := hashInput(tok.Alg, tok.SigningInput)
		if !ecdsa.Verify(ecPub, digest, r, s) {
			return errors.New("signature mismatch")
		}
		return nil
	default:
		return fmt.Errorf("algorithm %q not supported for public-key verification", tok.Alg)
	}
}

func parsePEMPublicKey(pemData []byte) (any, error) {
	block, _ := pem.Decode(pemData)
	if block == nil {
		return nil, errors.New("failed to decode PEM block")
	}
	switch block.Type {
	case "PUBLIC KEY":
		return x509.ParsePKIXPublicKey(block.Bytes)
	case "RSA PUBLIC KEY":
		return x509.ParsePKCS1PublicKey(block.Bytes)
	case "CERTIFICATE":
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		return cert.PublicKey, nil
	default:
		if pub, err := x509.ParsePKIXPublicKey(block.Bytes); err == nil {
			return pub, nil
		}
		return nil, fmt.Errorf("unsupported PEM block type %q", block.Type)
	}
}

func hashInput(alg, input string) (crypto.Hash, []byte) {
	switch alg {
	case "RS256", "ES256":
		sum := sha256.Sum256([]byte(input))
		return crypto.SHA256, sum[:]
	case "RS384", "ES384":
		sum := sha512.Sum384([]byte(input))
		return crypto.SHA384, sum[:]
	default:
		sum := sha512.Sum512([]byte(input))
		return crypto.SHA512, sum[:]
	}
}

func ecParams(alg string) (elliptic.Curve, int) {
	switch alg {
	case "ES256":
		return elliptic.P256(), 32
	case "ES384":
		return elliptic.P384(), 48
	default:
		return elliptic.P521(), 66
	}
}

// CheckTime evaluates exp, iat, and nbf claims against now.
func CheckTime(tok *Token, now time.Time) TimeStatus {
	var ts TimeStatus
	now = now.UTC()

	if t, ok := extractUnixTime(tok.Payload, "iat"); ok {
		rel := "issued " + FormatDuration(now.Sub(t)) + " ago"
		if now.Before(t) {
			rel = "issued in " + FormatDuration(t.Sub(now))
		}
		ts.Iat = &TimestampInfo{Unix: t.Unix(), UTC: t.UTC().Format(time.RFC3339), Relative: rel}
	}
	if t, ok := extractUnixTime(tok.Payload, "nbf"); ok {
		rel := "active " + FormatDuration(now.Sub(t)) + " ago"
		if now.Before(t) {
			ts.NotYetValid = true
			rel = "valid in " + FormatDuration(t.Sub(now))
		}
		ts.Nbf = &TimestampInfo{Unix: t.Unix(), UTC: t.UTC().Format(time.RFC3339), Relative: rel}
	}
	if t, ok := extractUnixTime(tok.Payload, "exp"); ok {
		rel := "valid for " + FormatDuration(t.Sub(now))
		if !now.Before(t) {
			ts.Expired = true
			rel = "expired " + FormatDuration(now.Sub(t)) + " ago"
		}
		ts.Exp = &TimestampInfo{Unix: t.Unix(), UTC: t.UTC().Format(time.RFC3339), Relative: rel}
	}
	return ts
}

func extractUnixTime(payload map[string]any, key string) (time.Time, bool) {
	switch n := payload[key].(type) {
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return time.Unix(i, 0).UTC(), true
		}
		if f, err := n.Float64(); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
			sec, frac := math.Modf(f)
			return time.Unix(int64(sec), int64(frac*1e9)).UTC(), true
		}
	case float64:
		if !math.IsNaN(n) && !math.IsInf(n, 0) {
			return time.Unix(int64(n), 0).UTC(), true
		}
	case int64:
		return time.Unix(n, 0).UTC(), true
	case string:
		if i, err := strconv.ParseInt(n, 10, 64); err == nil {
			return time.Unix(i, 0).UTC(), true
		}
	}
	return time.Time{}, false
}

// FormatDuration formats a duration into up to two compact units (e.g. "4d 3h", "2h 15m", "45s").
func FormatDuration(d time.Duration) string {
	if d < 0 {
		d = -d
	}
	s := int64(d.Seconds())
	if s < 60 {
		return fmt.Sprintf("%ds", s)
	}
	days, hours, mins, secs := s/86400, (s%86400)/3600, (s%3600)/60, s%60
	switch {
	case days > 0 && hours > 0:
		return fmt.Sprintf("%dd %dh", days, hours)
	case days > 0:
		return fmt.Sprintf("%dd", days)
	case hours > 0 && mins > 0:
		return fmt.Sprintf("%dh %dm", hours, mins)
	case hours > 0:
		return fmt.Sprintf("%dh", hours)
	case mins > 0 && secs > 0:
		return fmt.Sprintf("%dm %ds", mins, secs)
	default:
		return fmt.Sprintf("%dm", mins)
	}
}
