package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

var version = "0.2.0"

type options struct {
	secret, pubFile, jwksFile, claim       string
	jsonOut, rawOut, checkExp, noColor, ver bool
}

type sigResult struct {
	Checked  bool   `json:"-"`
	Verified bool   `json:"verified"`
	Alg      string `json:"alg,omitempty"`
	Error    string `json:"error,omitempty"`
}

type jsonOutput struct {
	Header     map[string]any `json:"header"`
	Payload    map[string]any `json:"payload"`
	Timestamps TimeStatus     `json:"timestamps"`
	Signature  *sigResult     `json:"signature,omitempty"`
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, time.Now))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer, nowFn func() time.Time) int {
	if len(args) > 0 && args[0] == "sign" {
		return runSign(args[1:], stdout, stderr, nowFn)
	}
	opts, posArgs, help, err := parseFlags(args)
	if help {
		printUsage(stdout)
		return 0
	}
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	if opts.ver {
		fmt.Fprintf(stdout, "jwtpeek v%s\n", version)
		return 0
	}
	verifyModes := 0
	if opts.secret != "" {
		verifyModes++
	}
	if opts.pubFile != "" {
		verifyModes++
	}
	if opts.jwksFile != "" {
		verifyModes++
	}
	if verifyModes > 1 {
		fmt.Fprintln(stderr, "error: --secret, --pub, and --jwks cannot be used together")
		return 2
	}
	outputModes := 0
	if opts.jsonOut {
		outputModes++
	}
	if opts.rawOut {
		outputModes++
	}
	if opts.claim != "" {
		outputModes++
	}
	if outputModes > 1 {
		fmt.Fprintln(stderr, "error: --json, --raw, and --claim cannot be used together")
		return 2
	}
	if len(posArgs) > 1 {
		fmt.Fprintln(stderr, "error: expected at most one token argument")
		return 2
	}

	rawInput, err := readTokenInput(posArgs, stdin)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	tok, err := Parse(rawInput)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	ts := CheckTime(tok, nowFn())
	sig, err := verifyIfRequested(tok, opts)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	exitCode := 0
	if (sig.Checked && !sig.Verified) || (opts.checkExp && !ts.Valid()) {
		exitCode = 1
	}

	if opts.claim != "" {
		if err := printClaim(stdout, tok.Payload, opts.claim); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		return exitCode
	}
	if opts.rawOut {
		fmt.Fprintln(stdout, string(bytes.TrimSpace(tok.PayloadRaw)))
		return exitCode
	}
	if opts.jsonOut {
		out := jsonOutput{Header: tok.Header, Payload: tok.Payload, Timestamps: ts}
		if sig.Checked {
			out.Signature = &sig
		}
		b, err := json.MarshalIndent(out, "", "  ")
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 2
		}
		fmt.Fprintln(stdout, string(b))
		return exitCode
	}

	useColor := shouldUseColor(opts.noColor, isTerminal(stdout))
	printPretty(stdout, tok, ts, sig, useColor)
	return exitCode
}

func verifyIfRequested(tok *Token, opts options) (sigResult, error) {
	if opts.secret != "" {
		res := sigResult{Checked: true, Alg: tok.Alg}
		if err := VerifyHMAC(tok, []byte(opts.secret)); err != nil {
			res.Error = err.Error()
		} else {
			res.Verified = true
		}
		return res, nil
	}
	if opts.pubFile != "" {
		pemData, err := os.ReadFile(opts.pubFile)
		if err != nil {
			return sigResult{}, fmt.Errorf("cannot read public key file: %w", err)
		}
		res := sigResult{Checked: true, Alg: tok.Alg}
		if err := VerifyPublicKey(tok, pemData); err != nil {
			res.Error = err.Error()
		} else {
			res.Verified = true
		}
		return res, nil
	}
	if opts.jwksFile != "" {
		jwksData, err := os.ReadFile(opts.jwksFile)
		if err != nil {
			return sigResult{}, fmt.Errorf("cannot read JWKS file: %w", err)
		}
		res := sigResult{Checked: true, Alg: tok.Alg}
		if err := VerifyJWKS(tok, jwksData); err != nil {
			res.Error = err.Error()
		} else {
			res.Verified = true
		}
		return res, nil
	}
	return sigResult{}, nil
}

func parseFlags(args []string) (options, []string, bool, error) {
	var opts options
	fs := flag.NewFlagSet("jwtpeek", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&opts.secret, "secret", "", "")
	fs.StringVar(&opts.pubFile, "pub", "", "")
	fs.StringVar(&opts.jwksFile, "jwks", "", "")
	fs.BoolVar(&opts.jsonOut, "json", false, "")
	fs.BoolVar(&opts.rawOut, "raw", false, "")
	fs.StringVar(&opts.claim, "claim", "", "")
	fs.BoolVar(&opts.checkExp, "check-exp", false, "")
	fs.BoolVar(&opts.noColor, "no-color", false, "")
	fs.BoolVar(&opts.ver, "version", false, "")

	if err := fs.Parse(reorderArgs(args)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return opts, nil, true, nil
		}
		return opts, nil, false, err
	}
	return opts, fs.Args(), false, nil
}

func reorderArgs(args []string) []string {
	valueFlags := map[string]bool{
		"-secret": true, "--secret": true,
		"-pub": true, "--pub": true,
		"-jwks": true, "--jwks": true,
		"-claim": true, "--claim": true,
	}
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		if args[i] == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(args[i], "-") && args[i] != "-" {
			flags = append(flags, args[i])
			if valueFlags[args[i]] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
		} else {
			pos = append(pos, args[i])
		}
	}
	return append(flags, pos...)
}

func readTokenInput(posArgs []string, stdin io.Reader) (string, error) {
	if len(posArgs) == 1 {
		return posArgs[0], nil
	}
	if isTerminal(stdin) {
		return "", errors.New("no token provided (pass <token> or pipe via stdin; use --help for usage)")
	}
	data, err := io.ReadAll(io.LimitReader(stdin, 1<<20))
	if err != nil {
		return "", fmt.Errorf("failed reading stdin: %w", err)
	}
	if strings.TrimSpace(string(data)) == "" {
		return "", errors.New("empty stdin (pass <token> or pipe a JWT)")
	}
	return string(data), nil
}

func printClaim(w io.Writer, payload map[string]any, key string) error {
	val, ok := payload[key]
	if !ok {
		return fmt.Errorf("claim %q not found", key)
	}
	switch v := val.(type) {
	case string:
		fmt.Fprintln(w, v)
	case json.Number:
		fmt.Fprintln(w, v.String())
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		fmt.Fprintln(w, string(b))
	}
	return nil
}

func printPretty(w io.Writer, tok *Token, ts TimeStatus, sig sigResult, color bool) {
	c := func(code, s string) string {
		if !color {
			return s
		}
		return "\033[" + code + "m" + s + "\033[0m"
	}

	fmt.Fprintf(w, "%s\n%s\n\n%s\n%s\n", c("1;36", "HEADER"), prettyJSON(tok.HeaderRaw), c("1;36", "PAYLOAD"), prettyJSON(tok.PayloadRaw))

	if ts.Iat != nil || ts.Nbf != nil || ts.Exp != nil {
		fmt.Fprintf(w, "\n%s\n", c("1;36", "TIMESTAMPS"))
		if ts.Iat != nil {
			fmt.Fprintf(w, "  iat: %s  (%s)\n", ts.Iat.UTC, c("2", ts.Iat.Relative))
		}
		if ts.Nbf != nil {
			code := "32"
			if ts.NotYetValid {
				code = "33"
			}
			fmt.Fprintf(w, "  nbf: %s  (%s)\n", ts.Nbf.UTC, c(code, ts.Nbf.Relative))
		}
		if ts.Exp != nil {
			code := "32"
			if ts.Expired {
				code = "1;31"
			}
			fmt.Fprintf(w, "  exp: %s  (%s)\n", ts.Exp.UTC, c(code, ts.Exp.Relative))
		}
	}

	fmt.Fprintf(w, "\n%s\n", c("1;36", "SIGNATURE"))
	if sig.Checked {
		if sig.Verified {
			fmt.Fprintf(w, "  %s (%s)\n", c("1;32", "VALID"), sig.Alg)
		} else {
			fmt.Fprintf(w, "  %s (%s): %s\n", c("1;31", "INVALID"), sig.Alg, sig.Error)
		}
	} else {
		alg := tok.Alg
		if alg == "" {
			alg = "none"
		}
		fmt.Fprintf(w, "  %s (alg=%s; pass --secret, --pub, or --jwks to verify)\n", c("2", "not verified"), alg)
	}
}

func prettyJSON(raw []byte) string {
	var buf bytes.Buffer
	if json.Indent(&buf, raw, "", "  ") != nil {
		return string(raw)
	}
	return buf.String()
}

func shouldUseColor(noColorFlag bool, isTTY bool) bool {
	if noColorFlag || !isTTY {
		return false
	}
	return os.Getenv("NO_COLOR") == ""
}

func isTerminal(v any) bool {
	f, ok := v.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	return err == nil && (fi.Mode()&os.ModeCharDevice) != 0
}

type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ",") }
func (s *stringSliceFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func runSign(args []string, stdout, stderr io.Writer, nowFn func() time.Time) int {
	var (
		secret, alg, expStr, kid string
		claims                   stringSliceFlag
	)
	fs := flag.NewFlagSet("jwtpeek sign", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&secret, "secret", "", "")
	fs.StringVar(&alg, "alg", "HS256", "")
	fs.Var(&claims, "claim", "")
	fs.StringVar(&expStr, "exp", "", "")
	fs.StringVar(&kid, "kid", "", "")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printSignUsage(stdout)
			return 0
		}
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	if len(fs.Args()) > 0 {
		fmt.Fprintf(stderr, "error: unexpected argument %q\n", fs.Args()[0])
		return 2
	}
	if secret == "" {
		fmt.Fprintln(stderr, "error: --secret is required for sign")
		return 2
	}

	payload := make(map[string]any, len(claims)+2)
	for _, raw := range claims {
		k, v, ok := strings.Cut(raw, "=")
		if !ok || strings.TrimSpace(k) == "" {
			fmt.Fprintf(stderr, "error: invalid --claim %q (expected key=value)\n", raw)
			return 2
		}
		payload[k] = v
	}

	now := nowFn().UTC()
	if expStr != "" {
		dur, err := time.ParseDuration(expStr)
		if err != nil {
			fmt.Fprintf(stderr, "error: invalid --exp duration %q: %v\n", expStr, err)
			return 2
		}
		if _, hasIat := payload["iat"]; !hasIat {
			payload["iat"] = now.Unix()
		}
		payload["exp"] = now.Add(dur).Unix()
	}

	var headerExtra map[string]any
	if kid != "" {
		headerExtra = map[string]any{"kid": kid}
	}

	tok, err := SignHMAC(strings.ToUpper(alg), headerExtra, payload, []byte(secret))
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	fmt.Fprintln(stdout, tok)
	return 0
}

func printSignUsage(w io.Writer) {
	fmt.Fprint(w, `jwtpeek sign - generate a local development HMAC-signed JWT

Usage:
  jwtpeek sign --secret <key> [flags]

Flags:
  --secret <key>     HMAC signing secret (required)
  --alg <alg>        HMAC algorithm: HS256, HS384, or HS512 (default: HS256)
  --claim <k=v>      Add a payload claim (repeatable)
  --exp <duration>   Set exp relative to now (e.g. 15m, 1h, 24h) and iat=now
  --kid <id>         Set optional kid header
  --help, -h         Show this help message
`)
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, `jwtpeek - offline JWT decoder, expiry checker, and signature verifier

Usage:
  jwtpeek [flags] <token>
  echo "<token>" | jwtpeek [flags]
  jwtpeek sign --secret <key> [--claim k=v ...] [--exp 1h]

  Optional "Bearer " prefix is stripped automatically.

Flags:
  --secret <key>     Verify HMAC signature (HS256, HS384, HS512)
  --pub <file.pem>   Verify RSA/ECDSA signature (RS256/384/512, ES256/384/512)
  --jwks <file.json> Verify RSA/ECDSA signature using a local JWKS file
  --json             Output structured JSON
  --raw              Output raw JSON payload only (for piping to jq)
  --claim <key>      Print a single payload claim value (raw)
  --check-exp        Exit with code 1 if token is expired or not yet valid
  --no-color         Disable ANSI color output (also honors NO_COLOR)
  --version          Print version and exit
  --help, -h         Show this help message

Exit codes:
  0  Success (and all requested checks passed)
  1  Signature invalid, token expired/not-yet-valid (--check-exp), or claim missing
  2  Invalid usage, malformed JWT, or I/O error
`)
}
