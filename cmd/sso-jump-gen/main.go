// sso-jump-gen generates a signed SSO jump URL for testing the /auth/sso/jump
// endpoint without needing a running FOSSBilling instance.
//
// Put only the shared secret from Admin → Settings → SSO Jump in an
// owner-readable file (mode 0600), then redirect it to standard input:
//
//	go run ./cmd/sso-jump-gen \
//	  -email=user@example.com \
//	  -base=https://proxy.example.com \
//	  -ttl=60 < /path/to/sso-jump-secret
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"time"
)

func main() {
	email := flag.String("email", "", "customer email address")
	base := flag.String("base", "https://proxy.example.com", "panel base URL (no trailing slash)")
	ttl := flag.Int("ttl", 60, "token lifetime in seconds (max 600)")
	flag.Usage = func() {
		fmt.Fprintln(flag.CommandLine.Output(), "usage: sso-jump-gen -email=user@example.com [-base=URL] [-ttl=60] < /path/to/sso-jump-secret")
		fmt.Fprintln(flag.CommandLine.Output(), "Read the shared secret from standard input; keep the secret file private (mode 0600).")
		flag.PrintDefaults()
	}
	flag.Parse()

	if *email == "" || flag.NArg() != 0 {
		flag.Usage()
		os.Exit(1)
	}
	if *ttl <= 0 || *ttl > 600 {
		fmt.Fprintln(os.Stderr, "error: ttl must be 1–600 seconds")
		os.Exit(1)
	}

	secret, err := io.ReadAll(os.Stdin)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: could not read the shared secret from standard input")
		os.Exit(1)
	}
	secret = bytes.TrimSpace(secret)
	if len(secret) == 0 {
		fmt.Fprintln(os.Stderr, "error: shared secret is required on standard input")
		os.Exit(1)
	}

	exp := time.Now().Unix() + int64(*ttl)
	message := fmt.Sprintf("email=%s&exp=%d", url.QueryEscape(*email), exp)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(message))
	sig := hex.EncodeToString(mac.Sum(nil))

	jumpURL := fmt.Sprintf("%s/auth/sso/jump?email=%s&exp=%d&sig=%s",
		*base,
		url.QueryEscape(*email),
		exp,
		sig,
	)

	fmt.Println(jumpURL)
	fmt.Fprintf(os.Stderr, "expires: %s (in %d s)\n",
		time.Unix(exp, 0).UTC().Format(time.RFC3339), *ttl)
}
