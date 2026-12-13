// sso-jump-gen generates a signed SSO jump URL for testing the /auth/sso/jump
// endpoint without needing a running FOSSBilling instance.
//
// Usage (the shared secret is read from standard input, so it never appears
// in the process argument list other local users can see):
//
//	go run ./cmd/sso-jump-gen \
//	  -email=user@example.com \
//	  -base=https://proxy.example.com \
//	  -ttl=60 < /path/to/sso-jump-secret
//
// -secret=<hex> still works but exposes the secret to `ps`; avoid it on
// shared hosts.
package main

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"
)

func main() {
	secret := flag.String("secret", "", "shared secret (from Admin → Settings → SSO Jump); omit to read it from stdin, which keeps it out of ps")
	email := flag.String("email", "", "customer email address")
	base := flag.String("base", "https://proxy.example.com", "panel base URL (no trailing slash)")
	ttl := flag.Int("ttl", 60, "token lifetime in seconds (max 600)")
	flag.Parse()

	const usage = "usage: sso-jump-gen -email=user@example.com [-base=URL] [-ttl=60] < secret-file"
	if *email == "" {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(1)
	}
	if *ttl <= 0 || *ttl > 600 {
		fmt.Fprintln(os.Stderr, "error: ttl must be 1–600 seconds")
		os.Exit(1)
	}
	if *secret == "" {
		if fi, err := os.Stdin.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
			fmt.Fprintln(os.Stderr, "reading the shared secret from stdin (one line):")
		}
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		*secret = strings.TrimSpace(line)
	}
	if *secret == "" {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(1)
	}

	exp := time.Now().Unix() + int64(*ttl)
	message := fmt.Sprintf("email=%s&exp=%d", url.QueryEscape(*email), exp)
	mac := hmac.New(sha256.New, []byte(*secret))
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
