package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestParseAPIKeyAllowlist(t *testing.T) {
	many := func(n int) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, "192.0.2.%d\n", i)
		}
		return b.String()
	}
	for _, tc := range []struct {
		name, in, want, bad string
		tooLong             bool
	}{
		{name: "empty"},
		{name: "blank lines", in: " \r\n, ,\n"},
		{name: "single IPv4", in: "203.0.113.7", want: "203.0.113.7/32"},
		{name: "single IPv6", in: "2001:DB8::1", want: "2001:db8::1/128"},
		{name: "host bits", in: "203.0.113.7/24,2001:db8::1/48", want: "203.0.113.0/24,2001:db8::/48"},
		{name: "mapped address", in: "::ffff:203.0.113.7", want: "203.0.113.7/32"},
		{name: "mapped range", in: "::ffff:203.0.113.7/120", want: "203.0.113.0/24"},
		{name: "mapped range too short", in: "::ffff:203.0.113.7/80", bad: "::ffff:203.0.113.7/80"},
		{name: "separators and duplicates", in: "203.0.113.7\r\n 203.0.113.7/32 , 198.51.100.0/24", want: "203.0.113.7/32,198.51.100.0/24"},
		{name: "any IPv4", in: "0.0.0.0/0", want: "0.0.0.0/0"},
		{name: "zone", in: "fe80::1%eth0", bad: "fe80::1%eth0"},
		{name: "zone in range", in: "fe80::1%eth0/64", bad: "fe80::1%eth0/64"},
		{name: "host name", in: "203.0.113.7\nexample.com", bad: "example.com"},
		{name: "space separated", in: "203.0.113.7 203.0.113.8", bad: "203.0.113.7 203.0.113.8"},
		{name: "port", in: "203.0.113.7:443", bad: "203.0.113.7:443"},
		{name: "bad prefix length", in: "203.0.113.0/33", bad: "203.0.113.0/33"},
		{name: "leading zero", in: "203.0.113.010", bad: "203.0.113.010"},
		{name: "long garbage", in: strings.Repeat("x", 5000), bad: strings.Repeat("x", allowlistEchoRunes) + "..."},
		{name: "at the limit", in: many(32) + "192.0.2.0", want: strings.ReplaceAll(strings.TrimSuffix(many(32), "\n"), "\n", "/32,") + "/32"},
		{name: "too many", in: many(33), tooLong: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseAPIKeyAllowlist(tc.in)
			var bad *APIKeyAllowlistEntryError
			switch {
			case tc.bad != "":
				if !errors.As(err, &bad) || bad.Entry != tc.bad {
					t.Fatalf("err = %v, want entry %q", err, tc.bad)
				}
			case tc.tooLong:
				if !errors.Is(err, ErrAPIKeyAllowlistTooLong) {
					t.Fatalf("err = %v, want too long", err)
				}
			case err != nil:
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

type keyUsage struct {
	at    sql.NullTime
	ip    string
	count int
}

func readUsage(t *testing.T, db *sql.DB) (u keyUsage) {
	t.Helper()
	if err := db.QueryRow("SELECT last_used_at, last_used_ip, use_count FROM api_keys").Scan(&u.at, &u.ip, &u.count); err != nil {
		t.Fatal(err)
	}
	return u
}

func TestVerifyAPIKeyAllowlist(t *testing.T) {
	defer SetHMACKey(nil)
	SetHMACKey([]byte("test-key-do-not-use"))
	for _, tc := range []struct {
		name, stored, ip string
		allowed          bool
	}{
		{"no list", "", "198.51.100.1", true},
		{"no list, no IP", "", "", true},
		{"in range", "203.0.113.0/24", "203.0.113.9", true},
		{"mapped caller", "203.0.113.0/24", "::ffff:203.0.113.9", true},
		{"second entry", "198.51.100.0/24,2001:db8::/48", "2001:db8::5", true},
		{"outside", "203.0.113.0/24", "203.0.114.1", false},
		{"other family", "0.0.0.0/0", "2001:db8::5", false},
		{"empty IP", "203.0.113.0/24", "", false},
		{"unparsable IP", "203.0.113.0/24", "@", false},
		{"IP with port", "203.0.113.0/24", "203.0.113.9:1", false},
		{"corrupt after a match", "203.0.113.0/24,garbage", "203.0.113.9", false},
		{"corrupt before a match", "garbage,203.0.113.0/24", "203.0.113.9", false},
		{"trailing comma", "203.0.113.0/24,", "203.0.113.9", false},
		{"only a comma", ",", "203.0.113.9", false},
		{"only a space", " ", "203.0.113.9", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := newAPIKeyTestDB(t)
			token, _ := newTestKey(t, db, "admin", 0)
			if _, err := db.Exec("UPDATE api_keys SET allowed_cidrs = ?", tc.stored); err != nil {
				t.Fatal(err)
			}
			_, _, _, scopes, err := VerifyAPIKey(context.Background(), db, token, tc.ip)
			if tc.allowed {
				if err != nil {
					t.Fatalf("denied: %v", err)
				}
				return
			}
			if !errors.Is(err, ErrAPIKeyIPDenied) || !errors.Is(err, ErrAPIKeyInvalid) || scopes != "" {
				t.Fatalf("err = %v, scopes = %q", err, scopes)
			}
			if u := readUsage(t, db); u != (keyUsage{}) {
				t.Fatalf("denied call changed usage: %+v", u)
			}
		})
	}
}

// Denied calls on a legacy row must not spend the Argon2 budget: past it the
// answer would turn into a throttle.
func TestVerifyAPIKeyAllowlistSkipsKDF(t *testing.T) {
	defer SetHMACKey(nil)
	SetHMACKey([]byte("test-key-do-not-use"))
	legacyKDF = newKDFBudget(legacyKDFConcurrency)
	defer func() { legacyKDF = newKDFBudget(legacyKDFConcurrency) }()
	db := newAPIKeyTestDB(t)
	token, _ := newTestKey(t, db, "admin", 0)
	if _, err := db.Exec("UPDATE api_keys SET key_hmac = NULL, key_hash = ?, allowed_cidrs = '203.0.113.0/24'",
		cheapArgonHash(t, secretOf(t, token))); err != nil {
		t.Fatal(err)
	}
	for i := range legacyKDFPerPrefix + 2 {
		if _, _, _, _, err := VerifyAPIKey(context.Background(), db, token, "198.51.100.1"); !errors.Is(err, ErrAPIKeyIPDenied) {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if u := readUsage(t, db); u != (keyUsage{}) {
		t.Fatalf("denied call changed usage: %+v", u)
	}
	if _, _, _, _, err := VerifyAPIKey(context.Background(), db, token, "203.0.113.1"); err != nil {
		t.Fatalf("allowed legacy call: %v", err)
	}
}

// A dead key reports the plain verdict, not an address refusal.
func TestVerifyAPIKeyRevokedBeforeAllowlist(t *testing.T) {
	db := newAPIKeyTestDB(t)
	token, _ := newTestKey(t, db, "admin", 0)
	if _, err := db.Exec("UPDATE api_keys SET allowed_cidrs = '203.0.113.0/24', revoked_at = ?", time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err := VerifyAPIKey(context.Background(), db, token, "198.51.100.1"); err != ErrAPIKeyInvalid {
		t.Fatalf("err = %v", err)
	}
}
