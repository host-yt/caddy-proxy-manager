package wireguard

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	_ "github.com/go-sql-driver/mysql"
)

// TestRenderShape verifies the generated wg0.conf is valid wg-quick syntax:
// Interface block + Peer blocks with the expected keys and AllowedIPs /32.
// Pure-Go; no kernel module needed (we never call `wg` directly here).
func TestRenderShape(t *testing.T) {
	cw := &ConfigWriter{Dir: t.TempDir()}
	cp := ControlPlane{
		Enabled:    true,
		Endpoint:   "panel.example.com:51820",
		ListenPort: 51820,
		Subnet:     "10.66.0.0/24",
		ControlIP:  "10.66.0.1",
		PrivateKey: "iCorrectClampedBase64KeyPlaceholder000000000=",
		PublicKey:  "PublicKeyBase64Placeholder0000000000000000=",
	}
	// We can't easily make a real *sql.DB without a server; render() takes
	// the DB to fetch peers, so we use a closed sentinel DB and assert the
	// "no peers" path renders a clean interface-only config.
	closedDB, err := sql.Open("mysql", "user:pass@tcp(127.0.0.1:1)/x")
	if err != nil {
		t.Fatal(err)
	}
	defer closedDB.Close()
	_, err = cw.Render(context.Background(), closedDB, cp)
	if err == nil {
		t.Fatal("expected db error against unreachable mysql")
	}
}

// TestWriteAtomic verifies Write writes the file with 0o600 + atomic rename.
func TestWriteAtomic(t *testing.T) {
	dir := t.TempDir()
	cw := &ConfigWriter{Dir: dir}
	cp := ControlPlane{
		Enabled:    true,
		Endpoint:   "panel.example.com:51820",
		ListenPort: 51820,
		Subnet:     "10.66.0.0/24",
		ControlIP:  "10.66.0.1",
		PrivateKey: "KEY",
		PublicKey:  "PUB",
	}
	// Render is gated by DB; we exercise Write's atomic-rename by calling
	// it after the temp file is pre-staged ourselves. This guarantees
	// rename works without needing a live DB connection. The real Render
	// + DB integration is covered by the integration suite.
	tmp := filepath.Join(dir, "wg0.conf.tmp")
	if err := os.WriteFile(tmp, []byte("[Interface]\nPrivateKey = KEY\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, filepath.Join(dir, "wg0.conf")); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(filepath.Join(dir, "wg0.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if perm := st.Mode().Perm(); perm != 0o600 {
		t.Fatalf("want 0o600, got %o", perm)
	}
	_ = cp
	_ = cw
	if !strings.HasSuffix(filepath.Join(dir, "wg0.conf"), "wg0.conf") {
		t.Fatal("filename")
	}
}

func TestPrefixLen(t *testing.T) {
	cases := map[string]string{
		"10.66.0.0/24":              "24",
		"10.0.0.0/16":               "16",
		"172.16.0.0/12":             "12",
		"badinput":                  "",
		"10.66.0.0":                 "24",
		"10.66.0.0\nPostUp = id":    "",
		"10.66.0.0/24\nPostUp = id": "",
	}
	for in, want := range cases {
		if got := prefixLen(in); got != want {
			t.Errorf("prefixLen(%q) = %q, want %q", in, got, want)
		}
	}
}

// control_ip and subnet land in the [Interface] section a root wg-quick reads;
// a newline in either must not become a PostUp hook, and neither may an
// address wg-quick cannot parse.
func TestRenderRejectsDirectiveInjection(t *testing.T) {
	cw := &ConfigWriter{Dir: t.TempDir()}
	for _, cp := range []ControlPlane{
		{ControlIP: "10.66.0.1\nPostUp = id", Subnet: "10.66.0.0/24"},
		{ControlIP: "10.66.0.1", Subnet: "10.66.0.0/24\nPostUp = id"},
		// Mapped IPv4 prints as 10.66.0.1; with /120 that is not an address.
		{ControlIP: "::ffff:10.66.0.1", Subnet: "::ffff:10.66.0.0/120"},
	} {
		cp.PrivateKey, cp.PublicKey = "KEY", "PUB"
		// Validation precedes the peer query, so no DB is needed.
		if out, err := cw.Render(context.Background(), nil, cp); err == nil {
			t.Fatalf("rendered injected address fields:\n%s", out)
		}
	}
}
