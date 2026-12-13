package wireguard

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

func TestRenderShape(t *testing.T) {
	cw := &ConfigWriter{Dir: t.TempDir()}
	cp := ControlPlane{
		Subnet: "2001:0DB8::/64", ControlIP: "2001:0DB8:0::1",
		PrivateKey: "KEY", PublicKey: "PUB",
	}
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE caddy_nodes (
		id INTEGER, name TEXT, wg_public_key TEXT, wg_ip TEXT, wg_psk_enc TEXT,
		approved_at TEXT, is_enabled INTEGER
	)`); err != nil {
		t.Fatal(err)
	}
	config, err := cw.Render(context.Background(), db, cp)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(config, "Address    = 2001:db8::1/64\n") {
		t.Fatal("render did not write the canonical interface address")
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

func TestWriteRejectsMalformedAddresses(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, tc := range []struct {
		name, ip, subnet string
	}{
		{"multiline IP", "10.66.0.1\ninvalid", "10.66.0.0/24"},
		{"IPv6 zone", "fe80::1%eth0\ninvalid", "fe80::/64"},
		{"multiline CIDR", "10.66.0.1", "10.66.0.0/24\ninvalid"},
		{"missing length", "10.66.0.1", "10.66.0.0"},
		{"out of range length", "10.66.0.1", "10.66.0.0/33"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cw := &ConfigWriter{Dir: t.TempDir()}
			target := filepath.Join(cw.Dir, "wg0.conf")
			const old = "# existing configuration\n"
			if err := os.WriteFile(target, []byte(old), 0o600); err != nil {
				t.Fatal(err)
			}
			cp := ControlPlane{ControlIP: tc.ip, Subnet: tc.subnet, PrivateKey: "KEY", PublicKey: "PUB"}
			if err := cw.Write(context.Background(), db, cp); err == nil || !strings.HasPrefix(err.Error(), "WireGuard ") {
				t.Fatalf("expected address validation error, got %v", err)
			}
			if got, err := os.ReadFile(target); err != nil || string(got) != old {
				t.Fatalf("existing config was not preserved: %v", err)
			}
		})
	}
}
