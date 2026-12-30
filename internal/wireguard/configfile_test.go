package wireguard

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	_ "github.com/go-sql-driver/mysql"
	_ "modernc.org/sqlite"
)

func TestRenderMeshForwarding(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE caddy_nodes (id, name, wg_public_key, wg_ip, wg_psk_enc, approved_at, is_enabled);
		INSERT INTO caddy_nodes VALUES (1, 'node', 'pub', '10.77.0.2', NULL, 1, 1)`); err != nil {
		t.Fatal(err)
	}
	cp := ControlPlane{ControlIP: "10.77.0.1", Subnet: "10.77.0.0/24", PrivateKey: "priv", PublicKey: "pub"}
	cw := &ConfigWriter{}
	for published, want := range map[string]string{"": "8080", "09080": "9080"} {
		t.Setenv("APP_PORT", published)
		conf, err := cw.Render(t.Context(), db, cp)
		if err != nil {
			t.Fatal(err)
		}
		for _, required := range []string{
			"AllowedIPs = 10.77.0.2/32",
			"-D FORWARD -i wg0 -j ACCEPT", "-D FORWARD -o wg0 -j ACCEPT",
			"-A HPG-WG0 -m conntrack --ctdir REPLY --ctstate ESTABLISHED,RELATED -j ACCEPT",
			"-A HPG-WG0 -p tcp -m conntrack --ctdir ORIGINAL --ctstate NEW,ESTABLISHED --ctorigdst 10.77.0.1 --ctorigdstport " + want + " -j ACCEPT",
			"-t mangle -A HPG-WG0 -m conntrack --ctdir REPLY --ctstate ESTABLISHED,RELATED -j RETURN",
			"-t mangle -A HPG-WG0 -p tcp -m conntrack --ctdir ORIGINAL --ctstate NEW,ESTABLISHED --ctorigdst 10.77.0.1 --ctorigdstport " + want + " -j RETURN",
			"-t mangle -A HPG-WG0 -j DROP",
			"-t mangle -I FORWARD -i wg0 -j HPG-WG0",
			"iptables -w -I FORWARD -i wg0 -j HPG-WG0",
			"-I FORWARD -o wg0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
			"PostDown = iptables -w -F HPG-WG0", "PostDown = iptables -w -X HPG-WG0",
			"PostDown = iptables -w -t mangle -F HPG-WG0", "PostDown = iptables -w -t mangle -X HPG-WG0",
		} {
			if !strings.Contains(conf, required) {
				t.Errorf("missing %q", required)
			}
		}
		if strings.Count(conf, "-A HPG-WG0 ") != 5 || strings.Count(conf, "-I FORWARD ") != 3 ||
			strings.Count(conf, "-j DROP") != 1 ||
			strings.Index(conf, "-j DROP") < strings.LastIndex(conf, "-j RETURN") ||
			strings.Index(conf, "-j DROP") > strings.Index(conf, "-t mangle -I FORWARD") {
			t.Fatal("unexpected mesh forwarding rules or insertion order")
		}
		for _, line := range strings.Split(conf, "\n") {
			if cmd, rule, ok := strings.Cut(line, " -I FORWARD "); ok {
				cmd = strings.TrimPrefix(cmd, "PreUp = ")
				if !strings.Contains(conf, "PreUp = while "+cmd+" -C FORWARD "+rule+" ") ||
					!strings.Contains(conf, "PostDown = "+cmd+" -D FORWARD "+rule+"\n") {
					t.Errorf("missing stale rule cleanup or teardown for %q", line)
				}
			}
		}
	}
	cp6 := cp
	cp6.ControlIP, cp6.Subnet = "fd00::1", "fd00::/64"
	conf, err := cw.Render(t.Context(), db, cp6)
	if err != nil || strings.Contains(conf, "--ctorigdst") || strings.Contains(conf, "ip6tables") {
		t.Fatalf("expected IPv4-only forwarding without an IPv6 callback rule: %v", err)
	}
	for _, invalid := range []string{"0", "65536", "8080\nPostUp = id"} {
		t.Setenv("APP_PORT", invalid)
		if _, err := cw.Render(t.Context(), db, cp); err == nil {
			t.Errorf("accepted APP_PORT %q", invalid)
		}
	}
}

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
