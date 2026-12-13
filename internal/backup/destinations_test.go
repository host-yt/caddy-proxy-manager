package backup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/security"
)

// insecureTransportAllowed must deny (return false) unless APP_ENV is
// explicitly set to something other than "production" - unset/empty must
// behave exactly like the production default (DB-02/DB-03).
func TestInsecureTransportAllowed(t *testing.T) {
	orig, had := os.LookupEnv("APP_ENV")
	t.Cleanup(func() {
		if had {
			os.Setenv("APP_ENV", orig)
		} else {
			os.Unsetenv("APP_ENV")
		}
	})

	cases := []struct {
		name  string
		env   string
		unset bool
		want  bool
	}{
		{name: "unset", unset: true, want: false},
		{name: "empty", env: "", want: false},
		{name: "production", env: "production", want: false},
		{name: "development", env: "development", want: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.unset {
				os.Unsetenv("APP_ENV")
			} else {
				os.Setenv("APP_ENV", c.env)
			}
			if got := insecureTransportAllowed(); got != c.want {
				t.Errorf("APP_ENV=%q (unset=%v): got %v, want %v", c.env, c.unset, got, c.want)
			}
		})
	}
}

// newS3Dest must refuse use_ssl=0 in production, same as the FTP/SFTP
// plaintext and cert-verification opt-outs (DB-02).
func TestS3UseSSLGate(t *testing.T) {
	orig, had := os.LookupEnv("APP_ENV")
	t.Cleanup(func() {
		if had {
			os.Setenv("APP_ENV", orig)
		} else {
			os.Unsetenv("APP_ENV")
		}
	})
	cfg := map[string]string{
		"endpoint":   "8.8.8.8", // public IP literal, skips DNS in validateDestHost
		"bucket":     "b",
		"access_key": "ak",
		"secret_key": "sk",
		"use_ssl":    "0",
	}

	os.Unsetenv("APP_ENV")
	if _, err := newS3Dest(cfg); err == nil {
		t.Error("use_ssl=0 with unset APP_ENV: want error, got nil")
	}

	os.Setenv("APP_ENV", "production")
	if _, err := newS3Dest(cfg); err == nil {
		t.Error("use_ssl=0 in production: want error, got nil")
	}

	os.Setenv("APP_ENV", "development")
	if _, err := newS3Dest(cfg); err != nil {
		t.Errorf("use_ssl=0 outside production: want nil, got %v", err)
	}
}

func TestS3TransportUsesGuardedDirectDial(t *testing.T) {
	tr := newS3Transport(true)
	if tr.Proxy != nil {
		t.Fatal("S3 transport must not delegate destination resolution to a proxy")
	}
	conn, err := tr.DialContext(context.Background(), "tcp", "127.0.0.1:443")
	if conn != nil {
		conn.Close()
	}
	if !errors.Is(err, security.ErrSSRFBlocked) {
		t.Fatalf("S3 dial to loopback with private network enabled: got %v, want SSRF block", err)
	}
}

// The FTP dial hook must validate every address it is handed, not just the
// control one: a malicious server can fail EPSV and advertise a private PASV
// host to steer the panel at internal services.
func TestPinnedAddrRejectsPrivateTargets(t *testing.T) {
	ctx := context.Background()
	for _, addr := range []string{
		"127.0.0.1:21", "10.0.0.5:2121", "169.254.169.254:80", "192.168.1.1:21",
	} {
		if _, err := pinnedAddr(ctx, addr, false); err == nil {
			t.Errorf("pinnedAddr(%q) must be refused", addr)
		}
	}
	if _, err := pinnedAddr(ctx, "8.8.8.8:21", false); err != nil {
		t.Errorf("public address must be allowed, got %v", err)
	}
}

// #148: a destination marked allow_private may reach a NAS on the LAN, but the
// opt-in never opens loopback, link-local (cloud metadata) or multicast - not
// for the configured host and not for a PASV address a server hands back.
func TestAllowPrivateDestinations(t *testing.T) {
	ctx := context.Background()
	for _, addr := range []string{"192.168.0.12:22", "10.0.0.5:21", "172.16.4.2:9000", "100.64.1.1:22", "[fd00::12]:22"} {
		if _, err := pinnedAddr(ctx, addr, true); err != nil {
			t.Errorf("LAN pinnedAddr(%q) refused: %v", addr, err)
		}
		if _, err := pinnedAddr(ctx, addr, false); err == nil {
			t.Errorf("pinnedAddr(%q) without opt-in must be refused", addr)
		}
	}
	for _, addr := range []string{"127.0.0.1:22", "[::1]:22", "[::ffff:127.0.0.1]:22", "169.254.169.254:80",
		"[fd00:ec2::254]:80", "100.100.100.200:80", "0.0.0.0:22", "224.0.0.1:22", "[fe80::1]:22"} {
		if _, err := pinnedAddr(ctx, addr, true); err == nil {
			t.Errorf("LAN pinnedAddr(%q) must still be refused", addr)
		}
	}

	base := map[string]string{"host": "192.168.0.12", "user": "u", "password": "p",
		"host_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"}
	if _, err := newSFTPDest(base); err == nil {
		t.Error("sftp to 192.168.0.12 without allow_private must be refused")
	}
	lan := map[string]string{"allow_private": "1"}
	for k, v := range base {
		lan[k] = v
	}
	d, err := newSFTPDest(lan)
	if err != nil {
		t.Fatalf("sftp to 192.168.0.12 with allow_private: %v", err)
	}
	if !d.lan {
		t.Error("allow_private not carried to the dialer")
	}
	lan["host"] = "127.0.0.1"
	if _, err := newSFTPDest(lan); err == nil {
		t.Error("allow_private must not open loopback")
	}
}

// Saving a local destination validates the path but never creates it: the
// directory appears on the first upload, not when an admin submits the form.
func TestValidateDestinationLocalDoesNotTouchDisk(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "not", "yet")
	if err := ValidateDestination(Destination{Kind: KindLocal, Config: map[string]string{"path": dir}}); err != nil {
		t.Fatalf("valid local path refused: %v", err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("validation created %s (stat err %v)", dir, err)
	}
	for _, p := range []string{"", "relative/dir"} {
		if err := ValidateDestination(Destination{Kind: KindLocal, Config: map[string]string{"path": p}}); err == nil {
			t.Errorf("local path %q accepted", p)
		}
	}
}
