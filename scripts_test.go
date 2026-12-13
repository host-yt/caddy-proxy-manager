package proxygateway

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A process argument is readable by every local user under /proc, so the
// rekey script must not hand the new preshared key to awk with -v.
func TestNodePSKKeepsKeyOutOfArgv(t *testing.T) {
	script, err := ScriptsFS.ReadFile("scripts/node-psk.sh")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(script), `-v psk=`) || !strings.Contains(string(script), `ENVIRON["HPG_PSK"]`) {
		t.Fatal("node-psk.sh passes the preshared key on awk's command line")
	}
}

// node-join.sh writes the join response into root-applied config files. A
// value carrying a newline (a wg-quick PostUp hook) or a quote (an extra
// compose key) must stop the join before anything is written.
func TestNodeJoinRefusesConfigInjection(t *testing.T) {
	for _, bin := range []string{"bash", "jq"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("%s not available", bin)
		}
	}
	if os.Geteuid() == 0 {
		t.Skip("would write /etc/wireguard if the guard regressed")
	}
	script, err := ScriptsFS.ReadFile("scripts/node-join.sh")
	if err != nil {
		t.Fatal(err)
	}
	for name, field := range map[string]string{
		"newline in interface address": `"interface_address":"10.66.0.5/24\nPostUp = touch /pwned"`,
		"quote in admin listen":        `"admin_listen":"10.66.0.5\"\n    privileged: true\n    x: \""`,
		"brace in acme email":          `"acme_email":"a@b.c }\n:9999 {"`,
		"clean":                        `"acme_email":"a@b.c"`,
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			bin := filepath.Join(dir, "bin")
			if err := os.Mkdir(bin, 0o755); err != nil {
				t.Fatal(err)
			}
			resp := `{"node_id":7,"node_name":"n1","wireguard":{"interface_address":"10.66.0.5/24",` +
				`"private_key":"k","peer":{"public_key":"p","endpoint":"m:51820","allowed_ips":"10.66.0.1/32",` +
				`"persistent_keepalive":25}},"caddy":{"admin_listen":"10.66.0.5:2019",` +
				`"ask_endpoint_url":"http://app:8080/internal/ask","acme_email":"a@b.c"}}`
			// Swap the clean key/value pair for the hostile one.
			for _, clean := range []string{`"interface_address":"10.66.0.5/24"`, `"admin_listen":"10.66.0.5:2019"`, `"acme_email":"a@b.c"`} {
				if strings.HasPrefix(field, clean[:strings.Index(clean, ":")]) {
					resp = strings.Replace(resp, clean, field, 1)
				}
			}
			fakes := map[string]string{
				"id":       "#!/bin/sh\necho 0\n",
				"curl":     "#!/bin/sh\ncat >/dev/null\nprintf '%s\\n200' '" + strings.ReplaceAll(resp, "'", `'\''`) + "'\n",
				"wg":       "#!/bin/sh\nexit 0\n",
				"wg-quick": "#!/bin/sh\nexit 0\n",
				"docker":   "#!/bin/sh\nexit 0\n",
			}
			for n, body := range fakes {
				if err := os.WriteFile(filepath.Join(bin, n), []byte(body), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			tokenFile := filepath.Join(dir, "token")
			if err := os.WriteFile(tokenFile, []byte("tok"), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("bash", "-s", "--", "--manager", "https://panel.example", "--token-file", tokenFile,
				"--install-dir", filepath.Join(dir, "node"))
			cmd.Stdin = strings.NewReader(string(script))
			cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
			out, err := cmd.CombinedOutput()
			if name == "clean" {
				// Gets past the check; it stops later at writing /etc/wireguard.
				if !strings.Contains(string(out), "Registered as n1") {
					t.Fatalf("clean response refused:\n%s", out)
				}
				return
			}
			if err == nil || !strings.Contains(string(out), "would alter the generated config") {
				t.Fatalf("join was not refused: err=%v\n%s", err, out)
			}
		})
	}
}
