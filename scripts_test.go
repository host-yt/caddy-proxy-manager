package proxygateway

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAgentComposeForwardsTunnelOverride(t *testing.T) {
	for _, path := range []string{
		"deploy/docker-compose.yml", "deploy/docker-compose.lite.yml",
		"deploy/portainer-external-db.yml", "deploy/node-agent/docker-compose.example.yml",
	} {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		_, agent, found := strings.Cut(string(b), "\n  hpg-node-agent:\n")
		_, env, _ := strings.Cut(agent, "\n    environment:\n")
		env, _, _ = strings.Cut(env, "\n    volumes:")
		if !found || !strings.Contains(env, `      HPG_ALLOW_UNFILTERED_TUNNELS: "${HPG_ALLOW_UNFILTERED_TUNNELS:-0}"`) {
			t.Errorf("%s: missing agent tunnel override with safe default", path)
		}
	}
}

// The WireGuard sidecar must apply a config rewrite that keeps the same
// whole-second mtime - such a rewrite can be the removal of a revoked peer.
func TestWGSidecarAppliesSameSecondRewrite(t *testing.T) {
	for _, bin := range []string{"bash", "sha256sum"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("%s not available", bin)
		}
	}
	src, err := os.ReadFile("deploy/wireguard/entrypoint.sh")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	conf := filepath.Join(dir, "wg0.conf")
	synced := filepath.Join(dir, "synced")
	script := strings.Replace(string(src), "CONF=/config/wg0.conf", "CONF="+conf, 1)
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	realSleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("sleep not available")
	}
	fakes := map[string]string{
		"ip": "#!/bin/sh\nexit 1\n",
		"wg-quick": `#!/bin/sh
if [ "$1" = strip ]; then
  grep -v '^Post' "$2"
else
  echo "$1 $(grep -E '^(Pre|Post)' "$2")"
fi
`,
		"wg":    "#!/bin/sh\n[ \"$1\" = syncconf ] && cat \"$3\" >> " + synced + "\nexit 0\n",
		"sleep": "#!/bin/sh\nexec " + realSleep + " 0.2\n",
	}
	for n, body := range fakes {
		if err := os.WriteFile(filepath.Join(bin, n), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mtime := time.Unix(1_700_000_000, 0)
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(conf+".tmp", []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(conf+".tmp", mtime, mtime); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(conf+".tmp", conf); err != nil {
			t.Fatal(err)
		}
	}
	const legacy = `[Interface]
PostUp   = iptables -I FORWARD -i wg0 -j ACCEPT; iptables -I FORWARD -o wg0 -j ACCEPT
PostDown = iptables -D FORWARD -i wg0 -j ACCEPT; iptables -D FORWARD -o wg0 -j ACCEPT
`
	write(legacy)

	logPath := filepath.Join(dir, "sidecar.log")
	logFile, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	defer logFile.Close()
	output := func() string { b, _ := os.ReadFile(logPath); return string(b) }
	cmd := exec.Command("bash", "-c", script)
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "TMPDIR="+dir)
	cmd.Stdout, cmd.Stderr = logFile, logFile
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })

	waitFor := func(what string, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
			if ok() {
				return
			}
		}
		t.Fatalf("timed out waiting for %s\nsidecar output:\n%s", what, output())
	}
	waitFor("the watch loop on a legacy volume", func() bool { return strings.Contains(output(), "entering watch loop") })
	if got := output(); strings.Contains(got, "PostUp") || strings.Contains(got, "PostDown = iptables -D FORWARD") ||
		!strings.Contains(got, "PreUp = iptables -w -t mangle -A HPG-WG0 -j DROP") ||
		!strings.Contains(got, "-t mangle -I FORWARD -i wg0 -j HPG-WG0") {
		t.Fatalf("unsafe legacy startup: %s", got)
	}
	if b, err := os.ReadFile(conf); err != nil || string(b) != legacy {
		t.Fatal("legacy upgrade modified the shared config")
	}
	write("[Interface]\nPreUp = first\n# peer-revoked\n")
	waitFor("panel hooks", func() bool { return strings.Contains(output(), "up PreUp = first") })
	time.Sleep(500 * time.Millisecond) // a couple of idle ticks
	write("[Interface]\nPreUp = first\n# peer-removed\n")
	waitFor("the same-second rewrite to be synced", func() bool {
		b, _ := os.ReadFile(synced)
		return strings.Contains(string(b), "peer-removed")
	})
	write(legacy + "# legacy-revocation\n")
	waitFor("legacy peer changes", func() bool {
		b, _ := os.ReadFile(synced)
		return strings.Contains(string(b), "legacy-revocation")
	})
	if strings.Contains(output(), "down PreUp = first") {
		t.Fatalf("legacy render restarted a working interface: %s", output())
	}
	write("[Interface]\nPreUp = second\n")
	waitFor("new hooks", func() bool {
		return strings.Contains(output(), "down PreUp = first\nup PreUp = second")
	})
}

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
