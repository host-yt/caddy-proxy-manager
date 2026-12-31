package proxygateway

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestInstallUpgradeDrainSequence(t *testing.T) {
	b, err := os.ReadFile("docs/INSTALL.md")
	if err != nil {
		t.Fatal(err)
	}
	_, remaining, _ := strings.Cut(string(b), "## 6. Upgrade")
	const compose = "docker compose -f deploy/docker-compose.yml --env-file .env "
	for _, step := range []string{
		compose + "run --rm --no-deps app doctor",
		"00189 or 00193", "single-node", "drain access and WAF logs",
		"HPG_TELEMETRY_DRAINED=1 " + compose + "up -d app",
		compose + "logs -f app", "\n" + compose + "up -d\n",
	} {
		var found bool
		_, remaining, found = strings.Cut(remaining, step)
		if !found {
			t.Fatalf("missing or out-of-order upgrade step %q", step)
		}
	}
}

func TestWorkflowScannerPins(t *testing.T) {
	pin := regexp.MustCompile(`^aquasec/trivy:[0-9]+\.[0-9]+\.[0-9]+@sha256:[0-9a-f]{64}$`)
	var scanner string
	for file, want := range map[string]int{"ci.yml": 2, "release.yml": 4} {
		data, err := os.ReadFile(filepath.Join(".github/workflows", file))
		if err != nil {
			t.Fatal(err)
		}
		count := 0
		for field := range strings.FieldsSeq(string(data)) {
			if !strings.Contains(field, "aquasec/trivy") {
				continue
			}
			if scanner == "" {
				scanner = field
			}
			if !pin.MatchString(field) || field != scanner {
				t.Errorf("%s: inconsistent or unpinned scanner %q", file, field)
			}
			count++
		}
		if count != want {
			t.Errorf("%s: got %d scanner references, want %d", file, count, want)
		}
	}
}

func TestAgentComposeForwardsTunnelOverride(t *testing.T) {
	image, err := os.ReadFile("deploy/node-agent/Dockerfile")
	if err != nil || !strings.Contains(string(image), "\nENV HPG_TUNNEL_READINESS=1\n") {
		t.Fatalf("agent image must advertise tunnel readiness support: %v", err)
	}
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
		if !strings.Contains(agent, `pgrep hpg-node-agent && (test "$$HPG_TUNNEL_READINESS" != 1 || test -f /run/hpg-tunnel-ready)`) {
			t.Errorf("%s: require the readiness marker only on supporting images", path)
		}
		if strings.Contains(path, "docker-compose.example") {
			continue
		}
		if !strings.Contains(env, "HPG_WSTUNNEL_BIND_ADDR: ${HPG_WSTUNNEL_BIND_ADDR:-172.18.0.1}") ||
			!strings.Contains(string(b), "host.docker.internal:172.18.0.1") {
			t.Errorf("%s: WSS listener and Caddy gateway must match", path)
		}
		if !strings.Contains(path, ".lite.") && !strings.Contains(string(b), "DNS01_AVAILABLE: ${DNS01_AVAILABLE:-0}") {
			t.Errorf("%s: missing DNS-01 opt-in", path)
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

func TestNodePSKConfirmRollback(t *testing.T) {
	script, err := ScriptsFS.ReadFile("scripts/node-psk.sh")
	if err != nil {
		t.Fatal(err)
	}
	start := strings.Index(string(script), "trap 'rollback; exit 1'")
	if start < 0 {
		t.Fatal("missing config switch")
	}
	steps, _, _ := strings.Cut(string(script[start:]), "# 4. WireGuard")
	const setup = `
set -euo pipefail
tmp=new CONF=wg0.conf IFACE=wg0 PANEL=https://panel.test
echo 'ListenPort = 51820' > "$tmp"
log() { :; }
warn() { :; }
die() { echo "$*"; exit 1; }
auth_header() { :; }
wg-quick() { :; }
wg() { [[ "$scenario" != apply ]]; }
rollback() { echo rollback-called; }
sleep() {
  case "$scenario:$attempt" in
    limited-signal:1|mixed-signal:2) kill -TERM "$$" ;;
  esac
}
curl() {
  case "$scenario" in
    signal) kill -TERM "$$"; echo 204 ;;
    rejected) echo 403 ;;
    limited) if [[ "$attempt" == 1 ]]; then echo 429; else echo 404; fi ;;
    exhausted|limited-signal) echo 429 ;;
    mixed|mixed-signal) case "$attempt" in 1) echo 503 ;; 2) echo 429 ;; *) echo 404 ;; esac ;;
    uncertain) if [[ "$attempt" == 1 ]]; then echo 000; else echo 404; fi ;;
  esac
}
`
	for scenario, restore := range map[string]bool{
		"apply": true, "rejected": true, "limited": true, "exhausted": true,
		"signal": false, "uncertain": false, "mixed": false,
		"limited-signal": true, "mixed-signal": false,
	} {
		cmd := exec.Command("bash", "-c", setup+steps)
		cmd.Dir = t.TempDir()
		cmd.Env = append(os.Environ(), "scenario="+scenario)
		out, err := cmd.CombinedOutput()
		if err == nil || strings.Contains(string(out), "rollback-called") != restore {
			t.Errorf("%s: err=%v output=%s", scenario, err, out)
		}
		if strings.HasSuffix(scenario, "-signal") && !strings.Contains(string(out), "confirm interrupted") {
			t.Errorf("%s: expected interruption during retry sleep, got %s", scenario, out)
		}
		if scenario == "limited" && !strings.Contains(string(out), "HTTP 404") {
			t.Errorf("expected a retry after HTTP 429, got %s", out)
		}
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
	script, err := ScriptsFS.ReadFile("scripts/node-join.sh")
	if err != nil {
		t.Fatal(err)
	}
	for name, field := range map[string]string{
		"newline in interface address": `"interface_address":"10.66.0.5/24\nPostUp = touch /pwned"`,
		"quote in admin listen":        `"admin_listen":"10.66.0.5\"\n    privileged: true\n    x: \""`,
		"brace in acme email":          `"acme_email":"a@b.c }\n:9999 {"`,
		"clean":                        `"acme_email":"a@b.c"`,
		"wrong fingerprint":            `"acme_email":"a@b.c"`,
		"legacy":                       `"acme_email":"a@b.c"`,
		"live":                         `"acme_email":"a@b.c"`,
		"existing":                     `"acme_email":"a@b.c"`,
		"concurrent":                   `"acme_email":"a@b.c"`,
		"bad key":                      `"preshared_key":"bad"`,
		"no compose":                   `"acme_email":"a@b.c"`,
		"daemon down":                  `"acme_email":"a@b.c"`,
		"port in use":                  `"acme_email":"a@b.c"`,
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			bin := filepath.Join(dir, "bin")
			if err := os.Mkdir(bin, 0o755); err != nil {
				t.Fatal(err)
			}
			resp := `{"node_id":7,"node_name":"n1","fingerprint":"aGVsbG8gd29ybGQg","wireguard":{"interface_address":"10.66.0.5/24",` +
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
				"id":        "#!/bin/sh\necho 0\n",
				"curl":      "#!/bin/sh\ncat >/dev/null\nprintf '%s\\n200' '" + strings.ReplaceAll(resp, "'", `'\''`) + "'\n",
				"wg":        "#!/bin/sh\n[ \"$*\" = 'show wg0 public-key' ] || exit 1\necho aGVsbG8gd29ybGQgaGVsbG8gd29ybGQgMTIzNDU2Nzg=\n",
				"wg-quick":  "#!/bin/sh\nexit 0\n",
				"docker":    "#!/bin/sh\nexit 0\n",
				"systemctl": "#!/bin/sh\nexit 0\n",
				"ss":        "#!/bin/sh\nexit 0\n",
				"apt-get":   "#!/bin/sh\nexit 0\n",
				"apt-cache": "#!/bin/sh\necho '  Candidate: 1.29.2-3'\n",
			}
			wgDir := filepath.Join(dir, "wireguard")
			conf := filepath.Join(wgDir, "wg0.conf")
			if err := os.Mkdir(wgDir, 0o700); err != nil {
				t.Fatal(err)
			}
			switch name {
			case "legacy":
				fakes["curl"] = strings.Replace(fakes["curl"], `"fingerprint":"aGVsbG8gd29ybGQg",`, "", 1)
			case "wrong fingerprint":
				fakes["curl"] = strings.Replace(fakes["curl"], "aGVsbG8gd29ybGQg", "other", 1)
			case "live":
				fakes["wg"] = "#!/bin/sh\nexit 0\n"
			case "existing":
				if err := os.WriteFile(conf, []byte("old"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "concurrent":
				fakes["curl"] += "printf old > \"$CONF\"\n"
			case "no compose":
				fakes["docker"] = "#!/bin/sh\n[ \"$1\" != compose ]\n"
			case "daemon down":
				fakes["docker"] = "#!/bin/sh\n[ \"$1\" != info ]\n"
			case "port in use":
				fakes["ss"] = "#!/bin/sh\necho 'LISTEN 0 511 0.0.0.0:80 0.0.0.0:*'\n"
			case "bad key":
				fakes["curl"] = strings.Replace(fakes["curl"], `"public_key"`, field+`,"public_key"`, 1)
			}
			fakes["curl"] += "touch \"$CONF.requested\"\n"
			for n, body := range fakes {
				if err := os.WriteFile(filepath.Join(bin, n), []byte(body), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			tokenFile := filepath.Join(dir, "token")
			if err := os.WriteFile(tokenFile, []byte("tok"), 0o600); err != nil {
				t.Fatal(err)
			}
			unitDir := filepath.Join(dir, "systemd")
			if err := os.Mkdir(unitDir, 0o755); err != nil {
				t.Fatal(err)
			}
			nodeDir := filepath.Join(dir, "node")
			cmd := exec.Command("bash", "-s", "--", "--manager", "https://panel.example", "--token-file", tokenFile,
				"--install-dir", nodeDir)
			cmd.Stdin = strings.NewReader(strings.NewReplacer("/etc/wireguard", wgDir, "/etc/systemd/system", unitDir).Replace(string(script)))
			cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "CONF="+conf)
			out, err := cmd.CombinedOutput()
			data, readErr := os.ReadFile(conf)
			switch name {
			case "live", "no compose", "daemon down", "port in use":
				if name != "live" && !strings.Contains(string(out), "the join token was not used") {
					t.Fatalf("missing retry hint:\n%s", out)
				}
				if _, requested := os.Stat(conf + ".requested"); err == nil || !os.IsNotExist(requested) || !os.IsNotExist(readErr) {
					t.Fatalf("join was not stopped before the request: %v\n%s", err, out)
				}
				return
			case "existing", "concurrent":
				_, requestErr := os.Stat(conf + ".requested")
				if err == nil || string(data) != "old" || (requestErr == nil) != (name == "concurrent") {
					t.Fatalf("unexpected join result: %v\n%s", err, out)
				}
				return
			case "bad key":
				if err == nil || !os.IsNotExist(readErr) || !strings.Contains(string(out), "malformed preshared key") {
					t.Fatalf("bad key left a partial config: %v\n%s", err, out)
				}
				return
			case "wrong fingerprint":
				if err == nil || !strings.Contains(string(out), "fingerprint differs") || strings.Contains(string(out), "Open the admin UI") {
					t.Fatalf("mismatched fingerprint: %v\n%s", err, out)
				}
				return
			case "clean", "legacy":
				before, _, found := strings.Cut(string(out), "Open the admin UI")
				if !found || !strings.Contains(before, "WG public-key fingerprint: aGVsbG8gd29ybGQg") {
					t.Fatalf("missing fingerprint before approval:\n%s", out)
				}
				if err != nil || !strings.Contains(string(data), "PrivateKey = k") {
					t.Fatalf("clean response refused:\n%s", out)
				}
				// Docker must wait for wg0 at boot or the WG port bind fails.
				unit, _ := os.ReadFile(filepath.Join(unitDir, "docker.service.d", "hpg-wg0.conf"))
				if !strings.Contains(string(unit), "After=wg-quick@wg0.service") {
					t.Fatalf("docker is not ordered after wg0: %q", unit)
				}
				stack, _ := os.ReadFile(filepath.Join(nodeDir, "docker-compose.yml"))
				for _, want := range []string{
					"caddy-proxy-manager-edge:", "healthcheck:", "max-size:", "/caddy-logs:/var/log/caddy", "/geoip:/data/geoip:ro",
					`"host.docker.internal:172.18.0.1"`,
				} {
					if !strings.Contains(string(stack), want) {
						t.Errorf("node compose lacks %s", want)
					}
				}
				return
			}
			if err == nil || !strings.Contains(string(out), "would alter the generated config") {
				t.Fatalf("join was not refused: err=%v\n%s", err, out)
			}
		})
	}
}

// Settings the panel reads that need no line in the compose files.
var notPassedByCompose = map[string]string{
	"SESSION_COOKIE_SECURE_STRICT": "always on in production",
	"HPG_ENV_FILE":                 "doctor on the host only",
	"HPG_PANEL_URL":                "doctor override",
	// Parsed into the config but used by nothing: the panel owns these.
	"SMTP_HOST": "", "SMTP_PORT": "", "SMTP_ENCRYPTION": "", "SMTP_USERNAME": "", "SMTP_PASSWORD": "",
	"SMTP_FROM_EMAIL": "", "SMTP_FROM_NAME": "", "OIDC_ENABLED": "", "OIDC_ISSUER": "", "OIDC_CLIENT_ID": "",
	"OIDC_CLIENT_SECRET": "", "OIDC_REDIRECT_URL": "", "SSO_JUMP_SHARED_SECRET": "", "CADDY_PUBLIC_HOSTNAME": "",
	"CADDY_PUBLIC_IP": "", "CSRF_COOKIE_NAME": "", "RATE_LIMIT_LOGIN_PER_MIN": "", "INSTALLED": "",
}

// Compose passes only the variables it names, so a documented setting missing
// from a stack is ignored without a word - an operator who set
// REQUIRE_ADMIN_2FA=1 in .env had no enforcement.
func TestComposePassesEveryPanelSetting(t *testing.T) {
	names := map[string]bool{}
	read := regexp.MustCompile(`(?:Getenv|LookupEnv|[eE]nv[A-Za-z]*)\("([A-Z][A-Z0-9_]+)"`)
	for _, root := range []string{"cmd/server", "internal/config", "internal/alert", "internal/dns", "internal/jobs"} {
		err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			b, err := os.ReadFile(path)
			for _, m := range read.FindAllStringSubmatch(string(b), -1) {
				names[m[1]] = true
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	example, err := os.ReadFile(".env.example")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(example), "\n") {
		name, value, ok := strings.Cut(line, "=")
		if !ok || strings.HasPrefix(name, "#") {
			continue
		}
		// Compose reads "KEY=   # note" as the value "# note".
		if v := strings.TrimSpace(value); strings.HasPrefix(v, "#") {
			t.Errorf(".env.example: the comment after %s= becomes its value", name)
		}
		if _, unused := notPassedByCompose[name]; unused {
			t.Errorf(".env.example offers %s, which has no effect", name)
		}
		names[name] = true
	}
	if !names["REQUIRE_ADMIN_2FA"] || !names["ALERT_ADMIN_EMAIL"] {
		t.Fatalf("scan found too little: %v", names)
	}
	for _, path := range []string{"deploy/docker-compose.yml", "deploy/docker-compose.lite.yml", "deploy/portainer-external-db.yml"} {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		_, app, _ := strings.Cut(string(b), "\n  app:\n")
		_, env, _ := strings.Cut(app, "\n    environment:\n")
		env, _, _ = strings.Cut(env, "\n    depends_on:")
		env = "\n" + env
		if strings.Contains(env, "MARIADB_ROOT_PASSWORD:") {
			t.Errorf("%s: the app must not receive the database root password", path)
		}
		for name := range names {
			if _, skip := notPassedByCompose[name]; skip || name == "MARIADB_ROOT_PASSWORD" || name == "APP_BIND_HOST" {
				continue
			}
			if !strings.Contains(env, "\n      "+name+":") {
				t.Errorf("%s: %s never reaches the panel", path, name)
			}
		}
	}
}

func TestComposeServicesRotateLogs(t *testing.T) {
	restart := regexp.MustCompile(`(?m)^    restart: `)
	logging := regexp.MustCompile(`(?m)^    logging: \*logging$`)
	for _, path := range []string{
		"deploy/docker-compose.yml", "deploy/docker-compose.lite.yml", "deploy/portainer-external-db.yml",
		"deploy/remote-node/docker-compose.yml", "deploy/node-agent/docker-compose.example.yml",
	} {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if services, rotated := len(restart.FindAll(b, -1)), len(logging.FindAll(b, -1)); services == 0 || services != rotated {
			t.Errorf("%s: %d services, %d with log rotation", path, services, rotated)
		}
		// An empty value stops Caddy: "email" takes exactly one argument.
		if strings.Contains(string(b), "      ACME_EMAIL: ${CADDY_ACME_EMAIL}\n") {
			t.Errorf("%s: ACME_EMAIL needs a non-empty default", path)
		}
	}
}
