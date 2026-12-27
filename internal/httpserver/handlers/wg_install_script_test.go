package handlers

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
)

// Installer must stay valid bash in every transport mode.
func TestRenderInstallScriptBashSyntax(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	modes := []installTransport{
		{Mode: "udp"},
		{Mode: "auto", WssURL: "wss://node.example.com:443", ListenPort: 51820},
		{Mode: "wss", WssURL: "wss://node.example.com:443", ListenPort: 51820},
	}
	for _, tr := range modes {
		s := renderInstallScript("https://panel.example.com", strings.Repeat("a", 64), tr)
		f, err := os.CreateTemp(t.TempDir(), "install*.sh")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString(s); err != nil {
			t.Fatal(err)
		}
		f.Close()
		out, err := exec.Command("bash", "-n", f.Name()).CombinedOutput()
		if err != nil {
			t.Fatalf("mode %s: bash -n failed: %v\n%s", tr.Mode, err, out)
		}
		if !strings.Contains(s, "docker_dns_install") {
			t.Fatalf("mode %s: docker DNS helper missing", tr.Mode)
		}
		if !strings.Contains(s, "boot_install() {") {
			t.Fatalf("mode %s: no boot start without systemd", tr.Mode)
		}
		if strings.Contains(s, "token=") {
			t.Fatalf("mode %s: token in a URL", tr.Mode)
		}
	}
	// deploy/integration/installer_boot.sh runs the real script in containers.
	if p := os.Getenv("DUMP_INSTALLER"); p != "" {
		if err := os.WriteFile(p, []byte(renderInstallScript("https://panel.example.com", strings.Repeat("a", 64), modes[0])), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	stub := renderInstallStub("https://panel.example.com")
	f, err := os.CreateTemp(t.TempDir(), "stub*.sh")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(stub)
	f.Close()
	if out, err := exec.Command("bash", "-n", f.Name()).CombinedOutput(); err != nil {
		t.Fatalf("stub: bash -n failed: %v\n%s", err, out)
	}
	// No terminal and no --token-file: must refuse instead of fetching anything.
	cmd := exec.Command("bash", f.Name())
	cmd.Stdin = strings.NewReader("")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} // no controlling terminal
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "missing or malformed") {
		t.Fatalf("stub without token: err=%v out=%s", err, out)
	}
}

// Without systemd the boot hook must land exactly once, whatever the host has.
func TestInstallScriptBootHookWithoutSystemd(t *testing.T) {
	s := renderInstallScript("https://panel.example.com", strings.Repeat("a", 64), installTransport{Mode: "udp"})
	funcs := s[strings.Index(s, "have_systemd() {"):strings.Index(s, "# health_check validates")]
	cases := []struct{ name, stub, rcLocal, want string }{
		{"openrc", "rc-update", "", "etc/local.d/hostyt.start"},
		{"rc.local", "", "#!/bin/sh\nexit 0\n", "etc/rc.local"},
		{"nothing", "", "", "etc/rc.local"},
	}
	for _, c := range cases {
		root := t.TempDir()
		bin := filepath.Join(root, "bin")
		must := func(err error) {
			if err != nil {
				t.Fatal(err)
			}
		}
		must(os.MkdirAll(bin, 0o755))
		must(os.MkdirAll(filepath.Join(root, "etc"), 0o755))
		// PATH holds only these, so the machine running the test stays untouched.
		for _, tool := range []string{"mkdir", "cat", "chmod", "grep", "awk", "mktemp", "rm"} {
			p, err := exec.LookPath(tool)
			must(err)
			must(os.Symlink(p, filepath.Join(bin, tool)))
		}
		switch c.stub {
		case "rc-update":
			must(os.WriteFile(filepath.Join(bin, "rc-update"), []byte("#!/bin/sh\n"), 0o755))
		}
		if c.rcLocal != "" {
			must(os.WriteFile(filepath.Join(root, "etc/rc.local"), []byte(c.rcLocal), 0o755))
		}
		body := strings.NewReplacer("/etc/", root+"/etc/", "/usr/local/", root+"/usr/local/").Replace(funcs)
		bash, err := exec.LookPath("bash")
		must(err)
		cmd := exec.Command(bash, "-c", "set -euo pipefail\n"+body+"\nboot_install\nboot_install\n")
		cmd.Env = []string{"PATH=" + bin}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", c.name, err, out)
		}
		got, err := os.ReadFile(filepath.Join(root, c.want))
		must(err)
		if n := strings.Count(string(got), "hostyt-boot"); n != 1 {
			t.Fatalf("%s: hook count %d:\n%s", c.name, n, got)
		}
		if i := strings.Index(string(got), "exit 0"); i >= 0 && i < strings.Index(string(got), "hostyt-boot") {
			t.Fatalf("%s: hook after exit 0", c.name)
		}
		if out, err := exec.Command("sh", "-n", filepath.Join(root, "usr/local/sbin/hostyt-boot")).CombinedOutput(); err != nil {
			t.Fatalf("%s: boot script: %v\n%s", c.name, err, out)
		}
		// Run it: the first "up" fails (no network yet), the retry must win.
		boot, err := os.ReadFile(filepath.Join(root, "usr/local/sbin/hostyt-boot"))
		must(err)
		run := regexp.MustCompile(`(?m)^PATH=.*$`).ReplaceAllString(string(boot), "PATH="+bin)
		must(os.WriteFile(filepath.Join(bin, "wg"), []byte("#!/bin/sh\nexit 1\n"), 0o755))
		must(os.WriteFile(filepath.Join(bin, "sleep"), []byte("#!/bin/sh\n"), 0o755))
		must(os.WriteFile(filepath.Join(bin, "wg-quick"), []byte("#!/bin/sh\necho x >>"+root+"/up\n[ \"$(grep -c x "+root+"/up)\" -ge 2 ]\n"), 0o755))
		if out, err := exec.Command("sh", "-c", run).CombinedOutput(); err != nil {
			t.Fatalf("%s: run boot script: %v\n%s", c.name, err, out)
		}
		up, err := os.ReadFile(filepath.Join(root, "up"))
		must(err)
		if n := strings.Count(string(up), "x"); n != 2 {
			t.Fatalf("%s: wg-quick up ran %d times, want 2", c.name, n)
		}
	}
}

func TestShellSafeURL(t *testing.T) {
	for u, want := range map[string]bool{
		"https://panel.example.com":       true,
		"https://[2001:db8::1]:8443/hpg":  true,
		"https://panel.example.com/$(id)": false,
		"https://panel.example.com/`id`":  false,
		`https://panel.example.com/"x`:    false,
		"https://a.example.com/x y":       false,
	} {
		if got := shellSafeURL.MatchString(u); got != want {
			t.Errorf("%q: got %v, want %v", u, got, want)
		}
	}
}
