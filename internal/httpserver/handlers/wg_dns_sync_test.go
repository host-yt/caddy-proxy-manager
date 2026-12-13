package handlers

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The root DNS-sync helper the installer drops on customer hosts must build
// its hosts list in a private directory next to the target, not under a
// guessable name in the shared temp dir another local user can pre-create.
func TestDNSSyncHelperKeepsWorkFilesPrivate(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	s := renderInstallScript("https://panel.example.com", strings.Repeat("a", 64), installTransport{Mode: "udp"})
	_, rest, ok := strings.Cut(s, "<<'SYNCEOF'\n")
	if !ok {
		t.Fatal("sync helper heredoc not found")
	}
	helper, _, ok := strings.Cut(rest, "\nSYNCEOF\n")
	if !ok {
		t.Fatal("sync helper heredoc not terminated")
	}
	const outLine = "OUT=/etc/hostyt-dns/hosts"
	if !strings.Contains(helper, outLine) {
		t.Fatal("helper no longer writes /etc/hostyt-dns/hosts")
	}

	dir := t.TempDir()
	outDir := filepath.Join(dir, "hostyt-dns")
	bin := filepath.Join(dir, "bin")
	for _, d := range []string{outDir, bin} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(outDir, "hosts")
	// A dangling link where the hosts file should be: the helper must
	// replace it with a regular file, not write through it.
	if err := os.Symlink(filepath.Join(dir, "elsewhere"), out); err != nil {
		t.Fatal(err)
	}
	helper = strings.Replace(helper, outLine, "OUT="+out, 1)
	script := filepath.Join(dir, "sync.sh")
	if err := os.WriteFile(script, []byte(helper), 0o755); err != nil {
		t.Fatal(err)
	}
	fakeDocker := `#!/bin/sh
case "$1" in
  info) exit 0 ;;
  ps) echo c1 ;;
  inspect) echo "web db " ;;
esac
`
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(fakeDocker), 0o755); err != nil {
		t.Fatal(err)
	}

	// The attack: a local user watches the shared temp dir, sees the
	// helper's mktemp name and plants "<name>.s" as a link to a file they
	// control. A bare `mktemp` returns that observed name here; anything
	// else goes to the real mktemp.
	shared := filepath.Join(dir, "tmp")
	if err := os.Mkdir(shared, 0o777); err != nil {
		t.Fatal(err)
	}
	observed := filepath.Join(shared, "tmp.observed")
	planted := filepath.Join(dir, "attacker-hosts")
	if err := os.WriteFile(planted, []byte("6.6.6.6 web\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(planted, observed+".s"); err != nil {
		t.Fatal(err)
	}
	realMktemp, err := exec.LookPath("mktemp")
	if err != nil {
		t.Skip("mktemp not available")
	}
	fakeMktemp := "#!/bin/sh\nif [ $# -eq 0 ]; then : > " + observed + "; echo " + observed + "; exit 0; fi\nexec " + realMktemp + " \"$@\"\n"
	if err := os.WriteFile(filepath.Join(bin, "mktemp"), []byte(fakeMktemp), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", script, "100.96.0.7")
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
	cmd.Dir = dir
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("helper failed: %v\n%s", err, b)
	}
	fi, err := os.Lstat(out)
	if err != nil {
		t.Fatal(err)
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o044 != 0o044 {
		t.Fatalf("hosts file mode %v, want a world-readable regular file", fi.Mode())
	}
	got, _ := os.ReadFile(out)
	if want := "100.96.0.7 db\n100.96.0.7 web\n"; string(got) != want {
		t.Fatalf("hosts = %q, want %q", got, want)
	}
	if _, err := os.Stat(filepath.Join(dir, "elsewhere")); err == nil {
		t.Fatal("helper wrote through the symlink")
	}
	if b, _ := os.ReadFile(planted); string(b) != "6.6.6.6 web\n" {
		t.Fatalf("helper wrote through the planted link: %q", b)
	}
	entries, _ := os.ReadDir(outDir)
	if len(entries) != 1 {
		t.Fatalf("work files left next to the hosts file: %v", entries)
	}
}
