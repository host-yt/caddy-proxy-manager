package view

import (
	"io/fs"
	"os"
	"strings"
	"testing"
)

func TestFlag(t *testing.T) {
	const want = `<img class="hpg-flag" src="/static/img/flags/PL.svg" alt="" loading="lazy" width="18" height="12">`
	for _, in := range []string{"PL", "pl", " pl\n"} {
		if got := string(flag(in)); got != want {
			t.Errorf("flag(%q) = %q", in, got)
		}
	}
	for _, in := range []string{"", "P", "POL", "P1", "..", "/x", `"><script>alert(1)</script>`, `P"`, "ż", "żż", "P\x00", "GB-ENG"} {
		if got := flag(in); got != "" {
			t.Errorf("flag(%q) = %q, want empty", in, got)
		}
	}
}

// Flags are served from our own origin, so none may carry active content.
func TestFlagFilesAreInert(t *testing.T) {
	files, err := fs.Glob(os.DirFS("../../web/static/img/flags"), "*.svg")
	if err != nil || len(files) < 200 {
		t.Fatalf("flags missing: %d files, err %v", len(files), err)
	}
	for _, f := range files {
		b, err := os.ReadFile("../../web/static/img/flags/" + f)
		if err != nil {
			t.Fatal(err)
		}
		s := strings.ToLower(string(b))
		for _, bad := range []string{"<script", "javascript:", "href", "url(", "<foreignobject", "<style", "<!", " on"} {
			if strings.Contains(s, bad) {
				t.Errorf("%s contains %q", f, bad)
			}
		}
	}
}
