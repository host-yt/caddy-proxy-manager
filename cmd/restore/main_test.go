package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReplayCommandMatchesDialect(t *testing.T) {
	for header, want := range map[string]string{
		"-- Hostyt Proxy Gateway logical dump (sqlite)\n": "sqlite3 ",
		"-- Hostyt Proxy Gateway logical dump\n":          "mariadb ",
	} {
		p := filepath.Join(t.TempDir(), "dump.sql")
		if err := os.WriteFile(p, []byte(header), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := replayCommand(p); !strings.HasPrefix(got, want) {
			t.Errorf("replayCommand(%q) = %q", header, got)
		}
	}
}
