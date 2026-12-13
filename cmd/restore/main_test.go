package main

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRestoreExtractionLimits(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "backup.tgz")
	f, err := os.Create(in)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	for _, name := range []string{"dump.sql", "wg/config"} {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: 4}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte("data")); err != nil {
			t.Fatal(err)
		}
	}
	for _, close := range []func() error{tw.Close, gz.Close, f.Close} {
		if err := close(); err != nil {
			t.Fatal(err)
		}
	}

	for _, tc := range []struct {
		name       string
		entry      int64
		total      int64
		wantErr    string
		wantDump   bool
		wantConfig bool
	}{
		{"exact limits", 4, 8, "", true, true},
		{"entry limit", 3, 8, "--max-entry-bytes", false, false},
		{"total limit", 4, 7, "--max-total-bytes", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "restored")
			err := run(in, "", out, tc.entry, tc.total)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("run error = %v; want %q", err, tc.wantErr)
			}
			for name, want := range map[string]bool{"dump.sql": tc.wantDump, "wg/config": tc.wantConfig} {
				got, err := os.ReadFile(filepath.Join(out, name))
				if want {
					if err != nil || string(got) != "data" {
						t.Errorf("%s = %q, %v; want data", name, got, err)
					}
				} else if !errors.Is(err, os.ErrNotExist) {
					t.Errorf("%s: want no file, got %v", name, err)
				}
			}
		})
	}
}

func TestValidateEntryRejectsUnsupportedHeaders(t *testing.T) {
	for _, hdr := range []tar.Header{
		{Name: "symlink", Typeflag: tar.TypeSymlink},
		{Name: "gnu", Typeflag: tar.TypeGNUSparse},
		{Name: "pax", Typeflag: tar.TypeReg, PAXRecords: map[string]string{"GNU.sparse.major": "1"}},
	} {
		if err := validateEntry(&hdr, 4, 8); err == nil {
			t.Errorf("accepted unsupported entry %q", hdr.Name)
		}
	}
}
