// hpg-restore is a small standalone tool to decrypt + unpack a backup
// artifact produced by the panel's backup module.
//
//	hpg-restore --in artifact.tgz.age --secret <APP_SECRET> --out ./restored
//
// It does NOT touch your live DB or filesystem. It only decrypts the file
// (or skips decryption if --in is already a plain .tgz), expands the tar
// into the output directory, and prints a manifest. Replay is a manual
// step:
//
//	mysql -h ... -u ... -p hostyt_proxy < ./restored/dump.sql
//	cp ./restored/install_state.json /panel/data/install_state.json
//	cp ./restored/wg/*               /panel/wg/
//
// The deliberate split keeps the tool harmless: nothing to undo, nothing to
// damage. Restoring is rare and humans should eyeball the artifact first.
package main

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/hkdf"

	"github.com/host-yt/caddy-proxy-manager/internal/backup"
)

// Match the 2 GiB ceiling used by the restore drill for dump.sql. Operators
// restoring larger trusted backups can raise the limits to fit their storage.
const defaultExtractBytes = 2 << 30

func main() {
	in := flag.String("in", "", "encrypted/plain backup artifact (.tgz.age or .tgz)")
	secret := flag.String("secret", os.Getenv("APP_SECRET"), "APP_SECRET (or env APP_SECRET). Required for .age files.")
	out := flag.String("out", "./restored", "output directory (must not exist or be empty)")
	maxEntryBytes := flag.Int64("max-entry-bytes", defaultExtractBytes, "maximum expanded bytes per file (positive)")
	maxTotalBytes := flag.Int64("max-total-bytes", defaultExtractBytes, "maximum expanded bytes across all files (positive)")
	flag.Parse()

	if *in == "" {
		fail("missing --in")
	}
	if err := run(*in, *secret, *out, *maxEntryBytes, *maxTotalBytes); err != nil {
		fail(err.Error())
	}
}

func run(in, secret, out string, maxEntryBytes, maxTotalBytes int64) error {
	if maxEntryBytes <= 0 || maxTotalBytes <= 0 {
		return errors.New("--max-entry-bytes and --max-total-bytes must be positive")
	}
	if err := ensureEmptyDir(out); err != nil {
		return err
	}
	f, err := os.Open(in)
	if err != nil {
		return fmt.Errorf("open in: %w", err)
	}
	defer f.Close()

	var src io.Reader = f
	if strings.HasSuffix(in, ".age") || strings.HasSuffix(in, ".enc") {
		if secret == "" {
			return errors.New("encrypted artifact but no --secret / APP_SECRET")
		}
		key := deriveKey(secret)
		pr, pw := io.Pipe()
		defer pr.Close() // Unblock the decryptor when extraction stops early.
		go func() {
			defer pw.Close()
			if err := backup.StreamDecrypt(f, pw, key); err != nil {
				_ = pw.CloseWithError(err)
			}
		}()
		src = pr
	}

	gz, err := gzip.NewReader(src)
	if err != nil {
		return fmt.Errorf("gzip: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)

	fmt.Printf("Restoring %s → %s\n", in, out)
	remaining := maxTotalBytes
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("tar: %w", err)
		}
		if err := validateEntry(hdr, maxEntryBytes, remaining); err != nil {
			return err
		}
		// Defence in depth: refuse traversal.
		if !filepath.IsLocal(hdr.Name) {
			return fmt.Errorf("unsafe path in archive: %q", hdr.Name)
		}
		clean := filepath.Clean(hdr.Name)
		target := filepath.Join(out, clean)
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return err
		}
		of, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		// The checked size fits both limits; enforce it at the copy as well.
		n, err := io.Copy(of, io.LimitReader(tr, hdr.Size))
		closeErr := of.Close()
		if err != nil {
			return fmt.Errorf("extract %q: %w", hdr.Name, err)
		}
		if closeErr != nil {
			return fmt.Errorf("close %q: %w", hdr.Name, closeErr)
		}
		if n != hdr.Size {
			return fmt.Errorf("extract %q: %w", hdr.Name, io.ErrUnexpectedEOF)
		}
		remaining -= n
		fmt.Printf("  %s (%d bytes)\n", clean, n)
	}
	fmt.Println("Done. Restore is manual:")
	fmt.Println("  mysql ... < " + filepath.Join(out, "dump.sql"))
	fmt.Println("  cp " + filepath.Join(out, "install_state.json") + " <panel-data>/install_state.json")
	fmt.Println("  cp " + filepath.Join(out, "wg/*") + " <panel>/wg/")
	return nil
}

func validateEntry(hdr *tar.Header, maxEntryBytes, remaining int64) error {
	if hdr.Typeflag != tar.TypeReg {
		return fmt.Errorf("unsupported archive entry type %q for %q", hdr.Typeflag, hdr.Name)
	}
	// GNU PAX sparse entries can have the same type flag as regular files.
	for key := range hdr.PAXRecords {
		if strings.HasPrefix(key, "GNU.sparse.") {
			return fmt.Errorf("unsupported sparse archive entry %q", hdr.Name)
		}
	}
	if hdr.Size < 0 || hdr.Size > maxEntryBytes {
		return fmt.Errorf("archive entry %q has size %d outside --max-entry-bytes limit of %d", hdr.Name, hdr.Size, maxEntryBytes)
	}
	if hdr.Size > remaining {
		return fmt.Errorf("archive entry %q needs %d bytes but only %d remain under --max-total-bytes", hdr.Name, hdr.Size, remaining)
	}
	return nil
}

// deriveKey reproduces installstate.Manager.DeriveBackupKey exactly:
// HKDF(APP_SECRET, info="hpg/install-state/v1") → 32 bytes, then
// HKDF(that, info="hpg/backup/v1") → 32 bytes. The chain must match the
// panel's at-rest crypto byte-for-byte or every backup is undecryptable.
func deriveKey(secret string) []byte {
	r := hkdf.New(sha256.New, []byte(secret), nil, []byte("hpg/install-state/v1"))
	stateKey := make([]byte, 32)
	_, _ = io.ReadFull(r, stateKey)
	r2 := hkdf.New(sha256.New, stateKey, nil, []byte("hpg/backup/v1"))
	backupKey := make([]byte, 32)
	_, _ = io.ReadFull(r2, backupKey)
	return backupKey
}

func ensureEmptyDir(p string) error {
	if err := os.MkdirAll(p, 0o700); err != nil {
		return err
	}
	entries, err := os.ReadDir(p)
	if err != nil {
		return err
	}
	if len(entries) > 0 {
		return fmt.Errorf("output dir %q is not empty", p)
	}
	return nil
}

func fail(msg string) {
	fmt.Fprintln(os.Stderr, "error:", msg)
	os.Exit(1)
}
