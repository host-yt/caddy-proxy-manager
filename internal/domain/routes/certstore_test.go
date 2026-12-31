package routes

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
)

func TestBuildNodePushCertStore(t *testing.T) {
	db := migratedSQLite(t)
	for _, q := range []string{
		`INSERT INTO node_groups (id, name) VALUES (91, 'g')`,
		`INSERT INTO caddy_nodes (id, node_group_id, name, api_url, public_hostname) VALUES (91, 91, 'n', 'http://n.test:2021', 'n.test')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	svc := &Service{DB: db, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		DecryptNodeSecret: func(v string) (string, error) {
			if plain, ok := strings.CutPrefix(v, "enc:"); ok {
				return plain, nil
			}
			return "", errors.New("bad envelope")
		}}
	build := func() (map[string]any, error) {
		np, err := svc.buildNodePush(context.Background(), 91)
		if err != nil {
			return nil, err
		}
		storage, _ := np.cfg["storage"].(map[string]any)
		return storage, nil
	}
	set := func(k, v string) {
		t.Helper()
		if _, err := db.Exec("REPLACE INTO settings (`key`, value) VALUES (?, ?)", k, v); err != nil {
			t.Fatal(err)
		}
	}
	set(CertStoreAddrKey, "r:6379")
	set(CertStoreEncKey, "enc:key")
	set(CertStorePasswordKey, "enc:pw")

	if got, err := build(); err != nil || got != nil {
		t.Fatalf("node without the opt-in got storage %v (%v)", got, err)
	}
	if _, err := db.Exec(`UPDATE caddy_nodes SET shared_cert_storage = 1 WHERE id = 91`); err != nil {
		t.Fatal(err)
	}
	got, err := build()
	if err != nil || got["password"] != "pw" || got["encryption_key"] != "key" || got["db"] != "0" {
		t.Fatalf("storage = %v (%v)", got, err)
	}
	// An unreadable secret must fail the push, never fall back to local disk.
	set(CertStorePasswordKey, "garbage")
	if _, err := build(); !errors.Is(err, errSnapshotRead) {
		t.Fatalf("err = %v, want errSnapshotRead", err)
	}
	set(CertStorePasswordKey, "enc:pw")
	if _, err := db.Exec(`UPDATE caddy_nodes SET api_url = 'http://n.test:2019' WHERE id = 91`); err != nil {
		t.Fatal(err)
	}
	if _, err := build(); !errors.Is(err, errSnapshotRead) {
		t.Fatalf("open admin API got the store secrets: %v", err)
	}
	if _, err := db.Exec(`UPDATE caddy_nodes SET api_url = 'http://n.test:2021' WHERE id = 91`); err != nil {
		t.Fatal(err)
	}
	set(CertStoreAddrKey, "")
	if got, err := build(); err != nil || got != nil {
		t.Fatalf("switched-off store still emitted: %v (%v)", got, err)
	}
}
