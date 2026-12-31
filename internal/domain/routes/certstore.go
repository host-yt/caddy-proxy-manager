package routes

import (
	"context"
	"errors"
	"fmt"

	"github.com/host-yt/caddy-proxy-manager/internal/caddyapi"
)

// Settings rows of the shared certificate store (Admin -> Settings -> ACME).
// Password and encryption key are sealed with the unscoped state key.
const (
	CertStoreAddrKey     = "certstore.redis_addr"
	CertStoreUsernameKey = "certstore.redis_username"
	CertStorePasswordKey = "certstore.redis_password"
	CertStoreDBKey       = "certstore.redis_db"
	CertStoreTLSKey      = "certstore.redis_tls"
	CertStoreCAKey       = "certstore.redis_ca_pem"
	CertStoreEncKey      = "certstore.encryption_key"
)

// loadCertStore returns the configured store, or nil when none is set. Every
// failure is an error: leaving the store out would move an opted-in node back
// to local disk and make it order every certificate again.
func (s *Service) loadCertStore(ctx context.Context) (*caddyapi.CertStore, error) {
	rows, err := s.DB.QueryContext(ctx,
		"SELECT `key`, value FROM settings WHERE `key` IN (?,?,?,?,?,?,?)",
		CertStoreAddrKey, CertStoreUsernameKey, CertStorePasswordKey, CertStoreDBKey,
		CertStoreTLSKey, CertStoreCAKey, CertStoreEncKey)
	if err != nil {
		return nil, fmt.Errorf("cert store settings: %w", err)
	}
	defer rows.Close()
	kv := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, fmt.Errorf("cert store settings: %w", err)
		}
		kv[k] = v
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("cert store settings: %w", err)
	}
	if kv[CertStoreAddrKey] == "" {
		return nil, nil
	}
	if s.DecryptNodeSecret == nil || kv[CertStoreEncKey] == "" {
		return nil, errors.New("cert store: encryption key unavailable, save the store again")
	}
	st := &caddyapi.CertStore{
		Address:  kv[CertStoreAddrKey],
		Username: kv[CertStoreUsernameKey],
		DB:       kv[CertStoreDBKey],
		TLS:      kv[CertStoreTLSKey] == "1",
		CAPEM:    kv[CertStoreCAKey],
	}
	if st.DB == "" {
		st.DB = "0"
	}
	if st.EncryptionKey, err = s.DecryptNodeSecret(kv[CertStoreEncKey]); err != nil {
		return nil, fmt.Errorf("cert store encryption key: %w", err)
	}
	if enc := kv[CertStorePasswordKey]; enc != "" {
		if st.Password, err = s.DecryptNodeSecret(enc); err != nil {
			return nil, fmt.Errorf("cert store password: %w", err)
		}
	}
	return st, nil
}
