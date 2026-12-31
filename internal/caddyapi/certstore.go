package caddyapi

// CertStore is the Redis server nodes share certificates, ACME accounts,
// challenge tokens and issuance locks through. It needs the
// caddy.storage.redis module (github.com/pberkel/caddy-storage-redis).
type CertStore struct {
	Address  string // host:port
	Username string
	Password string // plaintext; never logged
	DB       string // decimal database index
	TLS      bool
	CAPEM    string // optional private CA for the server certificate
	// EncryptionKey is 32 bytes; the module AES-GCM seals every stored value.
	EncryptionKey string // never logged
}

// certStoreKeyPrefix keeps the keys apart from anything else in the database.
const certStoreKeyPrefix = "hpg-certs"

// storageJSON renders the root-level "storage" object. The module treats more
// than one address as a Redis Cluster, so exactly one is sent. The startup
// ping stays on: a wrong address or password then fails /load and the node
// keeps its previous config instead of silently losing certificate issuance.
func (c CertStore) storageJSON() map[string]any {
	out := map[string]any{
		"module":         "redis",
		"address":        []string{c.Address},
		"db":             c.DB,
		"key_prefix":     certStoreKeyPrefix,
		"encryption_key": c.EncryptionKey,
	}
	if c.Username != "" {
		out["username"] = c.Username
	}
	if c.Password != "" {
		out["password"] = c.Password
	}
	if c.TLS {
		out["tls_enabled"] = true
		// The module's default already, pinned so a bump cannot change it.
		out["tls_insecure"] = false
		if c.CAPEM != "" {
			out["tls_server_certs_pem"] = c.CAPEM
		}
	}
	return out
}
