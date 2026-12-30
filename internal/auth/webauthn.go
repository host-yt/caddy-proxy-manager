// Package-level passkey/WebAuthn helpers. Wraps go-webauthn so the handler
// layer stays free of library-specific imports.
package auth

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// WebAuthn wraps a configured webauthn.WebAuthn instance and the storage
// (MariaDB + Redis) needed by the handler layer.
type WebAuthn struct {
	wa *webauthn.WebAuthn
}

// NewWebAuthn builds a WebAuthn service. `appURL` must be the public origin
// the panel runs on (e.g. https://proxy.example.com). `displayName` is the
// brand name shown by the authenticator dialog. Returns nil + err if appURL
// is malformed; callers are expected to nil-check and degrade.
func NewWebAuthn(appURL, displayName string) (*WebAuthn, error) {
	u, err := url.Parse(strings.TrimSpace(appURL))
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("webauthn: bad app URL %q", appURL)
	}
	cfg := &webauthn.Config{
		RPID:          u.Hostname(),
		RPDisplayName: displayName,
		RPOrigins:     []string{strings.TrimRight(u.Scheme+"://"+u.Host, "/")},
		// A passkey mints a full session on its own, so it must carry a second
		// factor: the library enforces UV only when the requirement is
		// "required", and every Begin* call defaults to this config value.
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:        protocol.ResidentKeyRequirementRequired,
			RequireResidentKey: new(true), // Older clients only understand the boolean.
			UserVerification:   protocol.VerificationRequired,
		},
	}
	w, err := webauthn.New(cfg)
	if err != nil {
		return nil, err
	}
	return &WebAuthn{wa: w}, nil
}

// Lib exposes the underlying go-webauthn instance so handlers can drive
// the Begin/Finish flows directly. The wrapper exists for construction +
// per-user credential loading; the library itself is well-typed enough.
func (w *WebAuthn) Lib() *webauthn.WebAuthn { return w.wa }

// WAUser implements webauthn.User. WebAuthnID is a stable, opaque per-user
// handle - we use a 64-bit big-endian encoding of users.id so any user row
// can be reconstructed without a second lookup.
type WAUser struct {
	ID          int64
	Email       string
	DisplayName string
	Creds       []webauthn.Credential
}

// WebAuthnID returns a stable user handle (8 bytes, big-endian users.id).
func (u *WAUser) WebAuthnID() []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, uint64(u.ID))
	return b
}

// WebAuthnName is the login identifier shown to the authenticator.
func (u *WAUser) WebAuthnName() string { return u.Email }

// WebAuthnDisplayName is the human-readable label shown to the user.
func (u *WAUser) WebAuthnDisplayName() string {
	if strings.TrimSpace(u.DisplayName) != "" {
		return u.DisplayName
	}
	return u.Email
}

// WebAuthnCredentials returns the registered credentials for the user.
func (u *WAUser) WebAuthnCredentials() []webauthn.Credential { return u.Creds }

// WebAuthnIcon is optional and unused.
func (u *WAUser) WebAuthnIcon() string { return "" }

// LoadWAUser fetches a user + their credentials. clientID is set only for
// roles where we route to /app after login; pass 0 for admins.
func LoadWAUser(ctx context.Context, db *sql.DB, userID int64) (*WAUser, error) {
	u := &WAUser{ID: userID}
	var name sql.NullString
	if err := db.QueryRowContext(ctx,
		`SELECT email, full_name FROM users WHERE id = ?`, userID,
	).Scan(&u.Email, &name); err != nil {
		return nil, err
	}
	if name.Valid {
		u.DisplayName = name.String
	}
	creds, err := LoadCredentialsForUser(ctx, db, userID)
	if err != nil {
		return nil, err
	}
	u.Creds = creds
	return u, nil
}

// LoadCredentialsForUser hydrates webauthn.Credential structs from the DB.
// Returns an empty slice (no error) if the webauthn_credentials table does
// not exist yet - lets enrollment flows proceed even when migration 30
// hasn't landed; the subsequent SaveCredential will surface the real
// schema problem instead of failing earlier on a read.
func LoadCredentialsForUser(ctx context.Context, db *sql.DB, userID int64) ([]webauthn.Credential, error) {
	rows, err := db.QueryContext(ctx,
		`SELECT credential_id, public_key, attestation_type, aaguid, sign_count,
		        transports, backup_eligible, backup_state, user_present, user_verified
		   FROM webauthn_credentials WHERE user_id = ?`, userID)
	if err != nil {
		if isMissingTableErr(err) {
			return nil, nil
		}
		return nil, err
	}
	defer rows.Close()
	var out []webauthn.Credential
	for rows.Next() {
		var (
			credID, pub, aaguid []byte
			att, transports     string
			signCount           uint32
			bel, bst, up, uv    bool
		)
		if err := rows.Scan(&credID, &pub, &att, &aaguid, &signCount,
			&transports, &bel, &bst, &up, &uv); err != nil {
			return nil, err
		}
		ts := []protocol.AuthenticatorTransport{}
		for _, t := range strings.Split(transports, ",") {
			t = strings.TrimSpace(t)
			if t == "" {
				continue
			}
			ts = append(ts, protocol.AuthenticatorTransport(t))
		}
		// A CredentialFlags literal leaves the library's raw flags zero.
		// Rebuild them from enrollment, independently of the new assertion.
		var flags protocol.AuthenticatorFlags
		if up {
			flags |= protocol.FlagUserPresent
		}
		if uv {
			flags |= protocol.FlagUserVerified
		}
		if bel {
			flags |= protocol.FlagBackupEligible
		}
		if bst {
			flags |= protocol.FlagBackupState
		}
		c := webauthn.Credential{
			ID:              credID,
			PublicKey:       pub,
			AttestationType: att,
			Authenticator: webauthn.Authenticator{
				AAGUID:    aaguid,
				SignCount: signCount,
			},
			Transport: ts,
			Flags:     webauthn.NewCredentialFlags(flags),
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// SaveCredential persists a freshly-registered credential and flips
// users.has_passkey on. Returns the credential ID (DB autoincrement row).
func (s *Session) SaveCredential(ctx context.Context, db *sql.DB, cred *webauthn.Credential, name string) (id int64, err error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() {
		if rollbackErr := tx.Rollback(); rollbackErr != nil && !errors.Is(rollbackErr, sql.ErrTxDone) {
			err = errors.Join(err, rollbackErr)
		}
	}()
	// Lock the account before the insert so recovery and registration serialize.
	where, args := sessionCondition(s.UserID, s.Epoch, s.Binding)
	//nolint:gosec // sessionCondition selects fixed SQL and binds all session values.
	if _, err := tx.ExecContext(ctx, "UPDATE users SET has_passkey = 1 WHERE "+where, args...); err != nil {
		return 0, err
	}
	values := []any{
		cred.ID, cred.PublicKey, cred.AttestationType, cred.Authenticator.AAGUID,
		cred.Authenticator.SignCount, joinTransports(cred.Transport),
		cred.Flags.BackupEligible, cred.Flags.BackupState,
		cred.Flags.UserPresent, cred.Flags.UserVerified, strings.TrimSpace(name),
	}
	//nolint:gosec // sessionCondition selects fixed SQL and binds all session values.
	res, err := tx.ExecContext(ctx, `INSERT INTO webauthn_credentials
		(user_id, credential_id, public_key, attestation_type, aaguid, sign_count,
		 transports, backup_eligible, backup_state, user_present, user_verified, name)
		SELECT id, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ? FROM users WHERE `+where, append(values, args...)...)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if n != 1 {
		return 0, ErrUserGone
	}
	id, err = res.LastInsertId()
	if err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

// BumpSignCount records assertion usage for both password-assisted and passwordless login.
func BumpSignCount(ctx context.Context, db *sql.DB, credID []byte, newCount uint32) error {
	_, err := db.ExecContext(ctx,
		`UPDATE webauthn_credentials
		   SET sign_count = ?, last_used_at = NOW()
		 WHERE credential_id = ?`,
		newCount, credID)
	return err
}

// SignCountRegressed reports whether a post-assertion counter indicates a
// cloned authenticator. A regression (new <= stored while stored > 0) or the
// library's clone warning means two copies of the private key are in use -
// callers must reject the assertion. A stored/new of 0 is normal for
// authenticators that don't implement a counter, so it is NOT a regression.
func SignCountRegressed(stored, newCount uint32, cloneWarning bool) bool {
	if cloneWarning {
		return true
	}
	return stored > 0 && newCount <= stored
}

// StoredSignCount returns the currently-persisted counter for a credential so
// callers can compare it against the assertion's reported counter.
func StoredSignCount(ctx context.Context, db *sql.DB, credID []byte) (uint32, error) {
	var n uint32
	err := db.QueryRowContext(ctx,
		`SELECT sign_count FROM webauthn_credentials WHERE credential_id = ? LIMIT 1`, credID,
	).Scan(&n)
	return n, err
}

// FindUserByCredentialID returns the owning user for a discoverable login
// (when the browser/authenticator picks the credential without us pre-
// listing candidates). Returns sql.ErrNoRows if unknown.
func FindUserByCredentialID(ctx context.Context, db *sql.DB, credID []byte) (*WAUser, error) {
	var uid int64
	if err := db.QueryRowContext(ctx,
		`SELECT user_id FROM webauthn_credentials WHERE credential_id = ? LIMIT 1`, credID,
	).Scan(&uid); err != nil {
		return nil, err
	}
	return LoadWAUser(ctx, db, uid)
}

// DeleteCredentialTx shares the transaction that guards the last login method.
func DeleteCredentialTx(ctx context.Context, tx *sql.Tx, userID, credPK int64) error {
	res, err := tx.ExecContext(ctx,
		`DELETE FROM webauthn_credentials WHERE id = ? AND user_id = ?`, credPK, userID,
	)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return sql.ErrNoRows
	}
	_, err = tx.ExecContext(ctx,
		"UPDATE users SET has_passkey = EXISTS (SELECT 1 FROM webauthn_credentials WHERE user_id = ?) WHERE id = ?",
		userID, userID)
	return err
}

// NewSessionTicket returns an opaque base64url token suitable for stashing
// transient WebAuthn session data in Redis (with a short TTL).
func NewSessionTicket() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// WebauthnTicketTTL is the TTL applied to Begin* session data.
const WebauthnTicketTTL = 5 * time.Minute

// isMissingTableErr matches MariaDB/MySQL error 1146 ("Table … doesn't exist").
// Used to tolerate a missing webauthn_credentials row pre-migration so the
// passkey flow can still log a meaningful save error instead of crashing
// during the initial load.
func isMissingTableErr(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	return strings.Contains(s, "Error 1146") || strings.Contains(s, "doesn't exist")
}

func joinTransports(ts []protocol.AuthenticatorTransport) string {
	out := make([]string, 0, len(ts))
	for _, t := range ts {
		s := strings.TrimSpace(string(t))
		if s != "" {
			out = append(out, s)
		}
	}
	return strings.Join(out, ",")
}
