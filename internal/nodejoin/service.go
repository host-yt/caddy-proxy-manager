// Package nodejoin issues one-time tokens used by remote Caddy nodes to
// auto-register with the control plane (à la `docker swarm join`).
package nodejoin

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/installstate"
	"github.com/host-yt/caddy-proxy-manager/internal/security"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
	"github.com/host-yt/caddy-proxy-manager/internal/wireguard"
)

// isDupKeyErr matches both MySQL ("Duplicate entry") and the SQLite
// transform's ("UNIQUE constraint") wording for a unique-key violation.
func isDupKeyErr(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(err.Error(), "Duplicate entry") || strings.Contains(err.Error(), "UNIQUE constraint")
}

// maxIPAllocAttempts bounds the retry loop for AllocateNodeIP + insert races
// (NODE_WG-04): AllocateNodeIP does an unlocked read-all-then-pick, so two
// concurrent joins can pick the same IP and collide on uq_nodes_wg_ip.
const maxIPAllocAttempts = 5

// TokenTTL — how long a generated join token stays valid.
const TokenTTL = 30 * time.Minute

// Token bundles the plaintext (shown ONCE on the manager) + identifiers.
type Token struct {
	Plain     string // hpg_join_<plain>
	Prefix    string // first 12 chars of the random part (lookup index)
	ExpiresAt time.Time
}

// Service mints + validates join tokens. The plaintext is returned only
// at mint time; we store a sha256 hash.
type Service struct {
	DB func() *sql.DB
	WG *wireguard.Service
	// Enc seals the mesh preshared key at rest (purpose-scoped "wg"). Nil =
	// nodes join without a PSK, exactly as before.
	Enc *installstate.Manager
	// WriteWGConfig is called after a successful Redeem so the WG sidecar
	// picks up the new peer. Nil-safe.
	WriteWGConfig func(ctx context.Context) error
}

// MintOpts shapes the join request from the admin UI.
type MintOpts struct {
	NodeGroupID int64
	MaxRoutes   int
	Priority    int
	NameHint    string
	CreatedBy   int64 // user id (for audit)
}

// Mint creates a new token row, returns the plaintext.
func (s *Service) Mint(ctx context.Context, o MintOpts) (Token, error) {
	if o.NodeGroupID == 0 {
		return Token{}, errors.New("node_group_id required")
	}
	if o.MaxRoutes <= 0 {
		o.MaxRoutes = 1000
	}
	if o.Priority == 0 {
		o.Priority = 100
	}
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		return Token{}, err
	}
	plain := base64.RawURLEncoding.EncodeToString(raw)
	prefix := plain[:12]
	sum := sha256.Sum256([]byte(plain))
	hashHex := hex.EncodeToString(sum[:])
	expires := time.Now().UTC().Add(TokenTTL)

	db := s.DB()
	if db == nil {
		return Token{}, errors.New("db not ready")
	}
	var createdBy sql.NullInt64
	if o.CreatedBy != 0 {
		createdBy = sql.NullInt64{Int64: o.CreatedBy, Valid: true}
	}
	var nameHint sql.NullString
	if o.NameHint != "" {
		// The hint becomes caddy_nodes.name, which is rendered into wg0.conf
		// comments; reject anything but a plain hostname-ish token (NODE-02).
		if !security.ValidNodeName(o.NameHint) {
			return Token{}, errors.New("name hint must be 1-63 chars of letters, digits, dot, dash or underscore and start alphanumeric")
		}
		nameHint = sql.NullString{String: o.NameHint, Valid: true}
	}
	// Expiry is computed DB-side so it shares a clock and timezone with the
	// 'expires_at > NOW()' check in Consume; a Go-side UTC value expires the
	// token on issue wherever the DB server runs ahead of UTC. ExpiresAt below
	// stays Go-side: it is only ever shown to the operator.
	if _, err := db.ExecContext(ctx,
		`INSERT INTO node_join_tokens (token_hash, token_prefix, node_group_id, max_routes, priority,
		   name_hint, created_by, expires_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, `+store.DateAddSecondsParam()+`)`,
		hashHex, prefix, o.NodeGroupID, o.MaxRoutes, o.Priority, nameHint, createdBy,
		int(TokenTTL/time.Second),
	); err != nil {
		return Token{}, fmt.Errorf("insert token: %w", err)
	}
	return Token{
		Plain:     "hpg_join_" + plain,
		Prefix:    prefix,
		ExpiresAt: expires,
	}, nil
}

// resolved is the consumable shape after a successful token redemption.
type resolved struct {
	ID          int64
	NodeGroupID int64
	MaxRoutes   int
	Priority    int
	NameHint    string
}

// parseToken validates format and returns the lookup prefix + hash.
func parseToken(plainWithPrefix string) (prefix, hashHex string, err error) {
	if !strings.HasPrefix(plainWithPrefix, "hpg_join_") {
		return "", "", errors.New("invalid token format")
	}
	plain := strings.TrimPrefix(plainWithPrefix, "hpg_join_")
	if len(plain) < 12 {
		return "", "", errors.New("token too short")
	}
	prefix = plain[:12]
	sum := sha256.Sum256([]byte(plain))
	return prefix, hex.EncodeToString(sum[:]), nil
}

// claimToken atomically marks a token used IFF it is currently unused and
// unexpired, and returns its resolved data. NODE_WG-05: the old peekToken
// read the row without locking, so two concurrent Redeem calls could both
// pass the check, both allocate a WG IP, and both INSERT a disabled node
// before either burned the token - the losers left orphaned rows behind and
// exhausted the address pool. The UPDATE ... WHERE used_at IS NULL is a
// single statement, so the DB engine (MySQL row lock, SQLite's serialized
// writer) guarantees only one caller's UPDATE can affect the row: everyone
// else gets RowsAffected==0 and never proceeds to allocation.
func (s *Service) claimToken(ctx context.Context, db *sql.DB, plainWithPrefix string) (resolved, error) {
	prefix, hashHex, err := parseToken(plainWithPrefix)
	if err != nil {
		return resolved{}, err
	}
	res, err := db.ExecContext(ctx,
		`UPDATE node_join_tokens SET used_at = NOW()
		 WHERE token_prefix = ? AND token_hash = ? AND used_at IS NULL AND expires_at > NOW()`,
		prefix, hashHex)
	if err != nil {
		return resolved{}, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return resolved{}, errors.New("token invalid, expired, or already used")
	}
	var r resolved
	var nameHint sql.NullString
	err = db.QueryRowContext(ctx,
		`SELECT id, node_group_id, max_routes, priority, name_hint
		 FROM node_join_tokens WHERE token_prefix = ? AND token_hash = ? LIMIT 1`,
		prefix, hashHex,
	).Scan(&r.ID, &r.NodeGroupID, &r.MaxRoutes, &r.Priority, &nameHint)
	if err != nil {
		return resolved{}, err
	}
	if nameHint.Valid {
		r.NameHint = nameHint.String
	}
	return r, nil
}

// unclaimToken resets used_at so a transient failure AFTER the token was
// claimed but BEFORE the node row exists can still be retried by the caller
// (NODE_WG-04's original retry contract, preserved now that claiming happens
// up front instead of after a successful insert).
func (s *Service) unclaimToken(ctx context.Context, db *sql.DB, tokenID int64) {
	_, _ = db.ExecContext(ctx, "UPDATE node_join_tokens SET used_at = NULL WHERE id = ?", tokenID)
}

// JoinRequest is what the bash bootstrap script sends in.
type JoinRequest struct {
	Token          string `json:"token"`
	PublicHostname string `json:"public_hostname,omitempty"`
	PublicIP       string `json:"public_ip,omitempty"`
	// SupportsPSK is declared by node-join.sh from the version that writes a
	// PresharedKey line. A cached older script omits it, and must not be
	// handed a key it will silently drop - the node would never handshake.
	SupportsPSK bool `json:"supports_psk,omitempty"`
}

// JoinResponse is the bootstrap config the node consumes.
type JoinResponse struct {
	NodeID      int64  `json:"node_id"`
	NodeName    string `json:"node_name"`
	Fingerprint string `json:"fingerprint"` // first 16 chars of node WG pubkey; admin matches in panel
	WireGuard   struct {
		InterfaceAddress string `json:"interface_address"` // 10.66.0.X/24
		PrivateKey       string `json:"private_key"`
		Peer             struct {
			PublicKey           string `json:"public_key"`
			Endpoint            string `json:"endpoint"`
			AllowedIPs          string `json:"allowed_ips"`
			PersistentKeepalive int    `json:"persistent_keepalive"`
			// PresharedKey is omitted when the panel has no encryptor wired;
			// an older node script ignores it either way.
			PresharedKey string `json:"preshared_key,omitempty"`
		} `json:"peer"`
	} `json:"wireguard"`
	Caddy struct {
		AdminListen    string `json:"admin_listen"`
		AskEndpointURL string `json:"ask_endpoint_url"`
		ACMEEmail      string `json:"acme_email"`
	} `json:"caddy"`
	ManagerNote string `json:"manager_note,omitempty"`
}

// Redeem validates a token and provisions WG + DB state for a new node.
// Returns the bootstrap payload for the node, plus the WG peer block
// the operator needs to append on the manager (we surface it explicitly
// so they can `wg syncconf` without an out-of-band copy/paste).
func (s *Service) Redeem(ctx context.Context, req JoinRequest, askEndpointURL, acmeEmail string) (JoinResponse, string, error) {
	db := s.DB()
	if db == nil {
		return JoinResponse{}, "", errors.New("db not ready")
	}
	// Validate before the token is claimed, so a typo does not burn it.
	reqPublicIP, err := validateJoinRequest(req)
	if err != nil {
		return JoinResponse{}, "", err
	}
	// NODE_WG-05: claim (burn) the token atomically BEFORE any allocation so
	// concurrent redeems of the same token can't all pass and all insert a
	// node row. unclaimToken restores NODE_WG-04's retry contract on any
	// failure between here and a successful node insert.
	tk, err := s.claimToken(ctx, db, req.Token)
	if err != nil {
		return JoinResponse{}, "", err
	}

	cp, err := s.WG.EnsureKeypair(ctx)
	if err != nil {
		s.unclaimToken(ctx, db, tk.ID)
		return JoinResponse{}, "", fmt.Errorf("wg keypair: %w", err)
	}
	if cp.Endpoint == "" {
		s.unclaimToken(ctx, db, tk.ID)
		return JoinResponse{}, "", errors.New("wireguard.endpoint not configured — set it in admin Settings → WireGuard")
	}
	// Stored before save-time validation existed, or written directly: never
	// hand a malformed endpoint to the joining node's config.
	if err := wireguard.ValidateEndpoint(cp.Endpoint); err != nil {
		s.unclaimToken(ctx, db, tk.ID)
		slog.Error("node join refused: invalid wireguard.endpoint setting", "err", err)
		return JoinResponse{}, "", fmt.Errorf("wireguard.endpoint is invalid (%v) — fix it in admin Settings → WireGuard", err)
	}
	nodeKP, err := wireguard.GenerateKeypair()
	if err != nil {
		s.unclaimToken(ctx, db, tk.ID)
		return JoinResponse{}, "", err
	}

	publicHostname := req.PublicHostname
	var publicIP sql.NullString
	if reqPublicIP != "" {
		publicIP = sql.NullString{String: reqPublicIP, Valid: true}
	}

	// Auto-joined nodes land DISABLED + with a fingerprint, awaiting admin
	// approval. Until approved they receive no route placements and are
	// invisible to the lowest-usage scheduler. This closes the rogue-node
	// race: a stolen join token alone cannot start carrying customer
	// traffic — an admin must explicitly approve via /admin/nodes/{id}/approve.
	fingerprint := nodeKP.PublicKey
	if len(fingerprint) > 16 {
		fingerprint = fingerprint[:16]
	}

	// Mesh PSK is active from the first handshake: the node writes it into
	// wg0.conf from this same response, so there is no window where only one
	// side has it (unlike the rekey flow for already-joined nodes). Gated on
	// the script declaring it can: storing a key the node never installs
	// reports a successful join and then never handshakes.
	var psk, pskEnc string
	if s.Enc != nil && req.SupportsPSK {
		psk, err = wireguard.GeneratePresharedKey()
		if err != nil {
			s.unclaimToken(ctx, db, tk.ID)
			return JoinResponse{}, "", fmt.Errorf("generate psk: %w", err)
		}
		pskEnc, err = s.Enc.Encrypt(psk)
		if err != nil {
			s.unclaimToken(ctx, db, tk.ID)
			return JoinResponse{}, "", fmt.Errorf("encrypt psk: %w", err)
		}
	}

	// AllocateNodeIP does an unlocked read-all-then-pick, so concurrent joins
	// can race onto the same IP and collide on uq_nodes_wg_ip. Retry the
	// allocate+insert pair a few times on that specific collision rather than
	// failing (and burning) the join outright.
	var (
		wgIP     string
		apiURL   string
		nodeName string
		nodeID   int64
	)
	for attempt := 1; attempt <= maxIPAllocAttempts; attempt++ {
		wgIP, err = s.WG.AllocateNodeIP(ctx)
		if err != nil {
			return JoinResponse{}, "", err
		}
		apiURL = fmt.Sprintf("http://%s:2019", wgIP)
		nodeName = tk.NameHint
		// Tokens minted before name-hint validation may carry anything; fall
		// back to the derived name rather than storing it (NODE-02).
		if !security.ValidNodeName(nodeName) {
			nodeName = fmt.Sprintf("node-%s", strings.ReplaceAll(wgIP, ".", "-"))
		}
		if publicHostname == "" {
			publicHostname = nodeName
		}

		var res sql.Result
		res, err = db.ExecContext(ctx,
			`INSERT INTO caddy_nodes (name, api_url, public_hostname, public_ip, node_group_id,
			   max_routes, priority, is_enabled, health_status, wg_ip, wg_public_key, fingerprint, wg_psk_enc)
			 VALUES (?, ?, ?, ?, ?, ?, ?, 0, 'unknown', ?, ?, ?, ?)`,
			nodeName, apiURL, publicHostname, publicIP, tk.NodeGroupID,
			tk.MaxRoutes, tk.Priority, wgIP, nodeKP.PublicKey, fingerprint,
			sql.NullString{String: pskEnc, Valid: pskEnc != ""},
		)
		if err != nil {
			if isDupKeyErr(err) && attempt < maxIPAllocAttempts {
				continue // wg_ip (or pubkey) collided with a concurrent join - retry
			}
			return JoinResponse{}, "", fmt.Errorf("insert node: %w", err)
		}
		nodeID, _ = res.LastInsertId()
		break
	}
	if nodeID == 0 {
		s.unclaimToken(ctx, db, tk.ID)
		return JoinResponse{}, "", fmt.Errorf("insert node: exhausted %d retries: %w", maxIPAllocAttempts, err)
	}

	_, _ = db.ExecContext(ctx, "UPDATE node_join_tokens SET used_node_id = ? WHERE id = ?", nodeID, tk.ID)

	resp := JoinResponse{NodeID: nodeID, NodeName: nodeName, Fingerprint: fingerprint}
	resp.WireGuard.InterfaceAddress = wgIP + "/24"
	resp.WireGuard.PrivateKey = nodeKP.PrivateKey
	resp.WireGuard.Peer.PublicKey = cp.PublicKey
	resp.WireGuard.Peer.Endpoint = cp.Endpoint
	resp.WireGuard.Peer.AllowedIPs = cp.ControlIP + "/32"
	resp.WireGuard.Peer.PersistentKeepalive = 25
	resp.WireGuard.Peer.PresharedKey = psk
	resp.Caddy.AdminListen = wgIP + ":2019"
	resp.Caddy.AskEndpointURL = askEndpointURL
	resp.Caddy.ACMEEmail = acmeEmail

	// Trigger sidecar reload: rewrite wg0.conf with the new peer.
	if s.WriteWGConfig != nil {
		if err := s.WriteWGConfig(ctx); err != nil {
			// Don't fail the join — node is registered. Surface a hint so
			// the operator notices something went sideways with WG sync.
			resp.ManagerNote = "Node registered, but the manager-side WG sidecar didn't refresh automatically: " + err.Error() + ". Run the 'Apply WG config' button in the admin Nodes page."
		} else {
			// The peer is rendered only once an admin approves the node
			// (configfile.go filters on approved_at + is_enabled), so the
			// mesh stays down until then - say so instead of promising ~10 s.
			resp.ManagerNote = "Node registered, pending approval. Approve it in the admin Nodes page; the manager WG sidecar then picks up the peer within ~10 s. No manual step on the manager."
		}
	} else {
		// Sidecar not enabled — fall back to the manual block.
		pskLine := ""
		if psk != "" {
			pskLine = "PresharedKey = " + psk + "\n"
		}
		managerPeer := fmt.Sprintf(
			"# Node #%d (%s)\n[Peer]\nPublicKey = %s\n%sAllowedIPs = %s/32\n",
			nodeID, security.SanitizeConfigComment(nodeName), nodeKP.PublicKey, pskLine, wgIP,
		)
		resp.ManagerNote = "On the manager: append the [Peer] block below to /etc/wireguard/wg0.conf, then `sudo wg syncconf wg0 <(wg-quick strip wg0)`."
		return resp, managerPeer, nil
	}
	return resp, "", nil
}
