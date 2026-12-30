// Package wgpeer drives the customer-side WireGuard tunnel lifecycle:
// peer creation, bootstrap-token issuance, .conf assembly, and
// revocation. The control-plane mesh (operator → Caddy nodes) lives in
// internal/wireguard; this package is strictly tenant-side and writes
// to its own tables (customer_wg_peer, customer_wg_bootstrap).
package wgpeer

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/audit"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
	"github.com/host-yt/caddy-proxy-manager/internal/wireguard"
)

// wgWstunnelClientPort is the local UDP port wstunnel client listens on
// so WireGuard sends packets to localhost instead of the node directly.
const wgWstunnelClientPort = 51822

// bootstrapTTL is the install-token validity window. 1h balances
// secret exposure (long TTL = secret sitting in chat/scrollback) vs.
// real-world UX (operator opens panel, generates tunnel, gets coffee,
// then runs install — 10m was hitting expiry mid-coffee). Atomic
// 'WHERE consumed_at IS NULL' on Consume already makes tokens one-shot;
// TTL only caps the window for unused ones.
const bootstrapTTL = time.Hour

// Encryptor wraps the panel's AES-GCM cipher (returns/accepts base64
// strings) so this package stays import-cycle free.
type Encryptor interface {
	Encrypt(plain string) (string, error)
	Decrypt(cipherB64 string) (string, error)
}

// Service is the customer-WG aggregate.
type Service struct {
	DB     *sql.DB
	Logger *slog.Logger
	Enc    Encryptor
}

// Peer mirrors a row from customer_wg_peer.
type Peer struct {
	ID            int64
	ClientID      int64
	NodeID        int64
	Name          string
	Pubkey        string
	AssignedIP    string
	Status        string
	LastHandshake *time.Time
	CreatedAt     time.Time
	ActivatedAt   *time.Time
}

// PlacementCheck runs against the locked node group in the creation transaction.
// Platform admins can place peers in any group and leave it nil.
type PlacementCheck func(tx *sql.Tx, groupID int64) error

// ClientProvisioner resolves or creates a self-client in the peer transaction
// after all nodes are locked. Other callers supply ClientID directly.
type ClientProvisioner func(tx *sql.Tx) (int64, error)

// CreateInput is what the UI/API hands to Create.
type CreateInput struct {
	ClientID       int64
	ResolveClient  ClientProvisioner
	NodeID         int64
	Name           string
	CheckPlacement PlacementCheck
}

// CreateHAInput drives multi-node tunnel replication. NodeIDs lists 2+
// Caddy nodes (typically all healthy nodes in the customer's plan
// group); the resulting .conf lists each as a separate [Peer] sharing
// the same customer-side keypair, so the kernel WG module picks
// whichever node has a live handshake.
type CreateHAInput struct {
	ClientID       int64
	ResolveClient  ClientProvisioner
	NodeIDs        []int64
	Name           string
	CheckPlacement PlacementCheck
}

// Create reserves a new tunnel slot: allocates an IP, generates a
// server-side keypair (the customer can later replace pubkey via the
// bootstrap POST), writes the peer row, and returns it along with a
// one-shot bootstrap token. The token is consumed by the installer to
// download the .conf file.
func (s *Service) Create(ctx context.Context, in CreateInput) (Peer, string, error) {
	if s.DB == nil {
		return Peer{}, "", errors.New("wgpeer: no db")
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = "tunnel"
	}
	if len(name) > 64 {
		name = name[:64]
	}

	kp, err := wireguard.GenerateKeypair()
	if err != nil {
		return Peer{}, "", fmt.Errorf("keygen: %w", err)
	}
	encPriv, err := s.Enc.Encrypt(kp.PrivateKey)
	if err != nil {
		return Peer{}, "", fmt.Errorf("encrypt priv: %w", err)
	}
	encPSK, err := s.newEncPSK(ctx, []int64{in.NodeID}, "")
	if err != nil {
		return Peer{}, "", err
	}

	// Allocation, insert and token commit together: a failure must not leave a
	// pending peer holding an address.
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Peer{}, "", err
	}
	defer tx.Rollback() //nolint:errcheck
	ips, err := reserveIPs(ctx, tx, &in.ClientID, []int64{in.NodeID}, in.CheckPlacement, in.ResolveClient)
	if err != nil {
		return Peer{}, "", err
	}
	ip := ips[in.NodeID]
	res, err := tx.ExecContext(ctx,
		`INSERT INTO customer_wg_peer (client_id, node_id, name, pubkey, server_privkey_e2, psk_enc, assigned_ip, status)
		 VALUES (?, ?, ?, ?, ?, ?, ?, 'pending')`,
		in.ClientID, in.NodeID, name, kp.PublicKey, []byte(encPriv), encPSK, ip)
	if err != nil {
		return Peer{}, "", fmt.Errorf("insert peer: %w", err)
	}
	peerID, _ := res.LastInsertId()

	token, err := issueBootstrap(ctx, tx, peerID)
	if err != nil {
		return Peer{}, "", err
	}
	if err := tx.Commit(); err != nil {
		return Peer{}, "", err
	}

	return Peer{
		ID:         peerID,
		ClientID:   in.ClientID,
		NodeID:     in.NodeID,
		Name:       name,
		Pubkey:     kp.PublicKey,
		AssignedIP: ip,
		Status:     "pending",
		CreatedAt:  time.Now(),
	}, token, nil
}

// CreateHA replicates a single customer keypair across multiple nodes
// so the customer can run one wg-quick config that survives a node
// failure. All resulting customer_wg_peer rows share peer_group_id and
// pubkey/privkey; each gets its own assigned_ip from its node's pool.
// Returns the peer-group id + a bootstrap token tied to the first
// (lowest-id) peer so the installer flow stays single-shot.
func (s *Service) CreateHA(ctx context.Context, in CreateHAInput) (string, []Peer, string, error) {
	if s.DB == nil {
		return "", nil, "", errors.New("wgpeer: no db")
	}
	// Dedupe node ids - a repeated node would insert two rows + burn two
	// IPs for the same box and render a broken multi-peer config.
	seenNode := make(map[int64]bool, len(in.NodeIDs))
	nodeIDs := make([]int64, 0, len(in.NodeIDs))
	for _, nid := range in.NodeIDs {
		if !seenNode[nid] {
			seenNode[nid] = true
			nodeIDs = append(nodeIDs, nid)
		}
	}
	if len(nodeIDs) < 2 {
		return "", nil, "", errors.New("wgpeer: HA needs at least 2 distinct nodes")
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = "ha-tunnel"
	}
	if len(name) > 64 {
		name = name[:64]
	}

	// Single customer-side keypair, replicated across nodes.
	kp, err := wireguard.GenerateKeypair()
	if err != nil {
		return "", nil, "", fmt.Errorf("keygen: %w", err)
	}
	encPriv, err := s.Enc.Encrypt(kp.PrivateKey)
	if err != nil {
		return "", nil, "", fmt.Errorf("encrypt priv: %w", err)
	}

	// peer_group_id: cheap UUID-shaped marker. We don't need uniqueness
	// guarantees beyond "distinct across rows" so a 32-hex random is fine.
	var groupRaw [16]byte
	if _, err := rand.Read(groupRaw[:]); err != nil {
		return "", nil, "", err
	}
	groupID := hex.EncodeToString(groupRaw[:])

	// All-or-nothing across the group: a PSK on some nodes and not others
	// would leave the customer's single .conf half-broken.
	pskAllowed, err := s.groupSupportsPSK(ctx, nodeIDs, "")
	if err != nil {
		return "", nil, "", err
	}

	// One transaction for the whole group: a later node failing must not leave
	// earlier peers pending with their addresses consumed.
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return "", nil, "", err
	}
	defer tx.Rollback() //nolint:errcheck

	ips, err := reserveIPs(ctx, tx, &in.ClientID, nodeIDs, in.CheckPlacement, in.ResolveClient)
	if err != nil {
		return "", nil, "", err
	}
	out := make([]Peer, 0, len(nodeIDs))
	var firstPeerID int64
	for _, nid := range nodeIDs {
		ip := ips[nid]
		var encPSK any
		if pskAllowed {
			if encPSK, err = s.encryptNewPSK(); err != nil {
				return "", nil, "", err
			}
		}
		res, err := tx.ExecContext(ctx,
			`INSERT INTO customer_wg_peer (client_id, node_id, name, peer_group_id, pubkey, server_privkey_e2, psk_enc, assigned_ip, status)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending')`,
			in.ClientID, nid, name, groupID, kp.PublicKey, []byte(encPriv), encPSK, ip)
		if err != nil {
			return "", nil, "", fmt.Errorf("insert peer node %d: %w", nid, err)
		}
		peerID, _ := res.LastInsertId()
		if firstPeerID == 0 {
			firstPeerID = peerID
		}
		out = append(out, Peer{
			ID:         peerID,
			ClientID:   in.ClientID,
			NodeID:     nid,
			Name:       name,
			Pubkey:     kp.PublicKey,
			AssignedIP: ip,
			Status:     "pending",
			CreatedAt:  time.Now(),
		})
	}

	token, err := issueBootstrap(ctx, tx, firstPeerID)
	if err != nil {
		return "", nil, "", err
	}
	if err := tx.Commit(); err != nil {
		return "", nil, "", err
	}
	return groupID, out, token, nil
}

// Revoke marks the peer revoked. Node-agent reconciler picks it up on
// next pull and removes from wg-tun0.
func (s *Service) Revoke(ctx context.Context, peerID int64) error {
	_, err := s.DB.ExecContext(ctx,
		`UPDATE customer_wg_peer SET status='revoked', revoked_at=NOW() WHERE id=? AND status<>'revoked'`,
		peerID)
	return err
}

// RotateKey generates a fresh server-side keypair + bootstrap token so
// the customer can re-install with new credentials. Old key stays valid
// until the new .conf is downloaded and applied; reconciler swaps the
// peer block atomically on next pull.
//
// HA groups rotate as one unit. CreateHA gives every row in a
// peer_group_id the SAME customer keypair (one .conf, one [Interface]
// PrivateKey, many [Peer] blocks), so rotating a single row left the
// sibling nodes authorising the old pubkey: the customer's new .conf
// only worked against the one rotated node and every failover path was
// silently dead until the next full re-provision.
func (s *Service) RotateKey(ctx context.Context, peerID int64) (string, error) {
	var (
		nodeID int64
		group  sql.NullString
	)
	if err := s.DB.QueryRowContext(ctx,
		`SELECT node_id, peer_group_id FROM customer_wg_peer WHERE id=?`, peerID).
		Scan(&nodeID, &group); err != nil {
		return "", err
	}
	kp, err := wireguard.GenerateKeypair()
	if err != nil {
		return "", err
	}
	encPriv, err := s.Enc.Encrypt(kp.PrivateKey)
	if err != nil {
		return "", err
	}
	// Rotation is also the moment a classic peer picks up a PSK: the customer
	// has to re-import the .conf anyway, so nothing breaks retroactively.
	nodeIDs := s.groupNodeIDs(ctx, nodeID, group.String)
	withPSK, err := s.groupSupportsPSK(ctx, nodeIDs, group.String)
	if err != nil {
		if !errors.Is(err, ErrPSKUnsupported) {
			return "", err
		}
		// Rotating the key matters more than keeping the PSK: refusing here
		// turns a security control into one that never runs again. Drop to a
		// classic peer (psk_enc goes NULL below, so the node's pull and the
		// rendered .conf agree) and make the degradation findable.
		withPSK = false
		if s.Logger != nil {
			s.Logger.Warn("wg key rotated without a preshared key", "peer_id", peerID, "node_id", nodeID, "err", err)
		}
		audit.Write(ctx, s.DB, s.Logger, nil, audit.Entry{
			ActorType: audit.ActorSystem,
			Action:    "wg_peer.psk_dropped",
			Entity:    "wg_peer",
			EntityID:  strconv.FormatInt(peerID, 10),
			Meta: map[string]any{
				"node_id":       nodeID,
				"peer_group_id": group.String,
				"reason":        err.Error(),
			},
		})
	}

	// One transaction for the whole group: a group left half-rotated is the
	// exact failure mode this fixes, so it must not be reachable via a
	// mid-loop error either.
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback() //nolint:errcheck

	ids, err := rotationTargets(ctx, tx, peerID, group.String)
	if err != nil {
		return "", err
	}
	for _, id := range ids {
		// Shared keypair, per-row PSK: CreateHA stores a distinct PSK per
		// row (each node gets its own), all present or all NULL.
		var encPSK any
		if withPSK {
			if encPSK, err = s.encryptNewPSK(); err != nil {
				return "", err
			}
		}
		// Stamp both timestamp columns so key-age UX and alerts treat manual
		// rotation the same as job-driven rotation.
		// status<>'revoked': a peer revoked after the caller picked it (the
		// rotation job works from a snapshot) must stay revoked, not come
		// back as 'pending' with a fresh install token.
		res, err := tx.ExecContext(ctx,
			`UPDATE customer_wg_peer
			    SET pubkey=?, server_privkey_e2=?, psk_enc=?, status='pending',
			        last_rotated_at=NOW(), last_key_rotation_at=NOW(),
			        rotation_alert_sent_at=NULL
			  WHERE id=? AND status<>'revoked'`,
			kp.PublicKey, []byte(encPriv), encPSK, id)
		if err != nil {
			return "", err
		}
		if id == peerID {
			if n, err := res.RowsAffected(); err != nil {
				return "", err
			} else if n == 0 {
				return "", ErrPeerRevoked
			}
		}
		// A bootstrap token names a peer, not a key generation: an unused
		// one issued before this rotation would hand out the NEW keys.
		// Consumed rows stay - they carry no secrets and the install script
		// still reads transport metadata through them.
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM customer_wg_bootstrap WHERE peer_id=? AND consumed_at IS NULL`, id); err != nil {
			return "", err
		}
	}
	// Issued in the same transaction: a failure here must also keep the
	// old keys and the old install link, not leave the peer with neither.
	token, err := issueBootstrap(ctx, tx, peerID)
	if err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return token, nil
}

// rotationTargets lists the peer rows one rotation must cover: the peer
// itself plus every live HA sibling, locked so a concurrent rotation of
// another member of the same group cannot interleave. Revoked siblings are
// left alone - their keys are meant to be dead.
func rotationTargets(ctx context.Context, tx *sql.Tx, peerID int64, groupID string) ([]int64, error) {
	if groupID == "" {
		return []int64{peerID}, nil
	}
	rows, err := tx.QueryContext(ctx,
		`SELECT id FROM customer_wg_peer WHERE peer_group_id=? AND status<>'revoked' ORDER BY id`+store.ForUpdate(),
		groupID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := []int64{peerID}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		if id != peerID {
			ids = append(ids, id)
		}
	}
	return ids, rows.Err()
}

// ErrPSKUnsupported is returned when a peer group already carries preshared
// keys but one of its nodes runs a node-agent too old to apply them. Emitting
// a PresharedKey line there would make `wg syncconf` reject the whole config.
var ErrPSKUnsupported = errors.New("wgpeer: node-agent on this node does not support preshared keys - upgrade node-agent first")

// groupSupportsPSK reports whether every node in nodeIDs has reported
// psk_supported. When the group already has PSK-bearing peers it returns
// ErrPSKUnsupported (wrapped, naming the laggards) so the caller can choose
// between refusing and degrading; otherwise it logs the silent downgrade.
func (s *Service) groupSupportsPSK(ctx context.Context, nodeIDs []int64, groupID string) (bool, error) {
	if len(nodeIDs) == 0 {
		return false, nil
	}
	q := `SELECT id FROM caddy_nodes WHERE agent_psk=1 AND id IN (?` +
		strings.Repeat(",?", len(nodeIDs)-1) + `)`
	args := make([]any, len(nodeIDs))
	for i, id := range nodeIDs {
		args[i] = id
	}
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return false, err
	}
	supported := make(map[int64]bool, len(nodeIDs))
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			supported[id] = true
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return false, err
	}
	var missing []int64
	for _, id := range nodeIDs {
		if !supported[id] {
			missing = append(missing, id)
		}
	}
	if len(missing) == 0 {
		return true, nil
	}
	if groupID != "" {
		var withPSK int
		if err := s.DB.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM customer_wg_peer WHERE peer_group_id=? AND psk_enc IS NOT NULL`,
			groupID).Scan(&withPSK); err != nil {
			return false, err
		}
		if withPSK > 0 {
			return false, fmt.Errorf("%w (nodes %v)", ErrPSKUnsupported, missing)
		}
	}
	// Name the laggards: otherwise "why is this peer classical?" is
	// unanswerable without hand-querying agent_psk.
	if s.Logger != nil {
		s.Logger.Warn("wg peer provisioned without a preshared key: node-agent does not report psk support",
			"nodes", missing, "peer_group_id", groupID)
	}
	return false, nil
}

// groupNodeIDs lists the nodes a peer's config spans: its own node plus every
// HA sibling. Best-effort - on a query error we fall back to the single node,
// which can only make the PSK gate stricter.
func (s *Service) groupNodeIDs(ctx context.Context, nodeID int64, groupID string) []int64 {
	if groupID == "" {
		return []int64{nodeID}
	}
	rows, err := s.DB.QueryContext(ctx,
		`SELECT DISTINCT node_id FROM customer_wg_peer WHERE peer_group_id=? AND status<>'revoked'`,
		groupID)
	if err != nil {
		return []int64{nodeID}
	}
	defer rows.Close()
	seen := map[int64]bool{nodeID: true}
	out := []int64{nodeID}
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

// newEncPSK returns the encrypted PSK to store for a peer, or nil (SQL NULL)
// when the group cannot take one yet.
func (s *Service) newEncPSK(ctx context.Context, nodeIDs []int64, groupID string) (any, error) {
	ok, err := s.groupSupportsPSK(ctx, nodeIDs, groupID)
	if err != nil || !ok {
		return nil, err
	}
	return s.encryptNewPSK()
}

func (s *Service) encryptNewPSK() (any, error) {
	psk, err := wireguard.GeneratePresharedKey()
	if err != nil {
		return nil, fmt.Errorf("psk gen: %w", err)
	}
	enc, err := s.Enc.Encrypt(psk)
	if err != nil {
		return nil, fmt.Errorf("encrypt psk: %w", err)
	}
	return []byte(enc), nil
}

// ConsumeBootstrap looks up a bootstrap token, marks it consumed, and
// returns the peer + decrypted private key so the handler can render a
// .conf file. Returns ErrTokenInvalid if missing/expired/consumed.
var ErrTokenInvalid = errors.New("wgpeer: bootstrap token invalid or expired")

// ErrPeerRevoked is returned by RotateKey for a revoked peer: rotation must
// never bring one back.
var ErrPeerRevoked = errors.New("wgpeer: peer is revoked")

type BootstrapResult struct {
	Peer             Peer
	ServerPrivkey    string // base64 (one-shot; caller MUST NOT persist)
	NodeEndpoint     string // host:port (primary node)
	NodeTunnelPubkey string
	NodeTunnelSubnet string // for AllowedIPs gateway
	// HAPeers (when non-empty) describes additional nodes in the same
	// peer_group_id. RenderConfig emits one [Peer] per entry so wg-quick
	// has multi-node failover built in.
	HAPeers         []HAPeerInfo
	TunnelTransport string // "udp"|"wss"|"auto"
	WstunnelPort    int    // 0 = not configured
	NodeHostname    string // hostname part of tunnel_endpoint, for WSS URL
	PresharedKey    string // "" = classic peer (no PSK provisioned)
}

type HAPeerInfo struct {
	AssignedIP   string
	Endpoint     string
	TunnelPubkey string
	TunnelSubnet string
	PresharedKey string // per-peer; "" = classic
}

const (
	bootstrapPeerSQL = `SELECT client_id, node_id, name, pubkey, server_privkey_e2, assigned_ip, status, peer_group_id, psk_enc
		 FROM customer_wg_peer WHERE id=?`
	bootstrapPeerLockSQL = bootstrapPeerSQL + ` FOR UPDATE`

	bootstrapNodeSQL     = `SELECT tunnel_endpoint, tunnel_pubkey, tunnel_subnet, tunnel_listen_port, tunnel_transport, tunnel_wstunnel_port, tunnel_enabled FROM caddy_nodes WHERE id=?`
	bootstrapNodeLockSQL = bootstrapNodeSQL + ` FOR UPDATE`
)

func (s *Service) ConsumeBootstrap(ctx context.Context, token string) (BootstrapResult, error) {
	token = strings.TrimSpace(token)
	if len(token) != 192 {
		return BootstrapResult{}, ErrTokenInvalid
	}

	// The token row stays locked while the config is built and is marked
	// consumed last: any failure rolls back and leaves the token usable.
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return BootstrapResult{}, err
	}
	defer tx.Rollback() //nolint:errcheck
	var peerID int64
	err = tx.QueryRowContext(ctx,
		`SELECT peer_id FROM customer_wg_bootstrap
		 WHERE token = ? AND consumed_at IS NULL AND expires_at > NOW()`+store.ForUpdate(),
		token).Scan(&peerID)
	if errors.Is(err, sql.ErrNoRows) {
		return BootstrapResult{}, ErrTokenInvalid
	}
	if err != nil {
		return BootstrapResult{}, err
	}

	var (
		clientID   int64
		nodeID     int64
		name       string
		pubkey     string
		encPriv    []byte
		assignedIP string
		status     string
		peerGroup  sql.NullString
		encPSK     sql.NullString
	)
	// Locked so a concurrent revoke cannot land between the status check
	// below and activation. SQLite has no FOR UPDATE (writers serialise).
	peerQuery := bootstrapPeerSQL
	if store.ForUpdate() != "" {
		peerQuery = bootstrapPeerLockSQL
	}
	if err := tx.QueryRowContext(ctx, peerQuery,
		peerID).Scan(&clientID, &nodeID, &name, &pubkey, &encPriv, &assignedIP, &status, &peerGroup, &encPSK); err != nil {
		return BootstrapResult{}, err
	}
	if status == "revoked" {
		return BootstrapResult{}, ErrTokenInvalid
	}

	priv, err := s.Enc.Decrypt(string(encPriv))
	if err != nil {
		return BootstrapResult{}, fmt.Errorf("decrypt priv: %w", err)
	}
	// A PSK that won't decrypt is fatal here: shipping the customer a .conf
	// silently missing the line the node expects would kill the tunnel.
	psk, err := s.decryptPSK(encPSK)
	if err != nil {
		return BootstrapResult{}, err
	}

	var (
		endpoint, tunPub, subnet sql.NullString
		listenPort               sql.NullInt64
		transport                sql.NullString
		wstunnelPort             sql.NullInt64
		tunnelEnabled            bool
	)
	nodeQuery := bootstrapNodeSQL
	if store.ForUpdate() != "" {
		nodeQuery = bootstrapNodeLockSQL
	}
	if err := tx.QueryRowContext(ctx, nodeQuery,
		nodeID).Scan(&endpoint, &tunPub, &subnet, &listenPort, &transport, &wstunnelPort, &tunnelEnabled); err != nil {
		return BootstrapResult{}, err
	}
	// A disabled node tunnel releases no credentials. The rollback leaves the
	// token unused, so it works again if the tunnel is re-enabled.
	if !tunnelEnabled {
		return BootstrapResult{}, ErrTokenInvalid
	}
	if !endpoint.Valid || !tunPub.Valid || !subnet.Valid {
		return BootstrapResult{}, errors.New("wgpeer: node tunnel not configured")
	}
	endpoint.String, err = NormalizeEndpoint(endpoint.String, listenPort.Int64)
	if err != nil {
		return BootstrapResult{}, fmt.Errorf("node %d: %w", nodeID, err)
	}
	nodeHostname, _, _ := net.SplitHostPort(endpoint.String)
	tunnelTransport := transport.String
	if tunnelTransport == "" {
		tunnelTransport = "udp"
	}

	// Flip peer to active (idempotent — re-consume after race would noop).
	if _, err := tx.ExecContext(ctx,
		`UPDATE customer_wg_peer SET status='active', activated_at=COALESCE(activated_at, NOW()) WHERE id=? AND status<>'revoked'`,
		peerID); err != nil {
		return BootstrapResult{}, err
	}

	// If this peer is part of an HA group, surface every sibling so
	// RenderConfig can emit multi-[Peer] failover.
	var haPeers []HAPeerInfo
	if peerGroup.Valid && peerGroup.String != "" {
		rows, err := tx.QueryContext(ctx,
			`SELECT p.assigned_ip, n.tunnel_endpoint, n.tunnel_pubkey, n.tunnel_subnet, n.tunnel_listen_port, p.psk_enc
			   FROM customer_wg_peer p JOIN caddy_nodes n ON n.id = p.node_id
			  WHERE p.peer_group_id = ? AND p.id <> ? AND p.status <> 'revoked' AND n.tunnel_enabled = 1`,
			peerGroup.String, peerID)
		// The token survives a failure now, so an incomplete failover set
		// fails the download instead of shipping a degraded .conf.
		if err != nil {
			return BootstrapResult{}, fmt.Errorf("ha peers: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var (
				hp     HAPeerInfo
				port   sql.NullInt64
				sibPSK sql.NullString
			)
			if err := rows.Scan(&hp.AssignedIP, &hp.Endpoint, &hp.TunnelPubkey, &hp.TunnelSubnet, &port, &sibPSK); err != nil {
				return BootstrapResult{}, fmt.Errorf("ha peer scan: %w", err)
			}
			sib, derr := s.decryptPSK(sibPSK)
			if derr != nil {
				return BootstrapResult{}, derr
			}
			hp.PresharedKey = sib
			hp.Endpoint, err = NormalizeEndpoint(hp.Endpoint, port.Int64)
			if err != nil {
				return BootstrapResult{}, fmt.Errorf("ha peer: %w", err)
			}
			haPeers = append(haPeers, hp)
		}
		if err := rows.Err(); err != nil {
			return BootstrapResult{}, fmt.Errorf("ha peers: %w", err)
		}
		// Bonus: flip ALL peers in the group to active on first consume
		// (they're equivalent from the customer's perspective).
		if _, err := tx.ExecContext(ctx,
			`UPDATE customer_wg_peer SET status='active', activated_at=COALESCE(activated_at, NOW())
			 WHERE peer_group_id=? AND status<>'revoked'`, peerGroup.String); err != nil {
			return BootstrapResult{}, err
		}
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE customer_wg_bootstrap SET consumed_at = NOW() WHERE token = ?`, token); err != nil {
		return BootstrapResult{}, err
	}
	if err := tx.Commit(); err != nil {
		return BootstrapResult{}, err
	}

	return BootstrapResult{
		HAPeers: haPeers,
		Peer: Peer{
			ID:         peerID,
			ClientID:   clientID,
			NodeID:     nodeID,
			Name:       name,
			Pubkey:     pubkey,
			AssignedIP: assignedIP,
			Status:     "active",
		},
		ServerPrivkey:    priv,
		NodeEndpoint:     endpoint.String,
		NodeTunnelPubkey: tunPub.String,
		NodeTunnelSubnet: subnet.String,
		TunnelTransport:  tunnelTransport,
		WstunnelPort:     int(wstunnelPort.Int64),
		NodeHostname:     nodeHostname,
		PresharedKey:     psk,
	}, nil
}

// decryptPSK unwraps a stored psk_enc value. NULL/empty means a classic peer.
func (s *Service) decryptPSK(enc sql.NullString) (string, error) {
	if !enc.Valid || enc.String == "" {
		return "", nil
	}
	psk, err := s.Enc.Decrypt(enc.String)
	if err != nil {
		return "", fmt.Errorf("decrypt psk: %w", err)
	}
	if !wireguard.ValidPresharedKey(psk) {
		return "", errors.New("wgpeer: stored preshared key is malformed")
	}
	return psk, nil
}

// PeersForNode returns the active+pending peers for one Caddy node, in
// the shape the node-agent needs to drive `wg set wg-tun0 peer ...`.
type NodePeerSnapshot struct {
	Pubkey       string
	AssignedIP   string // already includes /32 suffix when used in AllowedIPs
	Status       string
	PresharedKey string // "" unless the peer has a PSK and this node can apply it
	HasPSK       bool   // the peer has a PSK, whether or not it is included
}

// PeersForNode returns the peer set a node-agent should apply. withPSK is the
// capability the agent declared on the request being answered, not the stored
// caddy_nodes.agent_psk: a stats report from an older agent can flip that
// column at any moment, and a snapshot whose keys came from the column while
// its "authoritative" claim came from the request would tell the agent to
// clear every live key. One caller-supplied decision drives both.
// An agent that doesn't understand PresharedKey must never see one, because a
// single unknown line makes `wg syncconf` drop every peer on the node.
// A disabled node tunnel yields an empty set: the agent applies it with
// `wg syncconf` and drops every live peer, while the rows stay for re-enable.
func (s *Service) PeersForNode(ctx context.Context, nodeID int64, withPSK bool) ([]NodePeerSnapshot, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT p.pubkey, p.assigned_ip, p.status, p.psk_enc
		   FROM customer_wg_peer p
		   JOIN caddy_nodes n ON n.id = p.node_id
		  WHERE p.node_id=? AND n.tunnel_enabled = 1 AND p.pubkey IS NOT NULL`, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []NodePeerSnapshot
	for rows.Next() {
		var (
			p      NodePeerSnapshot
			encPSK sql.NullString
		)
		if err := rows.Scan(&p.Pubkey, &p.AssignedIP, &p.Status, &encPSK); err != nil {
			return nil, err
		}
		p.HasPSK = encPSK.Valid
		if withPSK {
			psk, derr := s.decryptPSK(encPSK)
			if derr != nil {
				// Serving this peer without its PSK would fail the handshake
				// anyway, with no signal. Drop it and say why.
				s.Logger.Warn("wg peer psk unusable, skipping peer",
					"node_id", nodeID, "pubkey", p.Pubkey, "err", derr)
				continue
			}
			p.PresharedKey = psk
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ------------------------------------------------------------------
// internals

// ReissueBootstrap creates a fresh single-shot bootstrap token for an
// existing peer without rotating its keys. Lets ops re-download the
// .conf (e.g. after changes to RenderConfig defaults like MTU/MSS)
// without breaking sibling HA peers or invalidating the keypair.
func (s *Service) ReissueBootstrap(ctx context.Context, peerID int64) (string, error) {
	return issueBootstrap(ctx, s.DB, peerID)
}

// execer is *sql.DB or *sql.Tx, so a token can be issued inside a create.
type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func issueBootstrap(ctx context.Context, db execer, peerID int64) (string, error) {
	// 96 bytes → 192 hex chars. Cryptographically 256-bit (64 hex) is
	// already infeasible to brute-force; longer is operator preference.
	// Schema mig 23 widened token column to VARCHAR(192).
	var raw [96]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	token := hex.EncodeToString(raw[:])
	// Use DB-side timestamp arithmetic (NOW() + INTERVAL N SECOND) so the
	// stored expires_at and the ConsumeBootstrap 'expires_at > NOW()' check
	// share the SAME clock and timezone. Mixing Go time.Now() (panel TZ)
	// with MariaDB NOW() (server TZ) caused tokens to look already-expired
	// the moment they were issued when the two containers had different TZ.
	ttlSeconds := int(bootstrapTTL / time.Second)
	_, err := db.ExecContext(ctx,
		`INSERT INTO customer_wg_bootstrap (token, peer_id, expires_at)
		 VALUES (?, ?, `+store.DateAddParam("SECOND")+`)`,
		token, peerID, ttlSeconds)
	return token, err
}

const (
	TunnelLimitSetting = "wireguard.max_tunnels_per_client_per_node"
	DefaultTunnelLimit = 256
)

var (
	ErrTunnelLimit     = errors.New("tunnel limit reached for this client on this node")
	ErrNodeUnavailable = errors.New("node not available")
)

// TunnelLimit keeps an absent or malformed setting distinct from explicit zero.
func TunnelLimit(raw string) int {
	n, err := strconv.ParseUint(strings.TrimSpace(raw), 10, 31)
	if err != nil {
		return DefaultTunnelLimit
	}
	return int(n)
}

// Lock every node in ID order before the first consistent read. InnoDB's
// repeatable-read snapshot must include any creator we waited for, even on
// the last HA node. Keep the requested order for the primary peer.
func reserveIPs(ctx context.Context, tx *sql.Tx, clientID *int64, nodeIDs []int64, check PlacementCheck, provision ClientProvisioner) (map[int64]string, error) {
	ids := slices.Clone(nodeIDs)
	slices.Sort(ids)
	type pool struct {
		groupID int64
		subnet  string
		next    int
	}
	pools := make([]pool, len(ids))
	for i, id := range ids {
		err := tx.QueryRowContext(ctx,
			`SELECT node_group_id, tunnel_subnet, tunnel_next_octet FROM caddy_nodes
			 WHERE id=? AND tunnel_enabled=1 AND tunnel_subnet IS NOT NULL`+store.ForUpdate(), id).
			Scan(&pools[i].groupID, &pools[i].subnet, &pools[i].next)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNodeUnavailable
		}
		if err != nil {
			return nil, err
		}
	}

	if check != nil {
		for _, p := range pools {
			if err := check(tx, p.groupID); err != nil {
				return nil, err
			}
		}
	}

	// Provision once for the whole group, before checking per-client limits.
	if provision != nil {
		id, err := provision(tx)
		if err != nil {
			return nil, fmt.Errorf("self-client setup failed: %w", err)
		}
		*clientID = id
	}

	var raw string
	err := tx.QueryRowContext(ctx, "SELECT value FROM settings WHERE `key` = ?", TunnelLimitSetting).Scan(&raw)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	limit := TunnelLimit(raw)
	ips := make(map[int64]string, len(ids))
	for i, id := range ids {
		if limit > 0 {
			// Revoked rows still reserve an address under uq_node_ip.
			var count int
			if err := tx.QueryRowContext(ctx,
				`SELECT COUNT(*) FROM customer_wg_peer WHERE node_id=? AND client_id=?`,
				id, *clientID).Scan(&count); err != nil {
				return nil, err
			}
			if count >= limit {
				return nil, ErrTunnelLimit
			}
		}
		ip, err := allocateIP(ctx, tx, id, pools[i].subnet, pools[i].next)
		if err != nil {
			return nil, fmt.Errorf("node %d: %w", id, err)
		}
		ips[id] = ip
	}
	return ips, nil
}

// Include addresses still referenced by a node's last loaded config in both
// the indexed probe and the full occupancy scan.
const heldTunnelIPs = `SELECT h.assigned_ip FROM customer_wg_ip_hold h
	JOIN node_push_pending p ON p.node_id=h.node_id
	WHERE h.node_id=? AND h.release_seq > p.pushed_seq`

// Start at the locked counter and wrap once to reuse hard-deleted slots.
func allocateIP(ctx context.Context, tx *sql.Tx, nodeID int64, subnet string, next int) (string, error) {
	_, ipnet, err := net.ParseCIDR(subnet)
	if err != nil {
		return "", fmt.Errorf("subnet %q: %w", subnet, err)
	}
	ones, bits := ipnet.Mask.Size()
	broadcast := (1 << (bits - ones)) - 1
	if bits != 32 || broadcast <= 2 {
		return "", errors.New("wgpeer: tunnel subnet exhausted")
	}
	if next < 2 || next >= broadcast {
		next = 2
	}
	var used map[string]bool
	for i := 0; i < broadcast-2; i++ {
		offset := 2 + (next-2+i)%(broadcast-2)
		candidate := offsetIP(ipnet, offset).To4()
		if candidate[3] == 0 || candidate[3] == 1 || candidate[3] == 255 {
			continue
		}
		ip := candidate.String()
		if used == nil {
			// Keep the common case an indexed lookup. On collision fetch
			// occupancy once, even for long runs after a counter reset.
			var taken int
			if err := tx.QueryRowContext(ctx,
				`SELECT EXISTS(SELECT 1 FROM customer_wg_peer WHERE node_id=? AND assigned_ip=?)
				 OR EXISTS(`+heldTunnelIPs+` AND h.assigned_ip=?)`,
				nodeID, ip, nodeID, ip).Scan(&taken); err != nil {
				return "", err
			}
			if taken != 0 {
				rows, err := tx.QueryContext(ctx,
					`SELECT assigned_ip FROM customer_wg_peer WHERE node_id=? UNION ALL `+heldTunnelIPs, nodeID, nodeID)
				if err != nil {
					return "", err
				}
				defer rows.Close()
				used = make(map[string]bool)
				for rows.Next() {
					var addr string
					if err := rows.Scan(&addr); err != nil {
						return "", err
					}
					used[addr] = true
				}
				if err := rows.Err(); err != nil {
					return "", err
				}
			}
		}
		if used[ip] {
			continue
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE caddy_nodes SET tunnel_next_octet=? WHERE id=?`, offset+1, nodeID); err != nil {
			return "", err
		}
		return ip, nil
	}
	return "", errors.New("wgpeer: tunnel subnet exhausted")
}

// offsetIP returns ipnet base + offset, or nil if outside the network.
func offsetIP(ipnet *net.IPNet, offset int) net.IP {
	base := ipnet.IP.To4()
	if base == nil {
		return nil
	}
	v := uint32(base[0])<<24 | uint32(base[1])<<16 | uint32(base[2])<<8 | uint32(base[3])
	v += uint32(offset)
	ip := net.IPv4(byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
	if !ipnet.Contains(ip) {
		return nil
	}
	return ip
}

// RenderConfig builds the customer-side .conf body from a bootstrap
// result. Caller serves it as text/plain. For HA groups, emits one
// [Peer] block per node so wg-quick picks whichever node is reachable.
func RenderConfig(r BootstrapResult) string {
	var b strings.Builder
	b.WriteString("[Interface]\n")
	b.WriteString("PrivateKey = ")
	b.WriteString(r.ServerPrivkey)
	b.WriteString("\n")
	b.WriteString("Address = ")
	// HA: bind ALL assigned IPs so kernel routing picks the right one
	// per outbound peer match. Dedupe: HA nodes sharing a tunnel subnet can
	// allocate the same IP; a repeated Address makes wg-quick fail with
	// "Address already assigned" (GH issue #5).
	seenAddr := map[string]bool{r.Peer.AssignedIP: true}
	b.WriteString(r.Peer.AssignedIP)
	b.WriteString("/32")
	for _, hp := range r.HAPeers {
		if seenAddr[hp.AssignedIP] {
			continue
		}
		seenAddr[hp.AssignedIP] = true
		b.WriteString(", ")
		b.WriteString(hp.AssignedIP)
		b.WriteString("/32")
	}
	b.WriteString("\n")
	// MTU 1420 avoids PMTU blackhole over WG/IPv4 (60B WG overhead).
	b.WriteString("MTU = 1420\n")
	// MSS clamp BOTH directions; one-way was asymmetric and replies still fragmented.
	b.WriteString("PostUp = iptables -t mangle -A FORWARD -o %i -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu || true\n")
	b.WriteString("PostUp = iptables -t mangle -A FORWARD -i %i -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu || true\n")
	b.WriteString("PostDown = iptables -t mangle -D FORWARD -o %i -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu || true\n")
	b.WriteString("PostDown = iptables -t mangle -D FORWARD -i %i -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu || true\n\n")

	// Skip fully-duplicate [Peer] blocks (same key + endpoint) - wg-quick
	// tolerates them but cryptokey routing gets confusing; defensive only.
	seenPeer := map[string]bool{}
	writePeer := func(pub, endpoint, subnet, psk string) {
		if k := pub + "|" + endpoint; seenPeer[k] {
			return
		} else {
			seenPeer[k] = true
		}
		b.WriteString("[Peer]\n")
		b.WriteString("PublicKey = ")
		b.WriteString(pub)
		b.WriteString("\n")
		if psk != "" {
			b.WriteString("PresharedKey = ")
			b.WriteString(psk)
			b.WriteString("\n")
		}
		b.WriteString("Endpoint = ")
		b.WriteString(endpoint)
		b.WriteString("\n")
		// Customer-side AllowedIPs: only the gateway (.1 of this node's
		// tunnel subnet). Customer can't route to other tenants by design.
		gw := gatewayIP(subnet)
		b.WriteString("AllowedIPs = ")
		b.WriteString(gw)
		b.WriteString("/32\n")
		b.WriteString("PersistentKeepalive = 25\n\n")
	}
	// WSS mode: WireGuard talks to the local wstunnel client UDP port instead
	// of the node directly; wstunnel wraps traffic in WebSocket over TLS.
	primaryEndpoint := r.NodeEndpoint
	if r.TunnelTransport == "wss" {
		primaryEndpoint = fmt.Sprintf("127.0.0.1:%d", wgWstunnelClientPort)
	}
	writePeer(r.NodeTunnelPubkey, primaryEndpoint, r.NodeTunnelSubnet, r.PresharedKey)
	for _, hp := range r.HAPeers {
		writePeer(hp.TunnelPubkey, hp.Endpoint, hp.TunnelSubnet, hp.PresharedKey)
	}
	return b.String()
}

// NormalizeEndpoint repairs legacy host-only values before validating the config line.
func NormalizeEndpoint(endpoint string, port int64) (string, error) {
	endpoint = ensureEndpointPort(endpoint, port)
	if err := wireguard.ValidateCustomerEndpoint(endpoint); err != nil {
		return "", err
	}
	return endpoint, nil
}

// ensureEndpointPort appends ":<port>" to endpoint if missing. wg-quick
// refuses bare hostnames with 'Unable to find port of endpoint'. Older
// node rows were saved without the port; this repairs them at read.
// Bare IPv6 literals MUST be bracketed ([v6]:port) - the old contains(":")
// heuristic mistook every IPv6 colon for a port separator.
func ensureEndpointPort(endpoint string, port int64) string {
	if endpoint == "" {
		return endpoint
	}
	if port <= 0 {
		port = 51820
	}
	portStr := strconv.FormatInt(port, 10)
	// Already host:port or [v6]:port - SplitHostPort accepts both.
	if _, _, err := net.SplitHostPort(endpoint); err == nil {
		return endpoint
	}
	// No port. A bare IPv6 literal needs brackets before the appended port.
	if ip := net.ParseIP(endpoint); ip != nil && strings.Contains(endpoint, ":") {
		return "[" + endpoint + "]:" + portStr
	}
	// Already-bracketed IPv6 without a port, e.g. "[2001:db8::1]".
	if strings.HasPrefix(endpoint, "[") && strings.HasSuffix(endpoint, "]") {
		return endpoint + ":" + portStr
	}
	// Bare IPv4 or hostname.
	return endpoint + ":" + portStr
}

func gatewayIP(subnet string) string {
	_, ipnet, err := net.ParseCIDR(subnet)
	if err != nil {
		return "0.0.0.0"
	}
	return offsetIP(ipnet, 1).String()
}
