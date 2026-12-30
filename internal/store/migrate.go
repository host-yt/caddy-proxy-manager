// Package store: programmatic migration runner using goose + embedded SQL.
package store

import (
	"bytes"
	"context"
	"database/sql"
	"embed"
	"fmt"
	"io/fs"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pressly/goose/v3"
)

// MigrationsFS receives the embedded migrations FS from the caller
// (main.go) to avoid cyclic embed paths.
type MigrationsFS = embed.FS

// sqliteFS wraps an fs.FS and transforms .sql files for SQLite compatibility.
// Every migration is planned up front, in version order, because resolving the
// guards SQLite can't express needs the schema built by the earlier ones
// (see schemaTracker). Doing it here rather than per Open also keeps the result
// stable no matter how often, or in what order, goose reads a file.
type sqliteFS struct {
	base fs.FS
	once sync.Once
	plan map[string]string
	err  error
}

func (s *sqliteFS) build() {
	names, err := fs.Glob(s.base, "*.sql")
	if err != nil {
		s.err = fmt.Errorf("sqlite plan: glob: %w", err)
		return
	}
	sort.Strings(names)
	tracker := newSchemaTracker()
	s.plan = make(map[string]string, len(names))
	for _, n := range names {
		b, err := fs.ReadFile(s.base, n)
		if err != nil {
			s.err = fmt.Errorf("sqlite plan: read %s: %w", n, err)
			return
		}
		sqlText := TransformForSQLite(string(b))
		if n == "00189_telemetry_ownership.sql" {
			sqlText = strings.Replace(sqlText, "-- +goose Down", sqliteServiceIDs+"\n-- +goose Down", 1)
		}
		if n == "00190_telemetry_matchers.sql" {
			// Pre-AUTOINCREMENT deletes can outlive every audit record. Start
			// allocations at 2^48, still exactly representable by JSON clients.
			const reserve = "UPDATE sqlite_sequence SET seq=MAX(COALESCE(seq,0),281474976710655) WHERE name='services';\n"
			sqlText = strings.Replace(sqlText, "-- +goose Down", reserve+"-- +goose Down", 1)
		}
		s.plan[n] = tracker.apply(sqlText)
	}
}

// SQLite needs a table rebuild to preserve the service ID high-water mark.
// The migration bracket keeps dependent routes intact during the swap.
const sqliteServiceIDs = `
CREATE TABLE services_next (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    client_id BIGINT NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    name VARCHAR(128) NOT NULL,
    backend_ip VARCHAR(45) NOT NULL,
    allowed_port_start INT NOT NULL,
    allowed_port_end INT NOT NULL,
    plan_id BIGINT NOT NULL REFERENCES plans(id),
    node_group_id BIGINT NOT NULL REFERENCES node_groups(id),
    status TEXT NOT NULL DEFAULT 'active',
    external_reference VARCHAR(128),
    notes TEXT,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
INSERT INTO services_next SELECT * FROM services;
DROP TABLE services;
ALTER TABLE services_next RENAME TO services;
CREATE INDEX idx_svc_client ON services(client_id);
CREATE INDEX idx_svc_ext ON services(external_reference);
INSERT INTO sqlite_sequence (name, seq) SELECT 'services', 0
 WHERE NOT EXISTS (SELECT 1 FROM sqlite_sequence WHERE name='services');
UPDATE sqlite_sequence SET seq = MAX(seq, COALESCE(
    (SELECT MAX(CAST(entity_id AS INTEGER)) FROM audit_log WHERE entity='service'), 0))
WHERE name='services';
`

func (s *sqliteFS) Open(name string) (fs.File, error) {
	s.once.Do(s.build)
	if s.err != nil {
		return nil, s.err
	}
	if sqlText, ok := s.plan[name]; ok {
		return &memFile{name: name, r: bytes.NewReader([]byte(sqlText))}, nil
	}
	return s.base.Open(name)
}

// memFile is an in-memory fs.File for transformed content.
type memFile struct {
	name string
	r    *bytes.Reader
}

func (m *memFile) Read(b []byte) (int, error) { return m.r.Read(b) }
func (m *memFile) Close() error               { return nil }
func (m *memFile) Stat() (fs.FileInfo, error) {
	return &memFileInfo{name: m.name, size: m.r.Size()}, nil
}

type memFileInfo struct {
	name string
	size int64
}

func (i *memFileInfo) Name() string       { return i.name }
func (i *memFileInfo) Size() int64        { return i.size }
func (i *memFileInfo) Mode() fs.FileMode  { return 0o444 }
func (i *memFileInfo) ModTime() time.Time { return time.Time{} }
func (i *memFileInfo) IsDir() bool        { return false }
func (i *memFileInfo) Sys() any           { return nil }

// RunMigrations applies all pending migrations against db using goose.
// Dialect is selected based on the active driver. Pass the embed.FS containing
// migrations/*.sql files (root dir = "migrations").
// AllowMissing lets out-of-order migrations (added retroactively) be applied.
func RunMigrations(ctx context.Context, db *sql.DB, fsys embed.FS, dir string) error {
	return runMigrations(ctx, db, fsys, dir, 0)
}

// runMigrations is the shared implementation: upTo == 0 means "all pending".
func runMigrations(ctx context.Context, db *sql.DB, fsys embed.FS, dir string, upTo int64) (err error) {
	subFS, err := fs.Sub(fsys, dir)
	if err != nil {
		return fmt.Errorf("migrations sub-fs: %w", err)
	}

	var migFS fs.FS = subFS
	dialect := goose.DialectMySQL
	if Driver() == "sqlite3" {
		dialect = goose.DialectSQLite3
		migFS = &sqliteFS{base: subFS}
	}

	p, err := goose.NewProvider(dialect, db, migFS,
		goose.WithAllowOutofOrder(true),
	)
	if err != nil {
		return fmt.Errorf("goose provider: %w", err)
	}

	nodeHistory := upTo == 0 || upTo >= 193
	if (upTo == 0 || upTo >= 189) && os.Getenv("HPG_TELEMETRY_DRAINED") != "1" {
		if err := requireTelemetryDrain(ctx, db, nodeHistory); err != nil {
			return err
		}
	}
	if Driver() == "sqlite3" {
		done, ferr := sqliteMigrationFKBracket(ctx, db)
		if ferr != nil {
			return ferr
		}
		defer func() {
			if derr := done(); err == nil {
				err = derr
			}
		}()
	} else {
		// Serialize concurrent boots (multi-replica / rolling deploy) so two
		// processes can't double-apply and race goose_db_version. goose's session
		// locker is Postgres-only; GET_LOCK is the MariaDB-native equivalent (a
		// server-wide named lock that blocks other connections until released).
		// SQLite is single-process - no distributed lock needed.
		conn, err := db.Conn(ctx)
		if err != nil {
			return fmt.Errorf("migrate lock conn: %w", err)
		}
		defer conn.Close()
		var got sql.NullInt64
		if err := conn.QueryRowContext(ctx, "SELECT GET_LOCK('hpg_goose_migrate', 60)").Scan(&got); err != nil {
			return fmt.Errorf("acquire migrate lock: %w", err)
		}
		if !got.Valid || got.Int64 != 1 {
			return fmt.Errorf("migrate lock timeout: another instance is migrating")
		}
		defer func() { _, _ = conn.ExecContext(context.Background(), "DO RELEASE_LOCK('hpg_goose_migrate')") }()
	}

	if upTo > 0 {
		if _, err := p.UpTo(ctx, upTo); err != nil {
			return fmt.Errorf("goose up-to %d: %w", upTo, err)
		}
		if upTo < 189 {
			return nil
		}
	} else if _, err := p.Up(ctx); err != nil {
		return fmt.Errorf("goose up: %w", err)
	}
	return ensureTelemetryTriggers(ctx, db, nodeHistory)
}

// Only the operator can verify the offsets on every remote agent.
func requireTelemetryDrain(ctx context.Context, db *sql.DB, nodeHistory bool) error {
	query := "SELECT EXISTS(SELECT 1 FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='routes')"
	if Driver() == "sqlite3" {
		query = "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='routes')"
	}
	var exists bool
	if err := db.QueryRowContext(ctx, query).Scan(&exists); err != nil || !exists {
		return err
	}
	var hasTelemetry, agentTokensApplied, ownershipApplied, historyApplied bool
	if err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM routes),
		EXISTS(SELECT 1 FROM goose_db_version WHERE version_id=20 AND is_applied=1),
		EXISTS(SELECT 1 FROM goose_db_version WHERE version_id=189 AND is_applied=1),
		EXISTS(SELECT 1 FROM goose_db_version WHERE version_id=193 AND is_applied=1)`).
		Scan(&hasTelemetry, &agentTokensApplied, &ownershipApplied, &historyApplied); err != nil {
		return err
	}
	version := 189
	if ownershipApplied {
		if !nodeHistory || historyApplied {
			return nil
		}
		version = 193
	}
	// Deleting the last route can leave queued records. Before 189 there
	// are no cutoffs, so check for agents that can still submit logs.
	if !hasTelemetry {
		switch {
		case ownershipApplied:
			query = "SELECT EXISTS(SELECT 1 FROM telemetry_host_cutoffs)"
		case agentTokensApplied:
			query = "SELECT EXISTS(SELECT 1 FROM caddy_nodes WHERE agent_token_hash IS NOT NULL)"
		default:
			return nil
		}
		if err := db.QueryRowContext(ctx, query).Scan(&hasTelemetry); err != nil {
			return err
		}
	}
	if hasTelemetry {
		return fmt.Errorf("before migration %05d drain access and WAF logs on every node, then set HPG_TELEMETRY_DRAINED=1 for this upgrade (docs/MULTI_NODE.md)", version)
	}
	return nil
}

// Logical restores include tables and the goose version, but omit triggers.
// Ensure these on boot under the migration lock as well as on upgrade. Capture
// OLD names in the same transaction for every route writer, including bulk edits.
func ensureTelemetryTriggers(ctx context.Context, db *sql.DB, nodeHistory bool) error {
	sqlite := Driver() == "sqlite3"
	const served = `OLD.domain_verified = 1 AND OLD.status IN ('active','dns_ok','pending_ssl','pending_dns')`
	newServed := strings.ReplaceAll(served, "OLD.", "NEW.")
	const matcherChanged = `HEX(OLD.path_prefix) <> HEX(NEW.path_prefix)
		OR (OLD.upstream_external AND OLD.strip_path_prefix) <> (NEW.upstream_external AND NEW.strip_path_prefix)
		OR OLD.caddy_node_id <> NEW.caddy_node_id`
	changed := served + " AND (NOT (" + newServed + ") OR " + matcherChanged + `
		OR OLD.domain <> NEW.domain OR COALESCE(OLD.aliases_verified,'') <> COALESCE(NEW.aliases_verified,''))`

	// Compare normalized sets, including the primary, so reordered aliases and
	// names that switch between primary and alias retain their original cutoff.
	names := func(src string) string {
		aliases := fmt.Sprintf(`REPLACE(REPLACE(REPLACE(REPLACE(REPLACE(COALESCE(%saliases_verified,''),';',','),' ',','),CHAR(9),','),CHAR(10),','),CHAR(13),',')`, src)
		if sqlite {
			return "json_each('[' || replace(json_quote(" + src + "domain || ',' || " + aliases + `), ',', '","') || ']')`
		}
		return "JSON_TABLE(CONCAT('[', REPLACE(JSON_QUOTE(CONCAT(" + src + "domain, ',', " + aliases + `)), ',', '","'), ']'),
			'$[*]' COLUMNS(hostname TEXT PATH '$'))`
	}
	host := func(list string) string {
		if sqlite {
			return "lower(rtrim(" + list + ".value,'.'))"
		}
		return "LOWER(TRIM(TRAILING '.' FROM " + list + ".hostname))"
	}
	cutoffs := func(src, from, where, node string) string {
		table, columns := "telemetry_host_cutoffs", "host,path_prefix,segment_only"
		if node != "" {
			table, columns = "telemetry_node_releases", "node_id,"+columns
			node += ", "
		}
		length := "CHAR_LENGTH"
		upsert := " ON DUPLICATE KEY UPDATE released_at=GREATEST(released_at,CURRENT_TIMESTAMP);"
		if sqlite {
			length = "length"
			upsert = " ON CONFLICT(" + columns + ") DO UPDATE SET released_at=max(released_at,excluded.released_at);"
		}
		return "INSERT INTO " + table + " (" + columns + ",released_at) " +
			"SELECT " + node + host("names_list") + ", " + src + "path_prefix, (" + src + "upstream_external AND " + src + "strip_path_prefix), CURRENT_TIMESTAMP" +
			" FROM " + from + names(src) + " AS names_list WHERE " + length + "(" + host("names_list") + ") BETWEEN 1 AND 255" + where + upsert
	}
	// A path or placement change affects every name. Otherwise record only
	// removed and newly acquired hosts, each under its own path matcher.
	different := func(other string) string {
		return matcherChanged + " OR NOT EXISTS (SELECT 1 FROM " + names(other) + " AS kept WHERE " +
			host("kept") + " = " + host("names_list") + ")"
	}
	removed := " AND (NOT (" + newServed + ") OR " + different("NEW.") + ")"
	update := cutoffs("OLD.", "", removed, "") +
		cutoffs("NEW.", "", " AND "+newServed+" AND ("+different("OLD.")+")", "")
	peerWhere := " AND r.id=OLD.route_id AND " + strings.ReplaceAll(served, "OLD.", "r.")
	peer := cutoffs("r.", "routes r, ", peerWhere, "")
	trigger := func(name, event, condition, body string) string {
		stmt := "CREATE TRIGGER IF NOT EXISTS telemetry_" + name + " " + event
		if sqlite {
			return stmt + " WHEN " + condition + " BEGIN " + body + " END"
		}
		return stmt + " FOR EACH ROW BEGIN IF " + condition + " THEN " + body + " END IF; END"
	}
	// Every reactivation starts a new interval, including bulk and manual
	// enables. SQLite cannot assign NEW, so update only the timestamp there.
	resume := newServed + " AND NOT (" + served + ")"
	enable := trigger("route_resume", "BEFORE UPDATE ON routes", resume, "SET NEW.telemetry_since=CURRENT_TIMESTAMP;")
	if sqlite {
		enable = trigger("route_resume", "AFTER UPDATE ON routes", resume, "UPDATE routes SET telemetry_since=CURRENT_TIMESTAMP WHERE id=NEW.id;")
	}
	statements := []string{
		enable,
		trigger("route_update", "AFTER UPDATE ON routes", changed, update),
		trigger("route_delete", "AFTER DELETE ON routes", served, cutoffs("OLD.", "", "", "")),
		trigger("peer_update", "AFTER UPDATE ON route_node_assignments", "OLD.node_id <> NEW.node_id", peer),
		trigger("peer_delete", "AFTER DELETE ON route_node_assignments", "1=1", peer),
	}
	if nodeHistory {
		// Record only formerly served matchers. Capture fan-out before a route
		// deletion cascades to its assignments (MySQL skips child triggers).
		released := func(where string) string {
			return cutoffs("OLD.", "", where, "OLD.caddy_node_id") +
				cutoffs("OLD.", "route_node_assignments a, ", " AND a.route_id=OLD.id"+where, "a.node_id")
		}
		oldPeer := cutoffs("r.", "routes r, ", peerWhere, "OLD.node_id")
		statements = append(statements,
			trigger("node_route_update", "BEFORE UPDATE ON routes", changed, released(removed)),
			trigger("node_route_delete", "BEFORE DELETE ON routes", served, released("")),
			trigger("node_peer_update", "BEFORE UPDATE ON route_node_assignments", "OLD.node_id <> NEW.node_id OR OLD.route_id <> NEW.route_id", oldPeer),
			trigger("node_peer_delete", "BEFORE DELETE ON route_node_assignments", "1=1", oldPeer),
		)
	}
	for _, stmt := range statements {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("install telemetry trigger: %w", err)
		}
	}
	return nil
}

// MigrateUpTo applies migrations only as far as version, leaving anything newer
// pending. Used to stand up an "as of release N-1" schema so the upgrade to N
// can be exercised the way a real upgrade runs it - a full apply from empty
// never touches that path.
func MigrateUpTo(ctx context.Context, db *sql.DB, fsys embed.FS, dir string, version int64) error {
	return runMigrations(ctx, db, fsys, dir, version)
}

// LatestMigrationVersion returns the highest version present in the embedded
// migration set.
func LatestMigrationVersion(fsys embed.FS, dir string) (int64, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return 0, err
	}
	var latest int64
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".sql") {
			continue
		}
		num, _, ok := strings.Cut(name, "_")
		if !ok {
			continue
		}
		v, err := strconv.ParseInt(num, 10, 64)
		if err != nil {
			continue
		}
		if v > latest {
			latest = v
		}
	}
	if latest == 0 {
		return 0, fmt.Errorf("no migrations found in %s", dir)
	}
	return latest, nil
}
