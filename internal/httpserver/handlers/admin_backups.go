package handlers

import (
	"context"
	"database/sql"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/host-yt/caddy-proxy-manager/internal/audit"
	"github.com/host-yt/caddy-proxy-manager/internal/backup"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

// Backups page + actions live on AdminHandlers; the field is wired from main.go.

// drillRunner is the minimal interface the handler needs from BackupDrillJob.
type drillRunner interface {
	RunOnce(ctx context.Context)
}

// drillState guards against concurrent manual drill runs.
var drillState struct {
	mu       sync.Mutex
	inFlight bool
}

type backupsViewData struct {
	baseAdminData
	Destinations []backupDestRow
	Jobs         []backupJobRow
	Schedule     backupScheduleRow
	NewKindOpts  []string
	Drill        drillStatusRow
	// Form prefills the destination form: defaults when adding, the stored
	// non-secret config when editing (Edit != nil). Secrets never go out;
	// SecretSet marks which ones are stored so the form can say "unchanged".
	Form      map[string]string
	SecretSet map[string]bool
	Edit      *backupDestRow
}

type backupDestRow struct {
	ID      int64
	Name    string
	Kind    string
	Enabled bool
	Summary string
}

type backupJobRow struct {
	ID          int64
	DestName    string
	Kind        string
	Status      string
	SizeKB      int64
	Encrypted   bool
	StartedAt   string
	FinishedAt  string
	Error       string
	ArtifactKey string
}

type backupScheduleRow struct {
	IntervalHours    int
	MaxIntervalHours int
	RetentionDays    int
	EncryptByDef     bool
}

// drillStatusRow is the last completed drill result shown in the UI.
type drillStatusRow struct {
	HasRun       bool
	StartedAt    string
	FinishedAt   string
	Success      bool
	RowsReplayed int
	ErrorMsg     string
	// Stale is true when last success > 7 days ago (or never).
	Stale bool
}

// BackupsPage GET /admin/backups.
func (h *AdminHandlers) BackupsPage(w http.ResponseWriter, r *http.Request) {
	if h.Backups == nil {
		http.Error(w, "backup service not wired", http.StatusServiceUnavailable)
		return
	}
	d := backupsViewData{
		baseAdminData: h.base(r, "Backups"),
		NewKindOpts:   []string{backup.KindSFTP, backup.KindFTP, backup.KindS3, backup.KindLocal},
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if dests, err := h.Backups.LoadDestinations(ctx, false); err == nil {
		for _, ds := range dests {
			d.Destinations = append(d.Destinations, backupDestRow{
				ID: ds.ID, Name: ds.Name, Kind: ds.Kind, Enabled: ds.Enabled,
				Summary: backupDestSummary(ds),
			})
		}
	}
	if jobs, err := h.Backups.RecentJobs(ctx, 25); err == nil {
		nameByID := map[int64]string{}
		for _, ds := range d.Destinations {
			nameByID[ds.ID] = ds.Name
		}
		for _, j := range jobs {
			row := backupJobRow{
				ID: j.ID, DestName: nameByID[j.DestinationID], Kind: j.Kind, Status: j.Status,
				SizeKB: j.SizeBytes / 1024, Encrypted: j.Encrypted, Error: j.ErrorText,
				ArtifactKey: j.ArtifactKey,
			}
			if !j.StartedAt.IsZero() {
				row.StartedAt = j.StartedAt.Format("2006-01-02 15:04")
			}
			if !j.FinishedAt.IsZero() {
				row.FinishedAt = j.FinishedAt.Format("2006-01-02 15:04")
			}
			d.Jobs = append(d.Jobs, row)
		}
	}
	d.Form = map[string]string{"insecure_host_key": "0", "skip_verify": "0", "use_ssl": "1", "path_style": "0"}
	if editID, _ := strconv.ParseInt(r.URL.Query().Get("edit"), 10, 64); editID > 0 {
		ds, err := h.Backups.GetDestination(ctx, editID)
		if err != nil {
			redirectWithFlash(w, r, "/admin/backups", "", "destination not found")
			return
		}
		d.Edit = &backupDestRow{ID: ds.ID, Name: ds.Name, Kind: ds.Kind, Enabled: ds.Enabled}
		d.Form = map[string]string{}
		d.SecretSet = map[string]bool{}
		for k, v := range ds.Config {
			if backup.IsSecretConfigKey(k) {
				d.SecretSet[k] = v != ""
				continue
			}
			d.Form[k] = v
		}
	}
	d.Schedule = h.loadBackupSchedule(ctx)
	d.Drill = h.loadDrillStatus(ctx)
	h.render(w, "backups", d)
}

// destinationFormConfig collects the cfg_* fields of the destination form.
// Fields hidden for the chosen kind are disabled in the browser and so never
// posted; an unchecked checkbox (allow_private) is simply absent.
func destinationFormConfig(r *http.Request) map[string]string {
	cfg := map[string]string{}
	for k, vs := range r.PostForm {
		if !strings.HasPrefix(k, "cfg_") || len(vs) == 0 {
			continue
		}
		cfg[strings.TrimPrefix(k, "cfg_")] = vs[0]
	}
	return cfg
}

func backupDestSummary(d backup.Destination) string {
	switch d.Kind {
	case backup.KindSFTP:
		return d.Config["user"] + "@" + d.Config["host"] + ":" + d.Config["path"]
	case backup.KindFTP:
		return d.Config["user"] + "@" + d.Config["host"] + " " + d.Config["path"]
	case backup.KindS3:
		return d.Config["endpoint"] + "/" + d.Config["bucket"]
	case backup.KindLocal:
		return d.Config["path"]
	}
	return d.Kind
}

func (h *AdminHandlers) loadBackupSchedule(ctx context.Context) backupScheduleRow {
	row := backupScheduleRow{MaxIntervalHours: backup.MaxScheduleIntervalHours, EncryptByDef: true}
	db := h.DB()
	if db == nil {
		return row
	}
	get := func(key string) string {
		var v string
		_ = db.QueryRowContext(ctx, "SELECT value FROM settings WHERE `key` = ?", key).Scan(&v)
		return v
	}
	if n, err := strconv.Atoi(strings.TrimSpace(get("backup.schedule_interval_hours"))); err == nil {
		row.IntervalHours = n
	}
	if n, err := strconv.Atoi(strings.TrimSpace(get("backup.retention_days"))); err == nil {
		row.RetentionDays = n
	}
	if v := get("backup.encrypt"); v == "0" {
		row.EncryptByDef = false
	}
	return row
}

// BackupsCreateDestination POST /admin/backups/destinations.
func (h *AdminHandlers) BackupsCreateDestination(w http.ResponseWriter, r *http.Request) {
	if h.Backups == nil {
		http.Error(w, "backup service not wired", http.StatusServiceUnavailable)
		return
	}
	_ = r.ParseForm()
	name := strings.TrimSpace(r.FormValue("name"))
	kind := strings.TrimSpace(r.FormValue("kind"))
	if name == "" || kind == "" {
		redirectWithFlash(w, r, "/admin/backups", "", "name + kind required")
		return
	}
	cfg := destinationFormConfig(r)
	d := backup.Destination{Name: name, Kind: kind, Enabled: true, Config: cfg}
	sess := middleware.SessionFromContext(r.Context())
	var uid int64
	if sess != nil {
		uid = sess.UserID
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	id, err := h.Backups.SaveDestination(ctx, d, uid)
	if err != nil {
		redirectWithFlash(w, r, "/admin/backups", "", "save failed: "+sanitizeErr(err))
		return
	}
	audit.Write(ctx, h.DB(), h.Logger, r, audit.Entry{
		UserID: &uid, Action: "backup.destination.create", Entity: "backup_destination",
		EntityID: strconv.FormatInt(id, 10),
		Meta:     map[string]any{"name": name, "kind": kind, "allow_private": cfg["allow_private"] == "1"},
	})
	redirectWithFlash(w, r, "/admin/backups", "destination saved", "")
}

// BackupsUpdateDestination POST /admin/backups/destinations/{id}.
// Replaces name, enabled flag and config; an empty secret field keeps the
// stored secret, so editing never needs the old password re-typed.
func (h *AdminHandlers) BackupsUpdateDestination(w http.ResponseWriter, r *http.Request) {
	if h.Backups == nil {
		http.Error(w, "backup service not wired", http.StatusServiceUnavailable)
		return
	}
	id, _ := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if id == 0 {
		redirectWithFlash(w, r, "/admin/backups", "", "bad id")
		return
	}
	_ = r.ParseForm()
	editPath := "/admin/backups?edit=" + strconv.FormatInt(id, 10)
	name := strings.TrimSpace(r.FormValue("name"))
	if name == "" {
		redirectWithFlash(w, r, editPath, "", "name required")
		return
	}
	enabled := r.FormValue("enabled") == "1"
	cfg := destinationFormConfig(r)
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if err := h.Backups.UpdateDestination(ctx, id, name, enabled, cfg); err != nil {
		redirectWithFlash(w, r, editPath, "", "save failed: "+sanitizeErr(err))
		return
	}
	sess := middleware.SessionFromContext(r.Context())
	var uid int64
	if sess != nil {
		uid = sess.UserID
	}
	audit.Write(ctx, h.DB(), h.Logger, r, audit.Entry{
		UserID: &uid, Action: "backup.destination.update", Entity: "backup_destination",
		EntityID: strconv.FormatInt(id, 10),
		Meta:     map[string]any{"name": name, "enabled": enabled, "allow_private": cfg["allow_private"] == "1"},
	})
	redirectWithFlash(w, r, "/admin/backups", "destination updated", "")
}

// BackupsDeleteDestination POST /admin/backups/destinations/{id}/delete.
func (h *AdminHandlers) BackupsDeleteDestination(w http.ResponseWriter, r *http.Request) {
	if h.Backups == nil {
		http.Error(w, "backup service not wired", http.StatusServiceUnavailable)
		return
	}
	id, _ := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if id == 0 {
		redirectWithFlash(w, r, "/admin/backups", "", "bad id")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if err := h.Backups.DeleteDestination(ctx, id); err != nil {
		redirectWithFlash(w, r, "/admin/backups", "", "delete failed: "+sanitizeErr(err))
		return
	}
	sess := middleware.SessionFromContext(r.Context())
	var uid int64
	if sess != nil {
		uid = sess.UserID
	}
	audit.Write(ctx, h.DB(), h.Logger, r, audit.Entry{
		UserID: &uid, Action: "backup.destination.delete", Entity: "backup_destination",
		EntityID: strconv.FormatInt(id, 10),
	})
	redirectWithFlash(w, r, "/admin/backups", "destination removed", "")
}

// BackupsVerify POST /admin/backups/destinations/{id}/verify.
// Downloads the most recent successful artifact, verifies sha256/size,
// decrypts it, and walks the tar to assert dump.sql is present. Records
// a new backup_jobs row of kind='verification' with the outcome.
func (h *AdminHandlers) BackupsVerify(w http.ResponseWriter, r *http.Request) {
	if h.Backups == nil {
		http.Error(w, "backup service not wired", http.StatusServiceUnavailable)
		return
	}
	id, _ := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	if err := h.Backups.Verify(ctx, id); err != nil {
		redirectWithFlash(w, r, "/admin/backups", "", "verify failed: "+sanitizeErr(err))
		return
	}
	sess := middleware.SessionFromContext(r.Context())
	var uid int64
	if sess != nil {
		uid = sess.UserID
	}
	audit.Write(ctx, h.DB(), h.Logger, r, audit.Entry{
		UserID: &uid, Action: "backup.verify", Entity: "backup_destination",
		EntityID: strconv.FormatInt(id, 10),
	})
	redirectWithFlash(w, r, "/admin/backups", "verify OK", "")
}

// BackupsTestDestination POST /admin/backups/destinations/{id}/test.
func (h *AdminHandlers) BackupsTestDestination(w http.ResponseWriter, r *http.Request) {
	if h.Backups == nil {
		http.Error(w, "backup service not wired", http.StatusServiceUnavailable)
		return
	}
	id, _ := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	dest, err := h.Backups.GetDestination(ctx, id)
	if err != nil {
		redirectWithFlash(w, r, "/admin/backups", "", "load failed: "+sanitizeErr(err))
		return
	}
	if err := h.Backups.Test(ctx, dest); err != nil {
		redirectWithFlash(w, r, "/admin/backups", "", "test failed: "+sanitizeErr(err))
		return
	}
	redirectWithFlash(w, r, "/admin/backups", "connectivity OK", "")
}

// BackupsRunNow POST /admin/backups/run-now.
func (h *AdminHandlers) BackupsRunNow(w http.ResponseWriter, r *http.Request) {
	if h.Backups == nil {
		http.Error(w, "backup service not wired", http.StatusServiceUnavailable)
		return
	}
	_ = r.ParseForm()
	destID, _ := strconv.ParseInt(r.FormValue("destination_id"), 10, 64)
	encrypt := r.FormValue("encrypt") != "0"
	sess := middleware.SessionFromContext(r.Context())
	var uid int64
	if sess != nil {
		uid = sess.UserID
	}
	// Run in background; the UI polls.
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancel()
		if _, err := h.Backups.Run(ctx, backup.RunOptions{
			DestinationID: destID, Kind: "manual", TriggeredBy: uid, Encrypt: encrypt,
		}); err != nil {
			h.Logger.Warn("backup run-now failed", "dest_id", destID, "err", err)
		}
	}()
	audit.Write(r.Context(), h.DB(), h.Logger, r, audit.Entry{
		UserID: &uid, Action: "backup.run", Entity: "backup_destination",
		EntityID: strconv.FormatInt(destID, 10),
		Meta:     map[string]any{"encrypt": encrypt},
	})
	redirectWithFlash(w, r, "/admin/backups", "backup started", "")
}

// loadDrillStatus reads the most recent restore_drill_status row.
// Returns empty drillStatusRow (HasRun=false) if the table is empty or missing.
func (h *AdminHandlers) loadDrillStatus(ctx context.Context) drillStatusRow {
	db := h.DB()
	if db == nil {
		return drillStatusRow{Stale: true}
	}
	var startedAt, finishedAt time.Time
	var successInt int
	var rowsReplayed int
	var errMsg string
	err := db.QueryRowContext(ctx,
		`SELECT started_at, finished_at, success, COALESCE(rows_replayed, 0), COALESCE(error_message, '')
		   FROM restore_drill_status
		  ORDER BY id DESC LIMIT 1`,
	).Scan(&startedAt, &finishedAt, &successInt, &rowsReplayed, &errMsg)
	if err != nil {
		// Table may not exist yet or no rows - treat as never run.
		return drillStatusRow{Stale: true}
	}
	stale := successInt == 0 || time.Since(finishedAt) > 7*24*time.Hour
	return drillStatusRow{
		HasRun:       true,
		StartedAt:    startedAt.Format("2006-01-02 15:04"),
		FinishedAt:   finishedAt.Format("2006-01-02 15:04"),
		Success:      successInt == 1,
		RowsReplayed: rowsReplayed,
		ErrorMsg:     errMsg,
		Stale:        stale,
	}
}

// DrillRunNow POST /admin/backups/drill/run — triggers a manual restore drill.
// Runs in a goroutine so the HTTP request returns immediately. Concurrent
// requests are rejected with a 409 to avoid double-runs.
func (h *AdminHandlers) DrillRunNow(w http.ResponseWriter, r *http.Request) {
	if h.DrillJob == nil {
		redirectWithFlash(w, r, "/admin/backups", "", "restore drill not wired")
		return
	}
	drillState.mu.Lock()
	if drillState.inFlight {
		drillState.mu.Unlock()
		redirectWithFlash(w, r, "/admin/backups", "", "drill already in progress")
		return
	}
	drillState.inFlight = true
	drillState.mu.Unlock()

	sess := middleware.SessionFromContext(r.Context())
	var uid int64
	if sess != nil {
		uid = sess.UserID
	}
	audit.Write(r.Context(), h.DB(), h.Logger, r, audit.Entry{
		UserID: &uid, Action: "backup.drill.run", Entity: "restore_drill_status",
	})

	go func() {
		defer func() {
			drillState.mu.Lock()
			drillState.inFlight = false
			drillState.mu.Unlock()
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
		defer cancel()
		h.DrillJob.RunOnce(ctx)
	}()

	redirectWithFlash(w, r, "/admin/backups", "restore drill started", "")
}

// BackupsSaveSchedule POST /admin/backups/schedule.
func (h *AdminHandlers) BackupsSaveSchedule(w http.ResponseWriter, r *http.Request) {
	if h.Backups == nil {
		http.Error(w, "backup service not wired", http.StatusServiceUnavailable)
		return
	}
	_ = r.ParseForm()
	intervalH, err := strconv.Atoi(strings.TrimSpace(r.FormValue("interval_hours")))
	if err != nil || intervalH < 0 || intervalH > backup.MaxScheduleIntervalHours {
		redirectWithFlash(w, r, "/admin/backups", "", "interval must be a whole number of hours from 0 to "+strconv.Itoa(backup.MaxScheduleIntervalHours))
		return
	}
	retentionD, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("retention_days")))
	encrypt := r.FormValue("encrypt") != "0"
	if retentionD < 0 {
		retentionD = 0
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	db := h.DB()
	if db == nil {
		http.Error(w, "db not ready", http.StatusServiceUnavailable)
		return
	}
	encVal := "1"
	if !encrypt {
		encVal = "0"
	}
	// One tx: a partial write could silently disable backups or encryption.
	if err := saveBackupSchedule(ctx, db, strconv.Itoa(intervalH), strconv.Itoa(retentionD), encVal); err != nil {
		h.Logger.Warn("backup schedule save", "err", err)
		redirectWithFlash(w, r, "/admin/backups", "", "schedule save failed")
		return
	}
	sess := middleware.SessionFromContext(r.Context())
	var uid int64
	if sess != nil {
		uid = sess.UserID
	}
	audit.Write(ctx, db, h.Logger, r, audit.Entry{
		UserID: &uid, Action: "backup.schedule.update", Entity: "settings",
		Meta: map[string]any{"interval_hours": intervalH, "retention_days": retentionD, "encrypt": encrypt},
	})
	redirectWithFlash(w, r, "/admin/backups", "schedule saved", "")
}

func saveBackupSchedule(ctx context.Context, db *sql.DB, interval, retention, encrypt string) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, kv := range [][2]string{
		{"backup.schedule_interval_hours", interval},
		{"backup.retention_days", retention},
		{"backup.encrypt", encrypt},
	} {
		if _, err := tx.ExecContext(ctx, store.UpsertSettingSQL(), kv[0], kv[1], 0); err != nil {
			return err
		}
	}
	return tx.Commit()
}
