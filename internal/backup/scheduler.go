package backup

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

// MaxScheduleIntervalHours is the largest interval a time.Duration can hold.
const MaxScheduleIntervalHours = int(math.MaxInt64 / int64(time.Hour))

// Scheduler periodically runs backups for every enabled destination based on
// the `backup.schedule_interval_hours` setting (0 disables).
//
// We intentionally use a simple interval (not cron) to avoid adding a
// dependency. Cron-style schedules can come later.
type Scheduler struct {
	Service *Service
}

// Run blocks until ctx done. Spawned as a goroutine from main.
func (s *Scheduler) Run(ctx context.Context) {
	t := time.NewTimer(0)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			// Manual backups also leave temp files when scheduling is off.
			sweepOrphanedTemp(2 * time.Hour)
			s.failInterruptedJobs(ctx, 2*time.Hour)
			t.Reset(min(s.nextInterval(ctx), 30*time.Minute))
		}
	}
}

// failInterruptedJobs closes rows left 'running' by a process that was
// stopped mid-backup. maxAge stays above the per-run budget.
func (s *Scheduler) failInterruptedJobs(ctx context.Context, maxAge time.Duration) {
	db := s.Service.DB()
	if db == nil {
		return
	}
	cutoff := time.Now().UTC().Add(-maxAge).Format(time.DateTime)
	if _, err := db.ExecContext(ctx,
		`UPDATE backup_jobs SET status='failed', error_text='interrupted before it finished', finished_at=CURRENT_TIMESTAMP
		 WHERE status='running' AND created_at < ?`, cutoff); err != nil {
		s.Service.Logger.Warn("backup scheduler: close interrupted jobs", "err", err)
	}
}

// A cancelled leader leaves overdue work for its successor. Include the
// interval so a schedule change can replace the previous deadline.
func (s *Scheduler) nextInterval(ctx context.Context) time.Duration {
	h := s.intervalHours(ctx)
	if h <= 0 {
		return 30 * time.Minute
	}
	db := s.Service.DB()
	if db == nil {
		return time.Minute
	}
	const key = "backup.schedule_next_due"
	interval := time.Duration(h) * time.Hour
	var value string
	err := db.QueryRowContext(ctx, "SELECT value FROM settings WHERE `key` = ?", key).Scan(&value)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return time.Minute
	}
	hours, raw, _ := strings.Cut(value, ":")
	if due, err := strconv.ParseInt(raw, 10, 64); err == nil && hours == strconv.Itoa(h) {
		if remaining := time.Until(time.Unix(due, 0)); remaining > 0 {
			return remaining
		}
		if !s.tick(ctx) {
			return time.Minute
		}
	}
	next := strconv.Itoa(h) + ":" + strconv.FormatInt(time.Now().Add(interval).Unix(), 10)
	if _, err := db.ExecContext(ctx, store.UpsertSettingSQL(), key, next, 0); err != nil {
		return time.Minute
	}
	return interval
}

func (s *Scheduler) intervalHours(ctx context.Context) int {
	if s.Service == nil || s.Service.DB == nil {
		return 0
	}
	db := s.Service.DB()
	if db == nil {
		return 0
	}
	var v string
	err := db.QueryRowContext(ctx,
		"SELECT value FROM settings WHERE `key` = 'backup.schedule_interval_hours'").Scan(&v)
	if err != nil {
		return 0
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	// Out of range would overflow the timer into firing immediately, forever.
	if err != nil || n > MaxScheduleIntervalHours {
		return 0
	}
	return n
}

func (s *Scheduler) tick(ctx context.Context) bool {
	encrypt := s.encryptByDefault(ctx)
	dests, err := s.Service.LoadDestinations(ctx, true)
	if err != nil {
		s.Service.Logger.Warn("backup scheduler: load destinations", "err", err)
		return false
	}
	// Fan out destinations: each gets its own 30min budget so one hung
	// upload (e.g. an FTP stall before the OS TCP timeout) can't block the
	// remaining destinations and miss the whole window.
	var wg sync.WaitGroup
	for _, d := range dests {
		wg.Add(1)
		go func(d Destination) {
			defer wg.Done()
			runCtx, cancel := context.WithTimeout(ctx, 30*time.Minute)
			defer cancel()
			if _, err := s.Service.Run(runCtx, RunOptions{
				DestinationID: d.ID,
				Kind:          "scheduled",
				Encrypt:       encrypt,
			}); err != nil {
				s.Service.Logger.Warn("backup scheduler: run failed", "dest", d.Name, "err", err)
			}
		}(d)
	}
	wg.Wait()
	s.pruneOldJobs(ctx)
	return ctx.Err() == nil
}

func (s *Scheduler) encryptByDefault(ctx context.Context) bool {
	db := s.Service.DB()
	if db == nil {
		return true
	}
	var v string
	if err := db.QueryRowContext(ctx,
		"SELECT value FROM settings WHERE `key` = 'backup.encrypt'").Scan(&v); err != nil {
		return true
	}
	return v != "0"
}

func (s *Scheduler) pruneOldJobs(ctx context.Context) {
	db := s.Service.DB()
	if db == nil {
		return
	}
	var v string
	if err := db.QueryRowContext(ctx,
		"SELECT value FROM settings WHERE `key` = 'backup.retention_days'").Scan(&v); err != nil {
		return
	}
	days, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || days <= 0 {
		return
	}
	type expired struct {
		id, destID int64
		key        string
	}
	// Keep successful artifacts until this destination has a replacement
	// inside the retention window. A verification job produces no backup.
	cutoff := time.Now().UTC().AddDate(0, 0, -days).Format(time.DateTime)
	rows, err := db.QueryContext(ctx,
		`SELECT id, destination_id, COALESCE(artifact_key, '') FROM backup_jobs expired
		 WHERE created_at < ?
		   AND (status <> 'succeeded' OR COALESCE(artifact_key, '') = '' OR EXISTS (
		       SELECT 1 FROM backup_jobs fresh WHERE fresh.destination_id = expired.destination_id
		         AND fresh.status = 'succeeded' AND fresh.kind <> 'verification' AND fresh.artifact_key <> ''
		         AND fresh.created_at >= ?))`, cutoff, cutoff)
	if err != nil {
		s.Service.Logger.Warn("backup prune: list expired jobs", "err", err)
		return
	}
	var jobs []expired
	for rows.Next() {
		var e expired
		if err := rows.Scan(&e.id, &e.destID, &e.key); err != nil {
			rows.Close()
			s.Service.Logger.Warn("backup prune: scan", "err", err)
			return
		}
		jobs = append(jobs, e)
	}
	rows.Close()

	type target struct {
		u   Uploader
		err error
	}
	dests := map[int64]target{}
	for _, e := range jobs {
		// Object first, row second: a failed delete keeps the row so the next tick retries.
		if e.key != "" {
			tg, ok := dests[e.destID]
			if !ok {
				var d Destination
				if d, tg.err = s.Service.GetDestination(ctx, e.destID); tg.err == nil {
					tg.u, tg.err = newDestination(d)
				}
				dests[e.destID] = tg
			}
			err := tg.err
			if err == nil {
				// Bounded: a stalled remote must not block the scheduler's next backup.
				delCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
				err = tg.u.Delete(delCtx, e.key)
				cancel()
			}
			// ErrNoRows: destination is gone, nothing left to clean up but the row.
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				s.Service.Logger.Warn("backup prune: delete artifact", "job_id", e.id, "key", e.key, "err", err)
				continue
			}
		}
		if _, err := db.ExecContext(ctx, "DELETE FROM backup_jobs WHERE id = ?", e.id); err != nil {
			s.Service.Logger.Warn("backup prune: delete job row", "job_id", e.id, "err", err)
		}
	}
}

// sweepOrphanedTemp removes backup temp files older than maxAge. Normal
// runs clean up via defer; a process killed mid-backup (OOM, SIGKILL) skips
// that and leaks the file into the shared temp dir forever otherwise.
func sweepOrphanedTemp(maxAge time.Duration) {
	for _, pattern := range []string{"hpg-dump-*.sql", "hpg-backup-*.tgz"} {
		matches, _ := filepath.Glob(filepath.Join(os.TempDir(), pattern))
		for _, p := range matches {
			fi, err := os.Stat(p)
			if err != nil || time.Since(fi.ModTime()) < maxAge {
				continue
			}
			_ = os.Remove(p)
		}
	}
}
