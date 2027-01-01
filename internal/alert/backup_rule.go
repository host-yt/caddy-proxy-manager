package alert

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"strconv"

	"github.com/go-sql-driver/mysql"

	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

const maxBackupErrorRunes = 300

// backupFailed returns every job that failed within the last 24 hours and has
// no later successful job of the same destination and kind. Later means higher
// id: the scheduler closes interrupted jobs hours late, so finished_at would
// rank an old broken run above a later good backup.
func backupFailed(ctx context.Context, db *sql.DB, log *slog.Logger) []Alert {
	//nolint:gosec // DateSub returns fixed SQL
	rows, err := db.QueryContext(ctx, `
		SELECT j.id, j.destination_id, j.kind, COALESCE(d.name, ''), COALESCE(j.error_text, ''), j.created_at
		  FROM backup_jobs j
		  LEFT JOIN backup_destinations d ON d.id = j.destination_id
		 WHERE j.status = 'failed'
		   AND j.finished_at > (`+store.DateSub(24, "HOUR")+`)
		   AND NOT EXISTS (SELECT 1 FROM backup_jobs s
		                    WHERE s.destination_id = j.destination_id AND s.kind = j.kind
		                      AND s.status = 'succeeded' AND s.id > j.id)
		 ORDER BY j.id`)
	if err != nil {
		var me *mysql.MySQLError
		// Table not yet migrated on first boot (MySQL 1146).
		if log != nil && (!errors.As(err, &me) || me.Number != 1146) {
			log.Warn("backup_failed alert query failed", "err", err)
		}
		return nil
	}
	defer rows.Close()
	var out []Alert
	for rows.Next() {
		var id, destID int64
		var kind, name, errText, created string
		if err := rows.Scan(&id, &destID, &kind, &name, &errText, &created); err != nil {
			if log != nil {
				log.Warn("backup_failed alert scan failed", "err", err)
			}
			continue
		}
		dest := strconv.FormatInt(destID, 10)
		if name == "" {
			name = "#" + dest
		}
		if errText = shorten(errText, maxBackupErrorRunes); errText == "" {
			errText = "no error recorded"
		}
		title, action := "Backup failed: ", kind+" backup to "
		if kind == "verification" {
			title, action = "Backup verification failed: ", "check of the newest backup on "
		}
		out = append(out, Alert{
			RuleID:   "backup_failed",
			Severity: SeverityCritical,
			Title:    title + name,
			Detail:   action + name + " failed: " + errText,
			Labels: map[string]string{
				"job_id":           strconv.FormatInt(id, 10),
				"destination_id":   dest,
				"destination_name": name,
				"kind":             kind,
			},
			jobCreated: created,
			once:       true,
		})
	}
	if err := rows.Err(); err != nil && log != nil {
		log.Warn("backup_failed alert query failed", "err", err)
	}
	return out
}
