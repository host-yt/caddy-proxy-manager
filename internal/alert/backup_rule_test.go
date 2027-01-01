package alert

import (
	"database/sql"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

// backupFixture is one destination whose alerts are counted on their own, so
// the same test can run on a shared MariaDB.
type backupFixture struct {
	t    *testing.T
	db   *sql.DB
	e    *Evaluator
	dest int64
	name string
}

func newBackupFixture(t *testing.T, db *sql.DB) *backupFixture {
	t.Helper()
	f := &backupFixture{t: t, db: db, name: fmt.Sprintf("alert-test-%d", time.Now().UnixNano()),
		e: &Evaluator{DB: func() *sql.DB { return db }, Logger: slog.Default(), Cfg: Config{CooldownSeconds: 1800}}}
	res := mustExec(t, db, `INSERT INTO backup_destinations (name, kind, config_enc) VALUES (?, 'local', 'x')`, f.name)
	f.dest, _ = res.LastInsertId()
	t.Cleanup(func() {
		_, _ = db.Exec(`DELETE FROM backup_jobs WHERE destination_id = ?`, f.dest)
		_, _ = db.Exec(`DELETE FROM backup_destinations WHERE id = ?`, f.dest)
		_, _ = db.Exec(`DELETE FROM alert_log WHERE labels_json LIKE ?`, f.labelPattern())
	})
	return f
}

func (f *backupFixture) labelPattern() string {
	return `%"destination_id":"` + strconv.FormatInt(f.dest, 10) + `"%`
}

func (f *backupFixture) job(kind, status, errText string, finishedHoursAgo int) int64 {
	f.t.Helper()
	res := mustExec(f.t, f.db, `INSERT INTO backup_jobs (destination_id, kind, status, error_text, started_at, finished_at)
		VALUES (?, ?, ?, ?, (`+store.DateSubParam("HOUR")+`), (`+store.DateSubParam("HOUR")+`))`,
		f.dest, kind, status, errText, finishedHoursAgo+1, finishedHoursAgo)
	id, _ := res.LastInsertId()
	return id
}

func (f *backupFixture) firing() []Alert {
	var out []Alert
	for _, a := range backupFailed(f.t.Context(), f.db, f.e.Logger) {
		if a.Labels["destination_id"] == strconv.FormatInt(f.dest, 10) {
			out = append(out, a)
		}
	}
	return out
}

func (f *backupFixture) ticks(n int) {
	for range n {
		for _, a := range f.firing() {
			f.e.dispatch(f.t.Context(), f.db, f.e.Cfg, a)
		}
	}
}

func (f *backupFixture) wantLogged(step string, want int) {
	f.t.Helper()
	var n int
	if err := f.db.QueryRow(`SELECT COUNT(*) FROM alert_log WHERE rule_id = 'backup_failed' AND labels_json LIKE ?`,
		f.labelPattern()).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	if n != want {
		f.t.Fatalf("%s: %d alerts, want %d", step, n, want)
	}
}

// SQLite accepts broken UTF-8 that MariaDB would refuse in alert_log.
func TestShorten(t *testing.T) {
	for in, want := range map[string]string{"": "", " a\r\n\tb\x00 ": "a b", "x\xffy": "x?y", "żółw": "żół..."} {
		if got := shorten(in, 3); got != want {
			t.Errorf("shorten(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestBackupFailedAlertsOncePerJob(t *testing.T) {
	eachAlertDB(t, func(t *testing.T, db *sql.DB) {
		f := newBackupFixture(t, db)
		f.ticks(2)
		f.wantLogged("no jobs", 0)

		id := f.job("scheduled", "failed", "upload:\r\n"+strings.Repeat("ż", 400), 1)
		got := f.firing()
		if len(got) != 1 {
			t.Fatalf("alerts = %+v", got)
		}
		a := got[0]
		if a.Severity != SeverityCritical || a.Labels["job_id"] != strconv.FormatInt(id, 10) || a.Labels["kind"] != "scheduled" ||
			!strings.Contains(a.Title, f.name) || !strings.Contains(a.Detail, "scheduled") || !strings.Contains(a.Detail, "upload:") ||
			strings.ContainsAny(a.Detail, "\r\n") || !utf8.ValidString(a.Detail) || utf8.RuneCountInString(a.Detail) > 450 {
			t.Fatalf("alert = %+v", a)
		}
		f.ticks(3)
		f.wantLogged("first failure", 1)

		// Past the cooldown, and after a rename, it is still the same job.
		mustExec(t, db, `UPDATE alert_log SET fired_at = (`+store.DateSubParam("HOUR")+`) WHERE labels_json LIKE ?`, 5, f.labelPattern())
		f.name += "-renamed"
		mustExec(t, db, `UPDATE backup_destinations SET name = ? WHERE id = ?`, f.name, f.dest)
		f.ticks(3)
		f.wantLogged("after cooldown and rename", 1)

		f.job("scheduled", "failed", "again", 0)
		f.ticks(3)
		f.wantLogged("second failure", 2)

		// Each kind is tracked separately.
		f.job("verification", "failed", "sha256 mismatch", 0)
		if got := f.firing(); len(got) != 3 || !strings.HasPrefix(got[2].Title, "Backup verification failed: ") {
			t.Fatalf("verification alert = %+v", got)
		}
		f.ticks(3)
		f.wantLogged("verification failure", 3)
	})
}

func TestBackupFailedSilencedByLaterSuccess(t *testing.T) {
	eachAlertDB(t, func(t *testing.T, db *sql.DB) {
		f := newBackupFixture(t, db)
		f.job("scheduled", "failed", "old", 30)
		if got := f.firing(); len(got) != 0 {
			t.Fatalf("failure older than 24 h fired: %+v", got)
		}

		f.job("scheduled", "failed", "x", 2)
		f.job("manual", "succeeded", "", 1)
		if got := f.firing(); len(got) != 1 {
			t.Fatalf("success of another kind silenced it: %+v", got)
		}
		mustExec(t, db, `INSERT INTO backup_jobs (destination_id, kind, status) VALUES (?, 'scheduled', 'running')`, f.dest)
		if got := f.firing(); len(got) != 1 {
			t.Fatalf("running job silenced it: %+v", got)
		}
		f.job("scheduled", "succeeded", "", 1)
		if got := f.firing(); len(got) != 0 {
			t.Fatalf("later success did not silence it: %+v", got)
		}

		// The scheduler closes the interrupted run hours after it started.
		mustExec(t, db, `UPDATE backup_jobs SET status='failed', error_text='interrupted before it finished', finished_at=CURRENT_TIMESTAMP
			WHERE status='running' AND destination_id = ?`, f.dest)
		if got := f.firing(); len(got) != 0 {
			t.Fatalf("old interrupted run outranked a later success: %+v", got)
		}
	})
}

func TestBackupFailedInterruptedAndDeletedDestination(t *testing.T) {
	eachAlertDB(t, func(t *testing.T, db *sql.DB) {
		f := newBackupFixture(t, db)
		mustExec(t, db, `INSERT INTO backup_jobs (destination_id, kind, status) VALUES (?, 'scheduled', 'running')`, f.dest)
		mustExec(t, db, `UPDATE backup_jobs SET status='failed', error_text='interrupted before it finished', finished_at=CURRENT_TIMESTAMP
			WHERE status='running' AND destination_id = ?`, f.dest)
		if got := f.firing(); len(got) != 1 || !strings.Contains(got[0].Detail, "interrupted before it finished") {
			t.Fatalf("interrupted run: %+v", got)
		}

		off, on := `PRAGMA foreign_keys = OFF`, `PRAGMA foreign_keys = ON`
		if store.Driver() == "mysql" {
			off, on = `SET FOREIGN_KEY_CHECKS = 0`, `SET FOREIGN_KEY_CHECKS = 1`
		}
		mustExec(t, db, off)
		mustExec(t, db, `DELETE FROM backup_destinations WHERE id = ?`, f.dest)
		mustExec(t, db, on)
		if got := f.firing(); len(got) != 1 || !strings.Contains(got[0].Title, "#"+strconv.FormatInt(f.dest, 10)) {
			t.Fatalf("orphaned job: %+v", got)
		}
	})
}

// SQLite hands out the id of a deleted job again.
func TestBackupFailedReusedJobID(t *testing.T) {
	db := openAlertDB(t)
	f := newBackupFixture(t, db)
	first := f.job("scheduled", "failed", "x", 2)
	mustExec(t, db, `UPDATE backup_jobs SET created_at = (`+store.DateSubParam("HOUR")+`) WHERE id = ?`, 3, first)
	f.ticks(2)
	f.wantLogged("first destination", 1)

	mustExec(t, db, `DELETE FROM backup_destinations WHERE id = ?`, f.dest)
	mustExec(t, db, `INSERT INTO backup_destinations (id, name, kind, config_enc) VALUES (?, ?, 'local', 'x')`, f.dest, f.name)
	if second := f.job("scheduled", "failed", "x", 0); second != first {
		t.Fatalf("job id = %d, want the reused %d", second, first)
	}
	f.ticks(2)
	f.wantLogged("recreated destination", 2)
}

func TestBackupFailedRetriedUntilDelivered(t *testing.T) {
	eachAlertDB(t, func(t *testing.T, db *sql.DB) {
		f := newBackupFixture(t, db)
		f.e.Cfg.TelegramBotToken, f.e.Cfg.TelegramChatID = "1:a", "7"
		sent, code := 0, 500
		fakeTelegram(t, func(*http.Request) (*http.Response, error) {
			sent++
			return reply(code, `{}`)
		})
		cooldownOver := func() {
			mustExec(t, db, `UPDATE alert_log SET fired_at = (`+store.DateSubParam("HOUR")+`) WHERE labels_json LIKE ?`, 1, f.labelPattern())
		}
		want := func(step string, n int) {
			t.Helper()
			if sent != n {
				t.Fatalf("%s: %d attempts, want %d", step, sent, n)
			}
			f.wantLogged(step, 1)
		}

		f.job("scheduled", "failed", "x", 1)
		f.ticks(3)
		want("channel down", 1)
		cooldownOver()
		code = 200
		f.ticks(3)
		want("channel back", 2)
		cooldownOver()
		f.ticks(3)
		want("delivered", 2)
	})
}

func TestBackupFailedKeepsEveryFailureSinceSuccess(t *testing.T) {
	eachAlertDB(t, func(t *testing.T, db *sql.DB) {
		f := newBackupFixture(t, db)
		f.e.Cfg.TelegramBotToken, f.e.Cfg.TelegramChatID = "1:a", "7"
		sent, code := 0, 500
		fakeTelegram(t, func(*http.Request) (*http.Response, error) {
			sent++
			return reply(code, `{}`)
		})
		f.job("scheduled", "failed", "before the success", 3)
		f.job("scheduled", "succeeded", "", 2)
		f.job("scheduled", "failed", "a", 1)
		f.job("scheduled", "failed", "b", 1)
		f.ticks(1)
		f.wantLogged("two failures before one tick", 2)

		// A newer failure must not drop the retry of the undelivered ones.
		f.job("scheduled", "failed", "c", 0)
		mustExec(t, db, `UPDATE alert_log SET fired_at = (`+store.DateSubParam("HOUR")+`) WHERE labels_json LIKE ?`, 1, f.labelPattern())
		sent, code = 0, 200
		f.ticks(2)
		f.wantLogged("channel back", 3)
		if sent != 3 {
			t.Fatalf("%d deliveries, want 3", sent)
		}
	})
}

func TestUndelivered(t *testing.T) {
	for _, tc := range []struct {
		want     bool
		statuses []string
	}{
		{false, []string{StatusNotConfigured, StatusNotConfigured}},
		{true, []string{StatusNotConfigured, StatusFailed}},
		{false, []string{StatusFailed, StatusSent}},
		{false, []string{StatusQueued, StatusFailed}},
	} {
		rs := make([]ChannelResult, 0, len(tc.statuses))
		for _, s := range tc.statuses {
			rs = append(rs, ChannelResult{Status: s})
		}
		if got := undelivered(rs); got != tc.want {
			t.Errorf("%v: %v", tc.statuses, got)
		}
	}
}
