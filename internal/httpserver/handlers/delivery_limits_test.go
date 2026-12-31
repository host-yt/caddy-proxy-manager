package handlers

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/captcha"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/mail"
	"github.com/host-yt/caddy-proxy-manager/internal/sms"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

// Acquiring every slot establishes that all preceding senders have exited.
func waitForResetMail(t *testing.T) {
	t.Helper()
	timeout := time.After(5 * time.Second)
	for range cap(resetMailSlots) {
		select {
		case resetMailSlots <- struct{}{}:
			defer func() { <-resetMailSlots }()
		case <-timeout:
			t.Fatal("reset worker did not finish")
		}
	}
}

func TestForgotCooldownWithoutRedis(t *testing.T) {
	db := portalVerifyDB(t)
	db.SetMaxOpenConns(1)
	uid, email, cleanup := insertEpochTestUser(t, db, "client")
	defer cleanup()
	h := newLoginCSRFHandlers(t, "a")
	h.DB = func() *sql.DB { return db }
	var log bytes.Buffer
	h.Mailer = &mail.Mailer{Logger: slog.New(slog.NewTextHandler(&log, nil))}
	post := func(address string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ForgotSubmit(rec, portalPost("/auth/forgot", url.Values{"email": {address}}))
		return rec
	}
	h.Captcha = captcha.New("turnstile", "test")
	h.Captcha.SetSiteKey("public-test")
	if rec := post(email); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `data-sitekey="public-test"`) {
		t.Fatalf("missing CAPTCHA: %d %s", rec.Code, rec.Body.String())
	}
	h.Captcha = nil
	first, second, unknown := post(email), post(email), post("unknown@example.com")
	waitForResetMail(t)
	if first.Code != http.StatusOK || second.Code != first.Code || first.Body.String() != second.Body.String() || first.Body.String() != unknown.Body.String() {
		t.Fatal("reset responses differ")
	}
	check := func(want int) {
		t.Helper()
		var count int
		if err := db.QueryRow("SELECT COUNT(*) FROM password_resets WHERE user_id = ?", uid).Scan(&count); err != nil || count != want {
			t.Fatalf("reset rows: %d, want %d, err %v", count, want, err)
		}
		if got := strings.Count(log.String(), "email skipped"); got != want {
			t.Fatalf("mail attempts: %d, want %d", got, want)
		}
	}
	check(1)
	//nolint:gosec // DateSub uses a fixed two-minute interval. The user ID is bound.
	if _, err := db.Exec("UPDATE password_resets SET created_at = "+store.DateSub(2, "MINUTE")+" WHERE user_id = ?", uid); err != nil {
		t.Fatal(err)
	}
	post(email)
	waitForResetMail(t)
	check(2)
}

type countingSetupSMS struct{ calls int }

func (s *countingSetupSMS) Send(context.Context, string, string) error {
	s.calls++
	return errors.New("https://gateway.example/test")
}

func TestSMSSetupLimits(t *testing.T) {
	ctx := context.Background()
	rdb := portalTestRedis(t)
	db := portalVerifyDB(t)
	uid := time.Now().UnixNano()
	phone := "+48" + itoa64(uid)[10:]
	day := time.Now().UTC().Format("20060102")
	for _, id := range []int64{uid, uid + 1} {
		defer rdb.Del(ctx, "hpg:2fa:cooldown:"+itoa64(id)+":sms", "hpg:2fa:sent:"+itoa64(id)+":sms:"+day)
	}
	phoneKey := fmt.Sprintf("hpg:2fa:enrol:phone:%x:%s", sha256.Sum256([]byte(phone)), day)
	defer rdb.Del(ctx, phoneKey)
	if _, err := db.Exec("INSERT INTO users (id, email, password_hash, role, phone_e164) VALUES (?, 'sms@example.com', 'x', 'client', ?)", uid, phone); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(store.UpsertSettingSQL(), "sms_otp_available", "1", 0); err != nil {
		t.Fatal(err)
	}
	sender := &countingSetupSMS{}
	client := &ClientHandlers{DB: func() *sql.DB { return db }, SMS: sender}
	admin := &AdminHandlers{DB: client.DB, RDB: rdb, SMS: sms.New(nil, nil)}
	post := func(role string, handler http.HandlerFunc) string {
		sess := &auth.Session{UserID: uid, Role: role}
		if role == "admin" {
			sess.ResellerID = 1
		}
		r := httptest.NewRequest(http.MethodPost, "/", nil).WithContext(middleware.ContextWithSession(ctx, sess))
		rec := httptest.NewRecorder()
		handler(rec, r)
		loc, err := url.QueryUnescape(rec.Header().Get("Location"))
		if err != nil || strings.Contains(loc, "gateway.example") {
			t.Fatalf("unexpected SMS redirect %q, %v", loc, err)
		}
		return loc
	}
	post("client", client.SMSOTPStart)
	if sender.calls != 0 {
		t.Fatal("sent without Redis")
	}
	client.ReissueRDB = rdb
	if loc := post("client", client.SMSOTPStart); !strings.Contains(loc, "Failed to send SMS") || sender.calls != 1 {
		t.Fatalf("first send: %s (%d calls)", loc, sender.calls)
	}
	post("client", client.SMSOTPDisable)
	if _, err := db.Exec("UPDATE users SET phone_e164 = '+48500123456' WHERE id = ?", uid); err != nil {
		t.Fatal(err)
	}
	if loc := post("client", client.SMSOTPStart); !strings.Contains(loc, "wait") || sender.calls != 1 {
		t.Fatalf("cooldown: %s (%d calls)", loc, sender.calls)
	}
	if loc := post("admin", admin.AdminSMSOTPStart); !strings.Contains(loc, "wait") {
		t.Fatalf("admin cooldown: %s", loc)
	}
	cooldown := "hpg:2fa:cooldown:" + itoa64(uid) + ":sms"
	for i := 1; i < otpDailyCap; i++ {
		rdb.Del(ctx, cooldown)
		if _, err := reserveSMS(ctx, rdb, uid, phone, true); err != nil {
			t.Fatalf("send %d: %v", i+1, err)
		}
	}
	rdb.Del(ctx, cooldown)
	if _, err := reserveSMS(ctx, rdb, uid, "+48500123456", true); err == nil {
		t.Fatal("account exceeded daily cap")
	}
	// B has exhausted enrolment sends to A's phone. A can still sign in,
	// and that login must leave the enrolment counter untouched.
	if n, err := reserveSMS(ctx, rdb, uid+1, phone, false); err != nil || n != 1 {
		t.Fatalf("other account's login send: %d, %v", n, err)
	}
	if n, err := rdb.Get(ctx, phoneKey).Int(); err != nil || n != otpDailyCap {
		t.Fatalf("enrolment count after login: %d, %v", n, err)
	}
	if _, err := reserveSMS(ctx, rdb, uid+1, phone, false); err == nil {
		t.Fatal("login ignored per-account cooldown")
	}
	rdb.Del(ctx, "hpg:2fa:cooldown:"+itoa64(uid+1)+":sms")
	if _, err := reserveSMS(ctx, rdb, uid+1, phone, true); err == nil {
		t.Fatal("recipient exceeded daily cap")
	}
}

type blockedResetLog struct {
	entered chan struct{}
	release chan struct{}
}

func (l *blockedResetLog) Write(p []byte) (int, error) {
	close(l.entered)
	<-l.release
	return len(p), nil
}

func TestResetMailDetachedAndBounded(t *testing.T) {
	db := portalVerifyDB(t)
	uid, email, cleanup := insertEpochTestUser(t, db, "client")
	defer cleanup()
	h := newLoginCSRFHandlers(t, "a")
	h.DB = func() *sql.DB { return db }
	log := &blockedResetLog{make(chan struct{}), make(chan struct{})}
	h.Mailer = &mail.Mailer{Logger: slog.New(slog.NewTextHandler(log, nil))}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := portalPost("/auth/forgot", url.Values{"email": {email}}).WithContext(ctx)
	done := make(chan struct{})
	rec := httptest.NewRecorder()
	go func() {
		h.ForgotSubmit(rec, r)
		close(done)
	}()
	select {
	case <-log.entered:
	case <-time.After(5 * time.Second):
		close(log.release)
		t.Fatal("mail delivery did not start")
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		close(log.release)
		t.Fatal("response waited for mail")
	}
	cancel()
	close(log.release)
	waitForResetMail(t)
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM audit_log WHERE user_id = ? AND action = 'password_reset.requested'", uid).Scan(&n); err != nil || n != 1 {
		t.Fatalf("worker stopped on request cancellation: audit count %d, %v", n, err)
	}

	// Saturation must neither reveal the address nor issue an unsent token.
	for range cap(resetMailSlots) {
		resetMailSlots <- struct{}{}
		defer func() { <-resetMailSlots }()
	}
	otherID, otherEmail, otherCleanup := insertEpochTestUser(t, db, "client")
	defer otherCleanup()
	for _, path := range []string{"/auth/forgot", "/auth/forgot?verify=1"} {
		var response string
		for _, address := range []string{otherEmail, "unknown@example.com"} {
			busy := httptest.NewRecorder()
			h.ForgotSubmit(busy, portalPost(path, url.Values{"email": {address}}))
			if busy.Code != http.StatusServiceUnavailable || busy.Header().Get("Retry-After") == "" ||
				!strings.Contains(busy.Body.String(), "try again") || (response != "" && response != busy.Body.String()) {
				t.Fatalf("expected generic retryable response at capacity for %s", path)
			}
			response = busy.Body.String()
		}
	}
	if err := db.QueryRow("SELECT COUNT(*) FROM password_resets WHERE user_id = ?", otherID).Scan(&n); err != nil || n != 0 {
		t.Fatalf("issued a token at capacity: %d, %v", n, err)
	}
}

func TestPolishResetFlashAndEmail(t *testing.T) {
	db := portalVerifyDB(t)
	_, email, cleanup := insertEpochTestUser(t, db, "client")
	defer cleanup()
	h := newLoginCSRFHandlers(t, "a")
	h.DB = func() *sql.DB { return db }
	var log bytes.Buffer
	h.Mailer = &mail.Mailer{Logger: slog.New(slog.NewTextHandler(&log, nil))}
	for _, address := range []string{email, "unknown@example.com"} {
		r := portalPost("/auth/forgot", url.Values{"email": {address}}, &http.Cookie{Name: "hpg_lang", Value: "pl"})
		w := httptest.NewRecorder()
		h.ForgotSubmit(w, r)
		waitForResetMail(t)
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Jeśli istnieje konto z tym adresem e-mail") {
			t.Errorf("missing Polish reset notice for %s", address)
		}
	}
	if strings.Count(log.String(), "Zresetuj hasło do Hostyt Proxy") != 1 {
		t.Error("expected one Polish reset email subject")
	}
}

func TestOTPEmailSubjectLanguage(t *testing.T) {
	for lang, want := range map[string]string{
		"pl": "Hostyt Proxy - Twój kod weryfikacyjny: 012345",
		"en": "Hostyt Proxy - your verification code: 012345",
	} {
		var log bytes.Buffer
		m := &mail.Mailer{Logger: slog.New(slog.NewTextHandler(&log, nil))}
		r := httptest.NewRequest(http.MethodPost, "/?lang="+lang, nil)
		_ = sendOTPEmail(r.Context(), m, nil, r, "user@example.com", "", "012345", "otp.login_title", "otp.login_intro", 10)
		if !strings.Contains(log.String(), want) {
			t.Errorf("missing %s OTP subject", lang)
		}
	}
}
