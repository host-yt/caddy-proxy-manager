package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
)

func TestRecoveryCodeShapeBeforeLookup(t *testing.T) {
	h := &AuthHandlers{}
	for _, code := range []string{"123456", "abcd-efgh", "abcd-efgh-ijkl-0000", strings.Repeat("x", 256)} {
		if tryRecoveryCode(context.Background(), auth.PanelPasswords, "192.0.2.1", nil, 1, code) != auth.ErrPasswordMismatch {
			t.Errorf("unexpected recovery match for %q", code)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if tryRecoveryCode(ctx, auth.PanelPasswords, "192.0.2.1", nil, 1, "abcd-efgh-ijkl-mnop") != auth.ErrPasswordThrottled {
		t.Fatal("cancelled verification was not reported as busy")
	}
	expired, stop := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer stop()
	if tryRecoveryCode(expired, auth.PortalPasswords, "192.0.2.1", nil, 1, "abcd-efgh-ijkl-mnop") != auth.ErrPasswordThrottled {
		t.Fatal("timed-out verification was not reported as busy")
	}
	if ok, _ := h.reserve2FA(context.Background(), 1, "ticket", ""); ok {
		t.Fatal("reserved attempt without Redis")
	}
}

func TestConcurrent2FAReservations(t *testing.T) {
	ctx := context.Background()
	h := &AuthHandlers{RDB: portalTestRedis(t)}
	for _, tc := range []struct {
		tickets, want int
	}{
		{1, otpMaxAttempts},
		{25, twoFAFailLimit},
	} {
		uid := time.Now().UnixNano()
		keys := make([]string, 1, 1+2*tc.tickets)
		keys[0] = h.twoFAFailKey(uid)
		tickets := make([]string, 0, tc.tickets)
		for i := range tc.tickets {
			ticket := itoa64(uid) + "-" + itoa64(int64(i))
			tickets = append(tickets, ticket)
			keys = append(keys, pending2FAKeyPrefix+ticket, "hpg:otp:attempts:"+ticket)
			if err := h.RDB.Set(ctx, pending2FAKeyPrefix+ticket, "live", pending2FATTL).Err(); err != nil {
				t.Fatal(err)
			}
		}
		t.Cleanup(func() { h.RDB.Del(ctx, keys...) })
		start := make(chan struct{})
		results := make(chan bool, 100)
		for i := range cap(results) {
			go func() {
				<-start
				ok, _ := h.reserve2FA(ctx, uid, tickets[i%len(tickets)], "")
				results <- ok
			}()
		}
		close(start)
		got := 0
		for range cap(results) {
			if <-results {
				got++
			}
		}
		if got != tc.want {
			t.Fatalf("%d tickets: %d reservations, want %d", tc.tickets, got, tc.want)
		}
		if n, err := h.RDB.Get(ctx, keys[0]).Int(); err != nil || n != tc.want {
			t.Fatalf("user counter: %d, %v", n, err)
		}
		if ttl := h.RDB.TTL(ctx, keys[0]).Val(); ttl <= 0 || ttl > loginFailWindow {
			t.Fatalf("unexpected window %v", ttl)
		}
	}
}

func TestPortal2FARequiresReservation(t *testing.T) {
	f := newSMSPortalFixture(t, "reserve@example.com")
	ctx := context.Background()
	key := f.h.Auth.twoFAFailKey(f.uid)
	defer f.rdb.Del(ctx, key)
	for _, value := range []any{twoFAFailLimit, "invalid"} {
		challenge := f.challenge(t)
		f.bindSMSCode(t, challenge, nil, time.Minute)
		if err := f.rdb.Set(ctx, key, value, loginFailWindow).Err(); err != nil {
			t.Fatal(err)
		}
		if _, ok := f.submitSMSCode(challenge); ok {
			t.Fatalf("session issued with counter %v", value)
		}
	}
}

func TestPanelRecoveryReservesAndClears(t *testing.T) {
	f := newSMSPortalFixture(t, "recovery@example.com")
	h := newLoginCSRFHandlers(t, "a")
	h.RDB = f.rdb
	h.Sessions = auth.NewSessionManager(h.RDB, "hpg_session", false, "lax", time.Minute)
	h.Sessions.SetEpochSource(f.db)
	ctx := context.Background()
	const code = "abcd-efgh-ijkl-mnop"
	hash, err := auth.HashPassword(code)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.Exec("INSERT INTO recovery_codes (user_id, code_hash) VALUES (?, ?)", f.uid, hash); err != nil {
		t.Fatal(err)
	}
	h.DB = f.h.DB
	ticket, err := h.issuePending2FA(ctx, f.uid, f.email, "client", 0)
	if err != nil {
		t.Fatal(err)
	}
	userKey, ticketKey := h.twoFAFailKey(f.uid), "hpg:otp:attempts:"+ticket
	defer h.RDB.Del(ctx, userKey, ticketKey, pending2FAKeyPrefix+ticket)
	submit := func(input string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		r := portalPost("/auth/2fa", url.Values{"method": {"recovery"}, "code": {input}}, &http.Cookie{Name: "hpg_2fa_pending", Value: ticket})
		h.TOTPVerify(rec, r)
		return rec
	}
	if rec := submit(" "); rec.Code != http.StatusBadRequest || h.RDB.Exists(ctx, userKey, ticketKey).Val() != 0 {
		t.Fatalf("empty code reserved an attempt: %d", rec.Code)
	}
	if rec := submit("123456"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("invalid code: %d", rec.Code)
	}
	for _, key := range []string{userKey, ticketKey} {
		if n, err := h.RDB.Get(ctx, key).Int(); err != nil || n != 1 {
			t.Fatalf("counter %q: %d %v", key, n, err)
		}
	}
	rec := submit(code)
	cookie := cookieNamed(rec, "hpg_session")
	if cookie == nil {
		t.Fatalf("recovery failed: %d", rec.Code)
	}
	req := httptest.NewRequest(http.MethodGet, "/app", nil)
	req.AddCookie(cookie)
	defer h.Sessions.Destroy(ctx, httptest.NewRecorder(), req)
	session, err := h.Sessions.Load(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if session == nil || session.UserID != f.uid {
		t.Fatal("recovery cookie did not load a session for the expected user")
	}
	if h.RDB.Exists(ctx, userKey, ticketKey, pending2FAKeyPrefix+ticket).Val() != 0 {
		t.Fatal("successful proof left ticket or counters")
	}
	if ok, _ := h.reserve2FA(ctx, f.uid, ticket, ""); ok {
		t.Fatal("consumed ticket reserved an attempt")
	}
}

func TestBusyRecoveryPreservesLastAttempt(t *testing.T) {
	f := newSMSPortalFixture(t, "busy@example.com")
	ctx := context.Background()
	h := newLoginCSRFHandlers(t, "a")
	h.DB, h.RDB = f.h.DB, f.rdb
	const code = "abcd-efgh-ijkl-mnop"
	hash, err := auth.HashPassword(code)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.Exec("INSERT INTO recovery_codes (user_id, code_hash) VALUES (?, ?)", f.uid, hash); err != nil {
		t.Fatal(err)
	}
	ticket, err := h.issuePending2FA(ctx, f.uid, f.email, "client", 0)
	if err != nil {
		t.Fatal(err)
	}
	panel := &http.Cookie{Name: "hpg_2fa_pending", Value: ticket}
	portal := f.challenge(t)
	userKey, ticketKey := h.twoFAFailKey(f.uid), "hpg:otp:attempts:"+ticket
	portalKey := portal2FARedisPfx + portal.Value
	defer f.rdb.Del(ctx, userKey, ticketKey, pending2FAKeyPrefix+ticket, portalKey, userKey+":holds", ticketKey+":holds")

	form := url.Values{"method": {"recovery"}, "code": {code}}
	r := portalPost("/hpg-portal/2fa", form, portal)
	_, before := f.h.loadPortal2FA(ctx, r)
	if before == nil {
		t.Fatal("no portal challenge")
	}
	before.Attempts = portal2FAMaxAttempts - 1
	before.ExpiresAt = time.Now().Add(time.Minute).Unix()
	raw, err := json.Marshal(before)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.rdb.Set(ctx, portalKey, raw, time.Minute).Err(); err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{userKey: twoFAFailLimit - 1, ticketKey: otpMaxAttempts - 1}
	for key, n := range counts {
		if err := f.rdb.Set(ctx, key, n, time.Minute).Err(); err != nil {
			t.Fatal(err)
		}
	}
	err = auth.PanelPasswords.WithSlot(ctx, "192.0.2.1", func() error {
		panelRec, portalRec := httptest.NewRecorder(), httptest.NewRecorder()
		h.TOTPVerify(panelRec, portalPost("/auth/2fa", form, panel))
		f.h.Portal2FASubmit(portalRec, r)
		if panelRec.Code != http.StatusTooManyRequests || portalRec.Code != http.StatusTooManyRequests {
			t.Fatalf("busy recovery: panel %d, portal %d", panelRec.Code, portalRec.Code)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for key, want := range counts {
		if n, err := f.rdb.Get(ctx, key).Int(); err != nil || n != want {
			t.Errorf("counter %q after busy retry: %d, %v", key, n, err)
		}
		if ttl := f.rdb.TTL(ctx, key).Val(); ttl <= 0 || ttl > time.Minute {
			t.Errorf("counter expiry changed: %v", ttl)
		}
	}
	_, after := f.h.loadPortal2FA(ctx, r)
	if after == nil || *after != *before || f.rdb.Exists(ctx, pending2FAKeyPrefix+ticket).Val() != 1 {
		t.Fatal("busy verification changed a challenge")
	}
	var failures int
	if err := f.db.QueryRow("SELECT COUNT(*) FROM audit_log WHERE action IN ('2fa.fail','portal.2fa.fail')").Scan(&failures); err != nil || failures != 0 {
		t.Fatalf("busy verification recorded failures: %d, %v", failures, err)
	}
	rec := httptest.NewRecorder()
	f.h.Portal2FASubmit(rec, portalPost("/hpg-portal/2fa", form, portal))
	if cookieNamed(rec, portalCookie) == nil {
		t.Fatalf("retry failed: %d", rec.Code)
	}
}

func TestNoAttemptWithoutFactorOrTicket(t *testing.T) {
	f := newSMSPortalFixture(t, "preflight@example.com")
	ctx := context.Background()
	h := newLoginCSRFHandlers(t, "a")
	h.DB, h.RDB = f.h.DB, f.rdb
	h.Sessions = auth.NewSessionManager(h.RDB, "hpg_session", false, "lax", time.Minute)
	ticket, err := h.issuePending2FA(ctx, f.uid, f.email, "client", 0)
	if err != nil {
		t.Fatal(err)
	}
	panel := &http.Cookie{Name: "hpg_2fa_pending", Value: ticket}
	portal := f.challenge(t)
	userKey, ticketKey := h.twoFAFailKey(f.uid), "hpg:otp:attempts:"+ticket
	defer f.rdb.Del(ctx, userKey, ticketKey, pending2FAKeyPrefix+ticket, portal2FARedisPfx+portal.Value)
	for _, method := range []string{"unknown", "totp", "recovery", "email", "sms"} {
		form := url.Values{"method": {method}, "code": {"123456"}}
		panelRec, portalRec := httptest.NewRecorder(), httptest.NewRecorder()
		h.TOTPVerify(panelRec, portalPost("/auth/2fa", form, panel))
		r := portalPost("/hpg-portal/2fa", form, portal)
		f.h.Portal2FASubmit(portalRec, r)
		_, st := f.h.loadPortal2FA(ctx, r)
		if panelRec.Code != http.StatusBadRequest || portalRec.Code != http.StatusBadRequest || st == nil || st.Attempts != 0 {
			t.Fatalf("%s: panel %d, portal %d, challenge changed or lost", method, panelRec.Code, portalRec.Code)
		}
	}
	if _, err := f.db.Exec("UPDATE users SET sms_otp_enabled = 0 WHERE id = ?", f.uid); err != nil {
		t.Fatal(err)
	}
	for name, handler := range map[string]http.HandlerFunc{"hpg_smsotp": h.SMSOTPVerify, "hpg_emailotp": h.EmailOTPVerify} {
		handler(httptest.NewRecorder(), portalPost("/", url.Values{"code": {"123456"}}, panel, &http.Cookie{Name: name, Value: "old"}))
	}
	if n, err := f.rdb.Exists(ctx, userKey, ticketKey).Result(); err != nil || n != 0 {
		t.Fatalf("unchecked codes consumed attempts: %d, %v", n, err)
	}
}

func TestRefundDoesNotEraseLaterFailure(t *testing.T) {
	h := &AuthHandlers{RDB: portalTestRedis(t)}
	ctx := context.Background()
	uid := time.Now().UnixNano()
	key := h.twoFAFailKey(uid)
	defer h.clear2FAFails(ctx, uid)
	if ok, _ := h.reserve2FA(ctx, uid, "", "old"); !ok {
		t.Fatal("first reservation failed")
	}
	h.clear2FAFails(ctx, uid)
	if ok, _ := h.reserve2FA(ctx, uid, "", "new"); !ok {
		t.Fatal("second reservation failed")
	}
	h.refund2FA(uid, "", "old")
	if n, err := h.RDB.Get(ctx, key).Int(); err != nil || n != 1 {
		t.Fatalf("stale refund changed the new window: %d, %v", n, err)
	}
	h.refund2FA(uid, "", "new")
	if h.RDB.Exists(ctx, key, key+":holds").Val() != 0 {
		t.Fatal("refunded reservation left counters")
	}
}
