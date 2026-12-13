package handlers

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
)

type logoutRedisHook struct {
	process redis.ProcessHook
}

func (h logoutRedisHook) DialHook(next redis.DialHook) redis.DialHook { return next }
func (h logoutRedisHook) ProcessHook(redis.ProcessHook) redis.ProcessHook {
	return h.process
}
func (h logoutRedisHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}

func TestLogoutRetriesFailedRevocation(t *testing.T) {
	rdb := redis.NewClient(&redis.Options{})
	t.Cleanup(func() { _ = rdb.Close() })
	attempts := 0
	rdb.AddHook(logoutRedisHook{process: func(_ context.Context, cmd redis.Cmder) error {
		if cmd.Name() != "del" {
			t.Fatalf("unexpected Redis command: %s", cmd.Name())
		}
		attempts++
		if attempts == 1 {
			return errors.New("Redis unavailable")
		}
		cmd.(*redis.IntCmd).SetVal(1)
		return nil
	}})
	h := &AuthHandlers{
		DB:       func() *sql.DB { return nil },
		Sessions: auth.NewSessionManager(rdb, "hpg_session", false, "lax", time.Hour),
		Logger:   slog.Default(),
	}
	req := httptest.NewRequest(http.MethodPost, "/auth/logout", nil)
	req.AddCookie(&http.Cookie{Name: "hpg_session", Value: "session-id"})

	failed := httptest.NewRecorder()
	h.Logout(failed, req)
	if failed.Code != http.StatusServiceUnavailable || failed.Header().Get("Set-Cookie") != "" || failed.Header().Get("Location") != "" {
		t.Fatalf("failed revocation: expected 503 without clearing the cookie or redirecting, got %d %v", failed.Code, failed.Header())
	}

	retry := httptest.NewRecorder()
	h.Logout(retry, req)
	if attempts != 2 || retry.Code != http.StatusSeeOther || retry.Header().Get("Location") != "/auth/login" {
		t.Fatalf("retry: expected a second delete and login redirect, got %d attempts and %d %v", attempts, retry.Code, retry.Header())
	}
	cookies := retry.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != "hpg_session" || cookies[0].MaxAge >= 0 {
		t.Fatalf("retry: expected an expired session cookie, got %v", cookies)
	}
}
