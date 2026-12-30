package handlers

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/aichat"
	"github.com/host-yt/caddy-proxy-manager/internal/i18n"
)

var errClientChatDisabled = errors.New("client chat disabled")

func clientChatError(w http.ResponseWriter, r *http.Request, status int, key string) {
	writeJSON(w, status, map[string]string{"error": i18n.T(i18n.LangFromRequest(r), key)})
}

func (h *AdminHandlers) checkClientChat(ctx context.Context, uid int64) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var db *sql.DB
	if h.DB != nil {
		db = h.DB()
	}
	if db == nil {
		return errors.New("chat database unavailable")
	}
	var enabled bool
	err := db.QueryRowContext(ctx, "SELECT ai_chat_enabled FROM clients WHERE user_id = ?", uid).Scan(&enabled)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !enabled) {
		return errClientChatDisabled
	}
	return err
}

// Client history stays readable and deletable even when new turns are disabled.
func (h *AdminHandlers) allowClientChat(w http.ResponseWriter, r *http.Request, uid int64) bool {
	err := h.checkClientChat(r.Context(), uid)
	if errors.Is(err, errClientChatDisabled) {
		clientChatError(w, r, http.StatusForbidden, "chat.disabled")
	} else if err != nil {
		clientChatError(w, r, http.StatusServiceUnavailable, "chat.unavailable")
	}
	return err == nil
}

// Access may change during setup or between provider calls in a tool loop.
type clientChatProvider struct {
	aichat.Client
	check   func(context.Context) error
	started bool
}

func (p *clientChatProvider) StreamChat(ctx context.Context, msgs []aichat.Message, opts aichat.Options) (<-chan aichat.Chunk, error) {
	if err := p.check(ctx); err != nil {
		return nil, err
	}
	p.started = true
	return p.Client.StreamChat(ctx, msgs, opts)
}

func (p *clientChatProvider) ChatWithTools(ctx context.Context, msgs []aichat.Message, opts aichat.Options, tools []aichat.ToolSpec) (*aichat.Turn, error) {
	if err := p.check(ctx); err != nil {
		return nil, err
	}
	p.started = true
	return p.Client.ChatWithTools(ctx, msgs, opts, tools)
}

// Reserve the stream and daily allowance together across replicas. The stream
// lease spans midnight and outlives the bounded provider call and setup.
const reserveChatScript = `
local owner = redis.call('GET', KEYS[1])
if owner == ARGV[2] then return 0 end
if owner then return 1 end
local limit = tonumber(ARGV[1])
if limit > 0 then
  if tonumber(redis.call('GET', KEYS[2]) or '0') >= limit then return 2 end
  redis.call('INCR', KEYS[2])
  redis.call('EXPIRE', KEYS[2], 86400)
end
redis.call('SET', KEYS[1], ARGV[2], 'EX', ARGV[3])
return 0`

const releaseChatScript = `
if redis.call('GET', KEYS[1]) == ARGV[1] then
  redis.call('DEL', KEYS[1])
  if ARGV[2] == '1' and redis.call('EXISTS', KEYS[2]) == 1 then redis.call('DECR', KEYS[2]) end
end
return 0`

func (h *AdminHandlers) reserveClientChat(w http.ResponseWriter, r *http.Request, uid int64) func(bool) {
	if !h.allowClientChat(w, r, uid) {
		return nil
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	limit, err := clientChatLimit(ctx, h.DB())
	if err != nil || h.RDB == nil {
		clientChatError(w, r, http.StatusServiceUnavailable, "chat.unavailable")
		return nil
	}
	now := time.Now().UTC()
	prefix := "hpg:ai:client:{" + strconv.FormatInt(uid, 10) + "}:"
	keys := []string{prefix + "stream", prefix + now.Format(time.DateOnly)}
	token := rand.Text()
	release := func(started bool) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		// Once a provider request starts even an error may be billable.
		refund := limit > 0 && !started
		if err := h.RDB.Eval(ctx, releaseChatScript, keys, token, refund).Err(); err != nil && h.Logger != nil {
			h.Logger.Warn("release client chat reservation", "err", err)
		}
	}
	// A disconnect must not interrupt acquisition after Redis has taken the lock.
	lockCtx, lockCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer lockCancel()
	status, err := h.RDB.Eval(lockCtx, reserveChatScript, keys, limit, token, int(aiStreamTimeout/time.Second)+60).Int()
	if err != nil {
		release(false) // The response may have been lost after the script ran.
		clientChatError(w, r, http.StatusServiceUnavailable, "chat.unavailable")
		return nil
	}
	switch status {
	case 1:
		w.Header().Set("Retry-After", "1")
		clientChatError(w, r, http.StatusTooManyRequests, "chat.busy")
	case 2:
		w.Header().Set("Retry-After", strconv.Itoa(86400-now.Hour()*3600-now.Minute()*60-now.Second()))
		clientChatError(w, r, http.StatusTooManyRequests, "chat.limit")
	case 0:
		return release
	default:
		clientChatError(w, r, http.StatusServiceUnavailable, "chat.unavailable")
	}
	return nil
}
