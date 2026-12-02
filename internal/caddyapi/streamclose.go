package caddyapi

// defaultStreamCloseDelay is set on every reverse_proxy handler that does not
// choose its own. With Caddy's default (0) a config load closes the old
// handlers' WebSocket/upgraded streams synchronously while holding the admin
// config lock; a client that stopped reading stalls that close and every
// later /load and GET /config/ hangs until Caddy restarts (#181, upstream
// caddyserver/caddy#8308, fixed after 2.11.9). Any value > 0 moves the close
// onto a timer, off the reload path. 30s also normally bounds how long a stream
// opened under an old config (route edited, disabled or deleted) stays up; a
// stalled client can still block the timer's close, which then only parks that
// one goroutine until the client goes away.
const defaultStreamCloseDelay = "30s"

// withStreamCloseDelay walks a built config fragment and sets
// stream_close_delay on every reverse_proxy handler that has none.
func withStreamCloseDelay[T any](v T) T {
	setStreamCloseDelay(any(v))
	return v
}

func setStreamCloseDelay(v any) {
	switch t := v.(type) {
	case map[string]any:
		if t["handler"] == "reverse_proxy" {
			if _, ok := t["stream_close_delay"]; !ok {
				t["stream_close_delay"] = defaultStreamCloseDelay
			}
		}
		for _, c := range t {
			setStreamCloseDelay(c)
		}
	case []any:
		for _, c := range t {
			setStreamCloseDelay(c)
		}
	case []map[string]any:
		for _, c := range t {
			setStreamCloseDelay(c)
		}
	}
}
