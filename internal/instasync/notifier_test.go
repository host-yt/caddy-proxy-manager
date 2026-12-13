package instasync

import (
	"errors"
	"net/http"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/security"
)

func TestNotifierRedirectPolicy(t *testing.T) {
	client := New(nil, nil, nil).client
	for _, tc := range []struct {
		name  string
		url   string
		hops  int
		allow bool
		ssrf  bool
	}{
		{name: "HTTPS", url: "https://sync.example.com/", hops: 1, allow: true},
		{name: "HTTP downgrade", url: "http://sync.example.com/", hops: 1},
		{name: "HTTPS to blocked address", url: "https://127.0.0.1/", hops: 1, ssrf: true},
		{name: "HTTPS redirect limit", url: "https://sync.example.com/", hops: 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodPost, tc.url, nil)
			if err != nil {
				t.Fatal(err)
			}
			err = client.CheckRedirect(req, make([]*http.Request, tc.hops))
			if (err == nil) != tc.allow || errors.Is(err, security.ErrSSRFBlocked) != tc.ssrf {
				t.Fatalf("redirect policy returned %v; want allow=%t, SSRF block=%t", err, tc.allow, tc.ssrf)
			}
		})
	}
}
