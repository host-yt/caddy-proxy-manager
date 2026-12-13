package handlers

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/host-yt/caddy-proxy-manager/internal/installstate"
)

// Serve a MySQL greeting without the TLS capability. The driver should
// reject it before authentication when the deployment requires TLS.
func mysqlWithoutTLS(t *testing.T) (*net.TCPAddr, <-chan bool) {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	rejected := make(chan bool, 1)
	go func() {
		defer close(rejected)
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
			return
		}
		const greeting = "\x0a8.0.0\x00" + // protocol and server version
			"\x01\x00\x00\x00abcdefgh\x00" + // connection ID and first salt
			"\x00\x82\x2d\x02\x00\x08\x00\x15" + // capabilities, charset, status, salt length
			"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" +
			"ijklmnopqrst\x00mysql_native_password\x00"
		if _, err := conn.Write(append([]byte{byte(len(greeting)), 0, 0, 0}, greeting...)); err != nil {
			return
		}
		var response [1]byte
		n, err := conn.Read(response[:])
		rejected <- n == 0 && err == io.EOF
	}()
	return listener.Addr().(*net.TCPAddr), rejected
}

func TestWizardRequiresDBTLS(t *testing.T) {
	t.Run("new setup", func(t *testing.T) {
		wiz := newTestWizard(t)
		wiz.RequireDBTLS = true

		page := httptest.NewRecorder()
		wiz.Index(page, httptest.NewRequest(http.MethodGet, "/install?step=db", nil))
		if !strings.Contains(page.Body.String(), `name="tls" type="checkbox" value="1" checked disabled`) {
			t.Fatal("the database step did not show TLS as required")
		}

		addr, rejected := mysqlWithoutTLS(t)
		form := url.Values{
			"host": {addr.IP.String()}, "port": {strconv.Itoa(addr.Port)},
			"name": {"panel"}, "user": {"wizard"}, "password": {"test"},
		}
		req := httptest.NewRequest(http.MethodPost, "/install/db", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		response := httptest.NewRecorder()
		wiz.DBSubmit(response, req)
		if !strings.Contains(response.Body.String(), mysql.ErrNoTLS.Error()) {
			t.Fatalf("expected the initial DB check to require TLS, got HTTP %d", response.Code)
		}
		if !<-rejected {
			t.Fatal("initial DB check did not close the connection before authentication")
		}
		if wiz.DB() != nil || wiz.State.Get().DB != nil {
			t.Fatal("a failed TLS check must not open a pool or save credentials")
		}
	})

	t.Run("boot with saved TLS off", func(t *testing.T) {
		wiz := newTestWizard(t)
		wiz.RequireDBTLS = true
		addr, rejected := mysqlWithoutTLS(t)
		cipher, err := wiz.State.Encrypt("test")
		if err != nil {
			t.Fatal(err)
		}
		state := wiz.State.Get()
		state.DB = &installstate.DBState{
			Host: addr.IP.String(), Port: addr.Port, Name: "panel", User: "wizard", PasswordCipher: cipher,
		}
		if err := wiz.State.Save(&state); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 400*time.Millisecond)
		defer cancel()
		if err := wiz.Connect(ctx); err == nil {
			t.Fatal("reconnect unexpectedly succeeded without TLS")
		}
		select {
		case closedBeforeAuth := <-rejected:
			if !closedBeforeAuth {
				t.Fatal("reconnect did not close the connection before authentication")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("test server did not observe a completed handshake attempt")
		}
		if wiz.DB() != nil || wiz.State.Get().DB.TLS {
			t.Fatal("a failed reconnect must not open a pool or mutate saved TLS settings")
		}
	})
}
