package backup

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func TestFTPOperationConnDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	socket, peer := net.Pipe()
	defer peer.Close()
	conn, err := bindFTPConn(ctx, socket)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	done := make(chan error, 1)
	go func() {
		_, err := conn.Read(make([]byte, 1))
		done <- err
	}()
	select {
	case err := <-done:
		// The socket deadline and cancellation callback can race.
		var netErr net.Error
		if !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.ErrClosedPipe) &&
			!(errors.As(err, &netErr) && netErr.Timeout()) {
			t.Fatalf("expected deadline or closed socket, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("socket read outlived the operation deadline")
	}
}

func TestFTPOperationConnCancelTLS(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	socket, peer := net.Pipe()
	defer peer.Close()
	conn, err := bindFTPConn(ctx, socket)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	client := tls.Client(conn, &tls.Config{ServerName: "backup.example", MinVersion: tls.VersionTLS12})
	done := make(chan error, 1)
	go func() { done <- client.Handshake() }()
	if err := peer.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := peer.Read(make([]byte, 1)); err != nil {
		t.Fatalf("TLS handshake did not start: %v", err)
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("TLS handshake succeeded on a canceled socket")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("canceling the operation did not interrupt TLS I/O")
	}
}
