package backup

import (
	"context"
	"net"
	"testing"
	"testing/synctest"
	"time"
)

func TestBindConnContextCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, peer := net.Pipe()
		defer peer.Close()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		bound, err := bindConnContext(ctx, conn)
		if err != nil {
			t.Fatal(err)
		}
		defer bound.Close()

		done := make(chan error, 1)
		go func() {
			_, err := bound.Read(make([]byte, 1))
			done <- err
		}()
		synctest.Wait()
		cancel()
		synctest.Wait()
		select {
		case err := <-done:
			if err == nil {
				t.Fatal("read succeeded after cancellation")
			}
		default:
			t.Fatal("read still blocked after cancellation")
		}
	})
}

func TestBindConnContextDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, peer := net.Pipe()
		defer peer.Close()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		bound, err := bindConnContext(ctx, conn)
		if err != nil {
			t.Fatal(err)
		}
		defer bound.Close()

		done := make(chan error, 1)
		go func() {
			_, err := bound.Write([]byte{1})
			done <- err
		}()
		time.Sleep(time.Second)
		synctest.Wait()
		select {
		case err := <-done:
			if err == nil {
				t.Fatal("write succeeded after deadline")
			}
		default:
			t.Fatal("write still blocked after deadline")
		}
	})
}
