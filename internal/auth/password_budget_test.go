package auth

import (
	"context"
	"fmt"
	"testing"
	"testing/synctest"
	"time"
)

func TestInteractivePasswordBudget(t *testing.T) {
	if PanelPasswords.slots == PortalPasswords.slots {
		t.Fatal("panel and portal share slots")
	}
	for procs, want := range map[int]int{1: 1, 4: 1, 8: 2, 256: 4} {
		if got := cap(newPasswordPool(procs).slots); got != want {
			t.Errorf("%d processors: %d slots, want %d", procs, got, want)
		}
	}
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		panel, portal := newPasswordPool(1), newPasswordPool(1)
		for range cap(portal.slots) {
			portal.slots <- struct{}{}
		}
		verify := func() error { return nil }
		done := make(chan error, 1)
		go func() { done <- portal.WithSlot(ctx, "2001:db8::1", verify) }()
		synctest.Wait()
		for _, pool := range []*PasswordPool{panel, portal} {
			if err := pool.WithSlot(ctx, "2001:db8::2", verify); err != ErrPasswordThrottled {
				t.Fatalf("second waiter in the same /64: %v", err)
			}
		}
		if err := panel.WithSlot(ctx, "2001:db8:0:1::1", verify); err != nil {
			t.Fatalf("saturated portal blocked panel: %v", err)
		}
		time.Sleep(time.Second)
		<-portal.slots
		if err := <-done; err != nil {
			t.Fatalf("legitimate waiter: %v", err)
		}
		if err := panel.WithSlot(ctx, "2001:db8::2", verify); err != nil {
			t.Fatalf("client guard leaked: %v", err)
		}
	})
}

func TestPasswordSlotDeadlineAndCleanup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pool := newPasswordPool(2)
		for range cap(pool.slots) {
			pool.slots <- struct{}{}
		}
		ctx := context.Background()
		const calls = 50
		results := make(chan error, calls)
		start := time.Now()
		for i := range calls {
			go func() {
				hash := ""
				if i%2 == 0 {
					hash = "invalid"
				}
				results <- pool.VerifyPasswordBounded(ctx, fmt.Sprintf("192.0.2.%d", i), hash, "test")
			}()
		}
		for range calls {
			if err := <-results; err != ErrPasswordThrottled {
				t.Fatalf("full pool: %v", err)
			}
		}
		if elapsed := time.Since(start); elapsed < 2*time.Second || elapsed > 3*time.Second {
			t.Fatalf("unexpected wait %v", elapsed)
		}
		short, cancel := context.WithTimeout(ctx, time.Millisecond)
		defer cancel()
		start = time.Now()
		if err := pool.VerifyPasswordBounded(short, "192.0.2.1", "", "pw"); err != ErrPasswordThrottled || time.Since(start) != time.Millisecond {
			t.Fatalf("handler deadline: %v after %v", err, time.Since(start))
		}
		<-pool.slots
		if err := pool.WithSlot(ctx, "192.0.2.1", func() error {
			if err := pool.VerifyPasswordBounded(ctx, "::ffff:192.0.2.1", "invalid", "pw"); err != ErrPasswordThrottled {
				t.Fatalf("concurrent IPv4-mapped client: %v", err)
			}
			return nil
		}); err != nil {
			t.Fatalf("timed-out client still blocked: %v", err)
		}
	})
}
