package handlers

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
)

func TestRecoveryCodeSingleUseUnderConcurrency(t *testing.T) {
	db := openTestDBHandlers(t)
	uid, cleanup := insertPendingTOTPUser(t, db, "x")
	defer cleanup()
	hash, err := auth.HashPassword("abcd-efgh-ijkl-mnop")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO recovery_codes (user_id, code_hash) VALUES (?, ?)", uid, hash); err != nil {
		t.Fatal(err)
	}
	var wins atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(ip string) {
			defer wg.Done()
			if tryRecoveryCode(context.Background(), auth.PanelPasswords, ip, db, uid, "abcd-efgh-ijkl-mnop") == nil {
				wins.Add(1)
			}
		}(fmt.Sprintf("192.0.2.%d", i+1))
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("recovery code redeemed %d times, want 1", wins.Load())
	}
}
