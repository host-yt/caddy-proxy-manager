package wafevents

import (
	"database/sql"
	"testing"
)

func TestDeleteForRouteRejectsNonpositiveIDs(t *testing.T) {
	s := New(func() *sql.DB {
		t.Fatal("invalid route ID reached the database")
		return nil
	})
	for _, id := range []int64{-1, 0} {
		if n, err := s.DeleteForRoute(t.Context(), id); n != 0 || err == nil {
			t.Errorf("DeleteForRoute(%d) = (%d, %v), want zero rows and an error", id, n, err)
		}
	}
}
