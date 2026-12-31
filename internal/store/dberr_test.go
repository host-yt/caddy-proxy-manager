package store

import (
	"errors"
	"testing"
)

func TestConstraintErrorsBothDrivers(t *testing.T) {
	for _, m := range []string{
		"Error 1062 (23000): Duplicate entry 'a' for key 'email'",
		"constraint failed: UNIQUE constraint failed: users.email (2067)",
	} {
		if !IsDuplicate(errors.New(m)) {
			t.Errorf("duplicate not detected: %s", m)
		}
	}
	for _, m := range []string{
		"Error 1451 (23000): Cannot delete or update a parent row: a foreign key constraint fails",
		"constraint failed: FOREIGN KEY constraint failed (787)",
	} {
		if !IsForeignKey(errors.New(m)) {
			t.Errorf("foreign key not detected: %s", m)
		}
	}
}
