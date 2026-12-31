package store

import "strings"

// IsDuplicate reports a unique-key violation on MySQL or SQLite.
func IsDuplicate(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "Duplicate entry") || strings.Contains(msg, "UNIQUE constraint failed")
}

// IsForeignKey reports a foreign-key violation on MySQL or SQLite.
func IsForeignKey(err error) bool {
	return strings.Contains(strings.ToLower(err.Error()), "foreign key constraint")
}
