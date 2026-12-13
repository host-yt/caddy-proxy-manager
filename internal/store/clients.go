package store

import (
	"context"
	"database/sql"
)

// DeleteClientLogin deletes a customer login and cascades to its client record.
// Administrative self-clients also reference users, so check the linked user's
// role in the delete itself to prevent a concurrent role change from bypassing it.
func DeleteClientLogin(ctx context.Context, db *sql.DB, userID int64) (bool, error) {
	res, err := db.ExecContext(ctx, "DELETE FROM users WHERE id = ? AND role = 'client'", userID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}
