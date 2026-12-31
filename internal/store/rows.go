package store

import (
	"context"
	"database/sql"
	"errors"
)

// Matched reports whether an UPDATE by primary key found its row. MySQL counts
// changed rows, so a no-op update reports 0 for a row that exists.
// table must be a constant, never request input.
func Matched(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, res sql.Result, table string, id int64) (bool, error) {
	n, err := res.RowsAffected()
	if err != nil || n > 0 {
		return n > 0, err
	}
	var one int
	err = q.QueryRowContext(ctx, "SELECT 1 FROM "+table+" WHERE id=?", id).Scan(&one) //nolint:gosec // constant table name
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}
