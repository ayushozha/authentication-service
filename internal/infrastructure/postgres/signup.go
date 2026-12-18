package postgres

import (
	"context"
	"database/sql"
)

type signupTxKey struct{}
type signupWriter interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func signupExecutor(ctx context.Context, db *sql.DB) signupWriter {
	if tx, ok := ctx.Value(signupTxKey{}).(*sql.Tx); ok {
		return tx
	}
	return db
}

// Keep user, refresh session and verification token atomic without holding a connection during bcrypt.
func (r *UserRepo) WithSignupTransaction(ctx context.Context, save func(context.Context) error) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := save(context.WithValue(ctx, signupTxKey{}, tx)); err != nil {
		return err
	}
	return tx.Commit()
}
