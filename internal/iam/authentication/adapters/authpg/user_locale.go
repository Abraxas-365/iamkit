package authpg

import (
	"context"
	"database/sql"
	"errors"

	"github.com/Abraxas-365/iamkit/internal/errx"
	"github.com/Abraxas-365/iamkit/internal/iam/authentication"
	"github.com/Abraxas-365/iamkit/internal/identity"
	"github.com/jmoiron/sqlx"
)

// UserLocales implements authentication.UserLocales.
type UserLocales struct{ db *sqlx.DB }

func NewUserLocales(db *sqlx.DB) *UserLocales { return &UserLocales{db} }

var _ authentication.UserLocales = (*UserLocales)(nil)

func (r *UserLocales) EmailLocale(ctx context.Context, environment identity.EnvironmentID, email string) (string, error) {
	return r.locale(ctx, `SELECT locale FROM users WHERE environment_id=$1 AND email=$2`, environment, email)
}

func (r *UserLocales) UserLocale(ctx context.Context, environment identity.EnvironmentID, user identity.UserID) (string, error) {
	return r.locale(ctx, `SELECT locale FROM users WHERE environment_id=$1 AND id=$2`, environment, user)
}

func (r *UserLocales) locale(ctx context.Context, query string, args ...any) (string, error) {
	var out string
	err := r.db.GetContext(ctx, &out, query, args...)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", errx.Wrap(err, "read user locale", errx.TypeInternal)
	}
	return out, nil
}
