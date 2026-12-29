package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// GrantApproval decides and keeps the grant in one transaction.
func (p *Postgres) GrantApproval(ctx context.Context, id, decidedBy, label string, decidedAt time.Time, g Grant) (Approval, error) {
	return p.decide(ctx, id, "grant", decidedBy, label, decidedAt, &g)
}

// keepGrant writes the grant's row. The error names the approval and never the
// token: a constraint error of the driver can quote a row, so only its message
// is wrapped, and the token is in no constraint.
func keepGrant(ctx context.Context, tx *sql.Tx, id string, g Grant) error {
	_, err := tx.ExecContext(ctx,
		`INSERT INTO approval_grants (approval_id, grant_key, token, redemption_key, expires_at)
		 VALUES ($1, $2, $3, $4, $5)`,
		id, g.Key, g.Token, g.RedemptionKey, g.ExpiresAt)
	if err != nil {
		return fmt.Errorf("store: keep the grant of %q: %w", id, err)
	}
	return nil
}

// WaitingGrants reads expiry by the database's clock, so every instance agrees on
// what is still waiting. No LIMIT: see Store.
func (p *Postgres) WaitingGrants(ctx context.Context, key string) ([]Grant, error) {
	rows, err := p.db.QueryContext(ctx,
		`SELECT approval_id, grant_key, token, redemption_key, expires_at FROM approval_grants
		 WHERE grant_key = $1 AND token IS NOT NULL AND expires_at > now()
		 ORDER BY expires_at, approval_id`, key)
	if err != nil {
		return nil, fmt.Errorf("store: read waiting grants: %w", err)
	}
	defer rows.Close()
	var out []Grant
	for rows.Next() {
		var g Grant
		if err := rows.Scan(&g.ApprovalID, &g.Key, &g.Token, &g.RedemptionKey, &g.ExpiresAt); err != nil {
			return nil, fmt.Errorf("store: scan waiting grant: %w", err)
		}
		out = append(out, g)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: read waiting grants: %w", err)
	}
	return out, nil
}

// SettleGrant records state once and drops the token in the same statement.
func (p *Postgres) SettleGrant(ctx context.Context, id, state, by string, at time.Time) error {
	_, err := p.db.ExecContext(ctx,
		`UPDATE approval_grants SET token = NULL, state = $2, settled_by = NULLIF($3, ''), settled_at = $4
		 WHERE approval_id = $1 AND state IS NULL`, id, state, by, at)
	if err != nil {
		return fmt.Errorf("store: settle the grant of %q: %w", id, err)
	}
	return nil
}

// grantStatusSQL reads a grant's state by the database's clock. A use claimed by the
// token itself, presented by hand or to an instance that keeps no grants, settles no
// row, so the claim is asked for.
const grantStatusSQL = `
SELECT g.approval_id,
       COALESCE(g.state, CASE
           WHEN EXISTS (SELECT 1 FROM approval_redemptions r WHERE r.redemption_key = g.redemption_key) THEN 'redeemed'
           WHEN g.expires_at <= now() THEN 'expired'
           ELSE 'waiting' END),
       g.expires_at, g.settled_at, COALESCE(g.settled_by, '')
FROM approval_grants g`

func scanGrantStatus(row rowScanner) (GrantStatus, error) {
	var (
		s         GrantStatus
		settledAt sql.NullTime
	)
	if err := row.Scan(&s.ApprovalID, &s.State, &s.ExpiresAt, &settledAt, &s.SettledBy); err != nil {
		return GrantStatus{}, err
	}
	if settledAt.Valid {
		s.SettledAt = settledAt.Time
	}
	return s, nil
}

func (p *Postgres) GetGrant(ctx context.Context, id string) (GrantStatus, error) {
	s, err := scanGrantStatus(p.db.QueryRowContext(ctx, grantStatusSQL+` WHERE g.approval_id = $1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return GrantStatus{}, fmt.Errorf("%w: grant %s", ErrNotFound, id)
	}
	if err != nil {
		return GrantStatus{}, fmt.Errorf("store: get the grant of %q: %w", id, err)
	}
	return s, nil
}

func (p *Postgres) ListGrants(ctx context.Context) ([]GrantStatus, error) {
	rows, err := p.db.QueryContext(ctx, grantStatusSQL+` ORDER BY g.approval_id`)
	if err != nil {
		return nil, fmt.Errorf("store: list grants: %w", err)
	}
	defer rows.Close()
	var out []GrantStatus
	for rows.Next() {
		s, err := scanGrantStatus(rows)
		if err != nil {
			return nil, fmt.Errorf("store: scan grant: %w", err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: list grants: %w", err)
	}
	return out, nil
}

// PurgeGrants drops the tokens nobody can use any more, by the database's clock.
func (p *Postgres) PurgeGrants(ctx context.Context) (int64, error) {
	res, err := p.db.ExecContext(ctx,
		`UPDATE approval_grants g SET token = NULL
		 WHERE g.token IS NOT NULL AND (g.expires_at <= now()
		    OR EXISTS (SELECT 1 FROM approval_redemptions r WHERE r.redemption_key = g.redemption_key))`)
	if err != nil {
		return 0, fmt.Errorf("store: purge grants: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("store: purge grants: %w", err)
	}
	return n, nil
}
