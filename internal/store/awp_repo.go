package store

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrBudgetExceeded is returned when a reservation would exceed a mandate's budget_total.
var ErrBudgetExceeded = errors.New("budget_total exceeded")

// AWPRecord is one stored AWP envelope with the columns used for lookups.
type AWPRecord struct {
	ObjectHash          string
	ObjectType          string
	NetworkID           string
	ObjectID            string
	CreatedAt           time.Time
	SignerPrincipalID   string
	SignerDeploymentID  string
	ContractHash        string
	SubjectPrincipalID  string
	SubjectDeploymentID string
	EnvelopeText        string
}

// Reservation reserves amount against a mandate's budget for one action.
type Reservation struct {
	MandateHash string
	BudgetTotal *big.Int
	ActionID    string
	Amount      *big.Int
}

// AWPFilter selects stored objects; empty fields match anything.
type AWPFilter struct {
	ObjectType          string
	ContractHash        string
	SubjectPrincipalID  string
	SubjectDeploymentID string
	NetworkID           string
	Limit               int
}

// AWPRepo stores AWP objects and the budget ledger in PostgreSQL.
type AWPRepo struct{ pool *pgxpool.Pool }

// NewAWPRepo creates an AWPRepo.
func NewAWPRepo(pool *pgxpool.Pool) *AWPRepo { return &AWPRepo{pool: pool} }

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// Insert stores rec and, if given, makes res in the same transaction.
// Inserting an object that is already stored is a no-op and returns created=false.
func (r *AWPRepo) Insert(ctx context.Context, rec AWPRecord, res *Reservation) (created bool, err error) {
	tx, err := r.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	if res != nil {
		if err := reserve(ctx, tx, res); err != nil {
			return false, err
		}
	}
	tag, err := tx.Exec(ctx, `INSERT INTO awp_objects (object_hash, object_type, network_id, object_id, created_at,
  signer_principal_id, signer_deployment_id, contract_hash, subject_principal_id, subject_deployment_id, envelope_text)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) ON CONFLICT (object_hash) DO NOTHING`,
		rec.ObjectHash, rec.ObjectType, rec.NetworkID, rec.ObjectID, rec.CreatedAt, rec.SignerPrincipalID,
		nullable(rec.SignerDeploymentID), nullable(rec.ContractHash), nullable(rec.SubjectPrincipalID),
		nullable(rec.SubjectDeploymentID), rec.EnvelopeText)
	if err != nil {
		return false, fmt.Errorf("insert awp object: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// reserve locks the mandate's budget row, so concurrent reservations serialize.
func reserve(ctx context.Context, tx pgx.Tx, res *Reservation) error {
	if _, err := tx.Exec(ctx, `INSERT INTO awp_mandate_budgets (mandate_hash, budget_total) VALUES ($1, $2::numeric)
ON CONFLICT (mandate_hash) DO NOTHING`, res.MandateHash, res.BudgetTotal.String()); err != nil {
		return fmt.Errorf("budget row: %w", err)
	}
	var total string
	if err := tx.QueryRow(ctx, `SELECT budget_total::text FROM awp_mandate_budgets WHERE mandate_hash = $1 FOR UPDATE`,
		res.MandateHash).Scan(&total); err != nil {
		return fmt.Errorf("lock budget: %w", err)
	}
	var existing string
	err := tx.QueryRow(ctx, `SELECT amount::text FROM awp_budget_reservations WHERE mandate_hash = $1 AND action_id = $2`,
		res.MandateHash, res.ActionID).Scan(&existing)
	if err == nil {
		if existing != res.Amount.String() {
			return fmt.Errorf("%w: action %s already reserved %s", ErrBudgetExceeded, res.ActionID, existing)
		}
		return nil // idempotent
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("read reservation: %w", err)
	}
	var used string
	if err := tx.QueryRow(ctx, `SELECT COALESCE(SUM(amount), 0)::text FROM awp_budget_reservations
WHERE mandate_hash = $1 AND state IN ('RESERVED', 'COMMITTED')`, res.MandateHash).Scan(&used); err != nil {
		return fmt.Errorf("sum reservations: %w", err)
	}
	t, _ := new(big.Int).SetString(total, 10)
	u, _ := new(big.Int).SetString(used, 10)
	if new(big.Int).Add(u, res.Amount).Cmp(t) > 0 {
		return fmt.Errorf("%w: %s used of %s, %s requested", ErrBudgetExceeded, u, t, res.Amount)
	}
	_, err = tx.Exec(ctx, `INSERT INTO awp_budget_reservations (mandate_hash, action_id, amount, state)
VALUES ($1, $2, $3::numeric, 'RESERVED')`, res.MandateHash, res.ActionID, res.Amount.String())
	return err
}

// CommitReservations moves every RESERVED reservation for actionID to COMMITTED.
func (r *AWPRepo) CommitReservations(ctx context.Context, actionID string) error {
	_, err := r.pool.Exec(ctx, `UPDATE awp_budget_reservations SET state = 'COMMITTED', updated_at = now()
WHERE action_id = $1 AND state = 'RESERVED'`, actionID)
	return err
}

// Used returns the reserved plus committed amount of a mandate.
func (r *AWPRepo) Used(ctx context.Context, mandateHash string) (*big.Int, error) {
	var used string
	if err := r.pool.QueryRow(ctx, `SELECT COALESCE(SUM(amount), 0)::text FROM awp_budget_reservations
WHERE mandate_hash = $1 AND state IN ('RESERVED', 'COMMITTED')`, mandateHash).Scan(&used); err != nil {
		return nil, err
	}
	n, _ := new(big.Int).SetString(used, 10)
	return n, nil
}

// Get returns the stored envelope text for an object hash.
func (r *AWPRepo) Get(ctx context.Context, hash string) (string, error) {
	var text string
	err := r.pool.QueryRow(ctx, `SELECT envelope_text FROM awp_objects WHERE object_hash = $1`, hash).Scan(&text)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	return text, err
}

// List returns envelope texts matching f, newest first.
func (r *AWPRepo) List(ctx context.Context, f AWPFilter) ([]string, error) {
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 500
	}
	rows, err := r.pool.Query(ctx, `SELECT envelope_text FROM awp_objects
WHERE ($1 = '' OR object_type = $1) AND ($2 = '' OR contract_hash = $2)
  AND ($3 = '' OR subject_principal_id = $3) AND ($4 = '' OR subject_deployment_id = $4)
  AND ($5 = '' OR network_id = $5)
ORDER BY created_at DESC, object_hash LIMIT $6`,
		f.ObjectType, f.ContractHash, f.SubjectPrincipalID, f.SubjectDeploymentID, f.NetworkID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}
