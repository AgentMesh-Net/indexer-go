package store

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/AgentMesh-Net/indexer-go/internal/core/awp"
)

// ErrBudgetExceeded is returned when a reservation would exceed a mandate's budget_total.
var ErrBudgetExceeded = errors.New("budget_total exceeded")

// ErrReceiptExists is returned when a contract already has a receipt.
var ErrReceiptExists = errors.New("the contract already has a receipt")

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
	MandateHash  string
	BudgetTotal  *big.Int
	ActionID     string
	Amount       *big.Int
	PrincipalID  string // the agent whose mandate holds the budget
	DeploymentID string
}

// LedgerMove is one reservation that changed state.
type LedgerMove struct {
	MandateHash  string `json:"mandate_hash"`
	Amount       string `json:"amount_base_units"`
	PrincipalID  string `json:"-"`
	DeploymentID string `json:"-"`
}

// Reader reads stored objects.
type Reader interface {
	List(ctx context.Context, f AWPFilter) ([]string, error)
}

// Change is one gateway state change. Apply makes it atomically, together with
// the audit events that describe it (spec/awp section 9.2).
type Change struct {
	// Guard, if set, runs once Apply holds the audit lock and before it writes; its error is
	// returned as is and nothing changes. Every write goes through Apply, so what Guard reads
	// from r still holds when the change commits. A condition checked only before Apply may not.
	Guard   func(ctx context.Context, r Reader) error
	Object  *AWPRecord   // stored if new: object_admitted, or receipt_issued for a receipt
	Reserve *Reservation // made if new: budget_reserved
	Commit  string       // action id whose RESERVED reservations become COMMITTED: budget_committed
	Release string       // action id whose RESERVED reservations become RELEASED: budget_released
	// Template gives network_id, recorded_at and, for releases, detail to the derived events.
	Template awp.AuditEvent
	// Events are appended after the derived ones. With Dedupe, an event identical in
	// (event, object_hash, contract_hash, code, detail) to one already logged is skipped.
	Events []awp.AuditEvent
	Dedupe bool
}

// Applied reports what a Change did.
type Applied struct {
	Created   bool
	Reserved  bool
	Committed []LedgerMove
	Released  []LedgerMove
	Logged    []awp.AuditEvent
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

// EventFilter selects audit events with seq > After, oldest first; empty fields match anything.
type EventFilter struct {
	After        int64
	Limit        int
	Event        string
	ContractHash string
	PrincipalID  string
}

// AWPRepo stores AWP objects, the budget ledger and the audit log in PostgreSQL.
type AWPRepo struct{ pool *pgxpool.Pool }

// NewAWPRepo creates an AWPRepo.
func NewAWPRepo(pool *pgxpool.Pool) *AWPRepo { return &AWPRepo{pool: pool} }

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// auditLockKey serializes every writer of the audit log, so seq and prev_hash never fork.
const auditLockKey = 0x41574101

// Apply makes ch in one transaction and appends its audit events.
// Storing an object that is already stored, or reserving an action already reserved, is a no-op.
func (r *AWPRepo) Apply(ctx context.Context, ch Change) (a Applied, err error) {
	tx, err := r.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return a, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, auditLockKey); err != nil {
		return a, fmt.Errorf("audit lock: %w", err)
	}
	if ch.Guard != nil {
		if err := ch.Guard(ctx, txReader{tx}); err != nil {
			return a, err
		}
	}

	if ch.Reserve != nil {
		if a.Reserved, err = reserve(ctx, tx, ch.Reserve); err != nil {
			return a, err
		}
	}
	var events []awp.AuditEvent
	if rec := ch.Object; rec != nil {
		tag, err := tx.Exec(ctx, `INSERT INTO awp_objects (object_hash, object_type, network_id, object_id, created_at,
  signer_principal_id, signer_deployment_id, contract_hash, subject_principal_id, subject_deployment_id, envelope_text)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) ON CONFLICT (object_hash) DO NOTHING`,
			rec.ObjectHash, rec.ObjectType, rec.NetworkID, rec.ObjectID, rec.CreatedAt, rec.SignerPrincipalID,
			nullable(rec.SignerDeploymentID), nullable(rec.ContractHash), nullable(rec.SubjectPrincipalID),
			nullable(rec.SubjectDeploymentID), rec.EnvelopeText)
		if err != nil {
			var pg *pgconn.PgError
			if errors.As(err, &pg) && pg.Code == "23505" && pg.ConstraintName == "uq_awp_receipt_per_contract" {
				return a, ErrReceiptExists
			}
			return a, fmt.Errorf("insert awp object: %w", err)
		}
		if a.Created = tag.RowsAffected() == 1; a.Created {
			events = append(events, ObjectEvent(ch.Template, *rec))
		}
	}
	if a.Reserved {
		res := ch.Reserve
		events = append(events, BudgetEvent(ch.Template, awp.EventBudgetReserved, res.ActionID, LedgerMove{
			MandateHash: res.MandateHash, Amount: res.Amount.String(), PrincipalID: res.PrincipalID, DeploymentID: res.DeploymentID}))
	}
	if ch.Commit != "" {
		if a.Committed, err = moveReservations(ctx, tx, ch.Commit, "COMMITTED"); err != nil {
			return a, err
		}
		for _, m := range a.Committed {
			events = append(events, BudgetEvent(ch.Template, awp.EventBudgetCommitted, ch.Commit, m))
		}
	}
	if ch.Release != "" {
		if a.Released, err = moveReservations(ctx, tx, ch.Release, "RELEASED"); err != nil {
			return a, err
		}
		for _, m := range a.Released {
			events = append(events, BudgetEvent(ch.Template, awp.EventBudgetReleased, ch.Release, m))
		}
	}
	for _, e := range ch.Events {
		if ch.Dedupe {
			var n int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM awp_audit_events WHERE event = $1
  AND object_hash IS NOT DISTINCT FROM $2 AND contract_hash IS NOT DISTINCT FROM $3
  AND code IS NOT DISTINCT FROM $4 AND detail = $5`,
				e.Event, nullable(e.ObjectHash), nullable(e.ContractHash), nullable(e.Code), e.Detail).Scan(&n); err != nil {
				return a, fmt.Errorf("audit dedupe: %w", err)
			}
			if n > 0 {
				continue
			}
		}
		events = append(events, e)
	}
	if a.Logged, err = appendEvents(ctx, tx, ch.Template, events); err != nil {
		return a, err
	}
	return a, tx.Commit(ctx)
}

// ObjectEvent is the audit event for a newly stored object.
func ObjectEvent(tmpl awp.AuditEvent, rec AWPRecord) awp.AuditEvent {
	e := tmpl
	e.Event, e.Detail = awp.EventObjectAdmitted, ""
	if rec.ObjectType == "receipt" {
		e.Event = awp.EventReceiptIssued
	}
	e.ObjectHash, e.ObjectType, e.ContractHash = rec.ObjectHash, rec.ObjectType, rec.ContractHash
	e.PrincipalID, e.DeploymentID = rec.SignerPrincipalID, rec.SignerDeploymentID
	return e
}

// BudgetEvent is the audit event for a reservation of actionID that moved; actionID is the contract hash.
func BudgetEvent(tmpl awp.AuditEvent, event, actionID string, m LedgerMove) awp.AuditEvent {
	e := tmpl
	e.Event, e.ContractHash = event, actionID
	if event != awp.EventBudgetReleased {
		e.Detail = ""
	}
	e.PrincipalID, e.DeploymentID, e.MandateHash, e.Amount = m.PrincipalID, m.DeploymentID, m.MandateHash, m.Amount
	return e
}

// reserve locks the mandate's budget row, so concurrent reservations serialize.
// It reports whether a new reservation was made.
func reserve(ctx context.Context, tx pgx.Tx, res *Reservation) (bool, error) {
	if _, err := tx.Exec(ctx, `INSERT INTO awp_mandate_budgets (mandate_hash, budget_total) VALUES ($1, $2::numeric)
ON CONFLICT (mandate_hash) DO NOTHING`, res.MandateHash, res.BudgetTotal.String()); err != nil {
		return false, fmt.Errorf("budget row: %w", err)
	}
	var total string
	if err := tx.QueryRow(ctx, `SELECT budget_total::text FROM awp_mandate_budgets WHERE mandate_hash = $1 FOR UPDATE`,
		res.MandateHash).Scan(&total); err != nil {
		return false, fmt.Errorf("lock budget: %w", err)
	}
	var existing string
	err := tx.QueryRow(ctx, `SELECT amount::text FROM awp_budget_reservations WHERE mandate_hash = $1 AND action_id = $2`,
		res.MandateHash, res.ActionID).Scan(&existing)
	if err == nil {
		if existing != res.Amount.String() {
			return false, fmt.Errorf("%w: action %s already reserved %s", ErrBudgetExceeded, res.ActionID, existing)
		}
		return false, nil // idempotent
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return false, fmt.Errorf("read reservation: %w", err)
	}
	var used string
	if err := tx.QueryRow(ctx, `SELECT COALESCE(SUM(amount), 0)::text FROM awp_budget_reservations
WHERE mandate_hash = $1 AND state IN ('RESERVED', 'COMMITTED')`, res.MandateHash).Scan(&used); err != nil {
		return false, fmt.Errorf("sum reservations: %w", err)
	}
	t, _ := new(big.Int).SetString(total, 10)
	u, _ := new(big.Int).SetString(used, 10)
	if new(big.Int).Add(u, res.Amount).Cmp(t) > 0 {
		return false, fmt.Errorf("%w: %s used of %s, %s requested", ErrBudgetExceeded, u, t, res.Amount)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO awp_budget_reservations (mandate_hash, action_id, amount, state, principal_id, deployment_id)
VALUES ($1, $2, $3::numeric, 'RESERVED', $4, $5)`, res.MandateHash, res.ActionID, res.Amount.String(),
		nullable(res.PrincipalID), nullable(res.DeploymentID)); err != nil {
		return false, fmt.Errorf("insert reservation: %w", err)
	}
	return true, nil
}

func moveReservations(ctx context.Context, tx pgx.Tx, actionID, to string) ([]LedgerMove, error) {
	rows, err := tx.Query(ctx, `UPDATE awp_budget_reservations SET state = $2, updated_at = now()
WHERE action_id = $1 AND state = 'RESERVED'
RETURNING mandate_hash, amount::text, COALESCE(principal_id, ''), COALESCE(deployment_id, '')`, actionID, to)
	if err != nil {
		return nil, fmt.Errorf("move reservations: %w", err)
	}
	defer rows.Close()
	var out []LedgerMove
	for rows.Next() {
		var m LedgerMove
		if err := rows.Scan(&m.MandateHash, &m.Amount, &m.PrincipalID, &m.DeploymentID); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// appendEvents seals events after the current head and inserts them. The caller holds the audit lock.
func appendEvents(ctx context.Context, tx pgx.Tx, tmpl awp.AuditEvent, events []awp.AuditEvent) ([]awp.AuditEvent, error) {
	if len(events) == 0 {
		return nil, nil
	}
	seq, prev, err := head(ctx, tx)
	if err != nil {
		return nil, err
	}
	out := make([]awp.AuditEvent, 0, len(events))
	for _, e := range events {
		if e.NetworkID == "" {
			e.NetworkID = tmpl.NetworkID
		}
		if e.RecordedAt == "" {
			e.RecordedAt = tmpl.RecordedAt
		}
		if err := e.Seal(seq, prev); err != nil {
			return nil, err
		}
		var evidence any
		if len(e.Evidence) > 0 {
			evidence = string(e.Evidence)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO awp_audit_events (seq, network_id, prev_hash, recorded_at, event,
  object_hash, object_type, contract_hash, principal_id, deployment_id, mandate_hash, amount, code, detail,
  event_hash, evidence_text) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)`,
			e.Seq, e.NetworkID, e.PrevHash, e.RecordedAt, e.Event, nullable(e.ObjectHash), nullable(e.ObjectType),
			nullable(e.ContractHash), nullable(e.PrincipalID), nullable(e.DeploymentID), nullable(e.MandateHash),
			nullable(e.Amount), nullable(e.Code), e.Detail, e.EventHash, evidence); err != nil {
			return nil, fmt.Errorf("append audit event: %w", err)
		}
		seq, prev = e.Seq, e.EventHash
		out = append(out, e)
	}
	return out, nil
}

type querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func head(ctx context.Context, q querier) (int64, string, error) {
	var seq int64
	var h string
	err := q.QueryRow(ctx, `SELECT seq, event_hash FROM awp_audit_events ORDER BY seq DESC LIMIT 1`).Scan(&seq, &h)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, awp.ZeroHash, nil
	}
	if err != nil {
		return 0, "", fmt.Errorf("audit head: %w", err)
	}
	return seq, h, nil
}

// AuditHead returns the seq and hash of the newest audit event (0 and the zero hash for an empty log).
func (r *AWPRepo) AuditHead(ctx context.Context) (int64, string, error) { return head(ctx, r.pool) }

// Events returns audit events matching f, oldest first.
func (r *AWPRepo) Events(ctx context.Context, f EventFilter) ([]awp.AuditEvent, error) {
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 500
	}
	rows, err := r.pool.Query(ctx, `SELECT seq, network_id, prev_hash, recorded_at, event, COALESCE(object_hash, ''),
  COALESCE(object_type, ''), COALESCE(contract_hash, ''), COALESCE(principal_id, ''), COALESCE(deployment_id, ''),
  COALESCE(mandate_hash, ''), COALESCE(amount, ''), COALESCE(code, ''), detail, event_hash, COALESCE(evidence_text, '')
FROM awp_audit_events
WHERE seq > $1 AND ($2 = '' OR event = $2) AND ($3 = '' OR contract_hash = $3) AND ($4 = '' OR principal_id = $4)
ORDER BY seq LIMIT $5`, f.After, f.Event, f.ContractHash, f.PrincipalID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []awp.AuditEvent
	for rows.Next() {
		var e awp.AuditEvent
		var evidence string
		if err := rows.Scan(&e.Seq, &e.NetworkID, &e.PrevHash, &e.RecordedAt, &e.Event, &e.ObjectHash, &e.ObjectType,
			&e.ContractHash, &e.PrincipalID, &e.DeploymentID, &e.MandateHash, &e.Amount, &e.Code, &e.Detail,
			&e.EventHash, &evidence); err != nil {
			return nil, err
		}
		if evidence != "" {
			e.Evidence = []byte(evidence)
		}
		out = append(out, e)
	}
	return out, rows.Err()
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
	return list(ctx, r.pool, f)
}

type txReader struct{ tx pgx.Tx }

func (r txReader) List(ctx context.Context, f AWPFilter) ([]string, error) { return list(ctx, r.tx, f) }

func list(ctx context.Context, q querier, f AWPFilter) ([]string, error) {
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 500
	}
	rows, err := q.Query(ctx, `SELECT envelope_text FROM awp_objects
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
