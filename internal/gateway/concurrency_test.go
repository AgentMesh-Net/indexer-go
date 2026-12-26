package gateway

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	mrand "math/rand"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/AgentMesh-Net/indexer-go/internal/core/awp"
	"github.com/AgentMesh-Net/indexer-go/internal/store"
	"github.com/AgentMesh-Net/indexer-go/migrations"
)

// These tests race requests against each other. Each one runs on the in-memory store and,
// when AMN_TEST_DB_DSN names a Postgres database, on store.AWPRepo as well; scripts/test-postgres.sh
// starts a throwaway database and sets it. Several Gateways over one store stand for
// several requests, each with its own clock.

const testDSNEnv = "AMN_TEST_DB_DSN"

type pgStore struct {
	*store.AWPRepo
	pool *pgxpool.Pool
}

// openPG returns an AWPRepo in a schema of its own, dropped when the test ends.
func openPG(t *testing.T) Store {
	t.Helper()
	ctx := context.Background()
	raw := make([]byte, 8)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	schema := pgx.Identifier{"amn_test_" + hex.EncodeToString(raw)}.Sanitize()
	admin, err := pgx.Connect(ctx, os.Getenv(testDSNEnv))
	if err != nil {
		t.Fatalf("%s: %v", testDSNEnv, err)
	}
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	cfg, err := pgxpool.ParseConfig(os.Getenv(testDSNEnv))
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	cfg.MaxConns = 24 // more than any test's goroutines, so they meet in Postgres and not in the pool
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pool.Close()
		if _, err := admin.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Errorf("drop %s: %v", schema, err)
		}
		admin.Close(ctx) //nolint:errcheck
	})
	for i := 0; i < 2; i++ { // the indexer runs them on every start
		for _, f := range []string{"004_awp.sql", "005_awp_audit.sql"} {
			sql, err := migrations.FS.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			if err := store.RunMigrations(ctx, pool, string(sql)); err != nil {
				t.Fatalf("%s: %v", f, err)
			}
		}
	}
	return &pgStore{store.NewAWPRepo(pool), pool}
}

// eachStore runs fn on the in-memory store and on Postgres.
func eachStore(t *testing.T, fn func(t *testing.T, open func(*testing.T) Store)) {
	t.Run("memory", func(t *testing.T) { fn(t, func(*testing.T) Store { return newMem() }) })
	t.Run("postgres", func(t *testing.T) {
		if os.Getenv(testDSNEnv) == "" {
			t.Skipf("%s is not set; run scripts/test-postgres.sh", testDSNEnv)
		}
		fn(t, openPG)
	})
}

// states lists the states of the contract's reservations.
func states(t *testing.T, st Store, contract string) []string {
	t.Helper()
	if m, ok := st.(*memStore); ok {
		m.mu.Lock()
		defer m.mu.Unlock()
		return reservationStates(m, contract)
	}
	rows, err := st.(*pgStore).pool.Query(context.Background(),
		`SELECT state FROM awp_budget_reservations WHERE action_id = $1 ORDER BY mandate_hash`, contract)
	if err != nil {
		t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// checkLog verifies the whole audit log against a signed head and returns its events.
func checkLog(t *testing.T, g *Gateway) []awp.AuditEvent {
	t.Helper()
	ctx := context.Background()
	head, err := g.AuditHead(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var events []awp.AuditEvent
	for int64(len(events)) < head.Seq {
		page, err := g.AuditEvents(ctx, store.EventFilter{After: int64(len(events))})
		if err != nil || len(page) == 0 {
			t.Fatalf("audit events after %d: %d events, %v", len(events), len(page), err)
		}
		events = append(events, page...)
	}
	network, _ := g.Network()
	if err := awp.VerifyAuditLog(events, head, network); err != nil {
		t.Fatalf("audit log: %v", err)
	}
	return events
}

// hookStore calls before ahead of every Apply: after a request's own checks, before its write.
type hookStore struct {
	Store
	before func(store.Change)
}

func (h hookStore) Apply(ctx context.Context, ch store.Change) (store.Applied, error) {
	h.before(ch)
	return h.Store.Apply(ctx, ch)
}

// barrier blocks callers until n of them have arrived.
type barrier struct {
	mu   sync.Mutex
	left int
	open chan struct{}
}

func newBarrier(n int) *barrier { return &barrier{left: n, open: make(chan struct{})} }

func (b *barrier) wait(t *testing.T) {
	b.mu.Lock()
	if b.left--; b.left == 0 {
		close(b.open)
	}
	b.mu.Unlock()
	select {
	case <-b.open:
	case <-time.After(20 * time.Second):
		t.Error("the requests never met: at least one did not reach its write")
	}
}

// inParallel runs fn(0) … fn(n-1) at once and waits for all of them.
func inParallel(n int, fn func(i int)) {
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			fn(i)
		}(i)
	}
	close(start)
	wg.Wait()
}

func only(t *testing.T, got []string, want string) {
	t.Helper()
	if len(got) != 1 || got[0] != want {
		t.Fatalf("reservation states %v, want [%s]", got, want)
	}
}

// Requests for one contract's receipt that all pass their checks before any of them
// writes: one receipt is stored, and every caller gets it.
func TestConcurrentReceiptRequests(t *testing.T) {
	eachStore(t, func(t *testing.T, open func(*testing.T) Store) {
		ctx := context.Background()
		st := open(t)
		c := &clock{t: at("2026-12-01T00:00:00Z")}
		g := newGateway(t, st, stubPay{ok: true}, c)
		h := submitChain(t, g, c, loadValidChain(t))
		req := ReceiptRequest{ContractHash: h["contract"], DeliveryHash: h["delivery"], VerificationHash: h["verification"],
			TxRef: "8453:0x" + strings.Repeat("ab", 32)}

		const n = 12
		met := newBarrier(n)
		gates := make([]*Gateway, n)
		for i := range gates {
			// Pairs share a clock, so some requests sign the same receipt and others different ones.
			ci := &clock{t: at("2026-12-12T12:00:00Z").Add(time.Duration(i/2) * time.Second)}
			gates[i] = newGateway(t, hookStore{st, func(ch store.Change) {
				if ch.Commit != "" {
					met.wait(t)
				}
			}}, stubPay{ok: true}, ci)
		}
		hashes, bundles, errs := make([]string, n), make([]BundleJSON, n), make([]error, n)
		inParallel(n, func(i int) { hashes[i], bundles[i], errs[i] = gates[i].IssueReceipt(ctx, req) })

		for i := range gates {
			if errs[i] != nil || hashes[i] != hashes[0] {
				t.Fatalf("request %d: receipt %s, %v; request 0 got %s", i, hashes[i], errs[i], hashes[0])
			}
			raw, _ := json.Marshal(bundles[i])
			b, err := awp.ParseBundle(raw)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := b.VerifyReceipt(hashes[i], func(awp.Obj, awp.Obj, string) bool { return true }); err != nil {
				t.Fatalf("request %d: its bundle does not verify: %v", i, err)
			}
		}
		stored, err := st.List(ctx, store.AWPFilter{ObjectType: "receipt", ContractHash: h["contract"]})
		if err != nil || len(stored) != 1 {
			t.Fatalf("%d receipts stored, %v", len(stored), err)
		}
		only(t, states(t, st, h["contract"]), "COMMITTED")
		if ev := countEvents(checkLog(t, g)); ev[awp.EventReceiptIssued] != 1 || ev[awp.EventBudgetCommitted] != 1 || ev[awp.EventReceiptRefused] != 0 {
			t.Fatalf("events %v", ev)
		}
	})
}

// lapseRace is a delivered contract whose review window is about to close, with a
// verification that accepts the delivery at the last moment.
type lapseRace struct {
	st     Store
	c      *clock
	h      map[string]string
	accept []byte
	closed time.Time // the first moment a lapse is possible
}

func newLapseRace(t *testing.T, st Store) *lapseRace {
	t.Helper()
	objs := loadValidChain(t)
	r := &lapseRace{st: st, c: &clock{t: at("2026-12-01T00:00:00Z")}, closed: at("2026-12-13T00:05:01Z")}
	r.h = submitExcept(t, r.gateway(t, nil), r.c, objs, "verification")
	r.accept = resign(t, byName(objs)["verification"], "verifier", func(e awp.Obj) {
		e["created_at"] = "2026-12-13T00:00:00Z"
		e["payload"].(awp.Obj)["checked_at"] = "2026-12-13T00:00:00Z" // review_due_at
	})
	r.c.set(r.closed.Add(-2 * time.Second))
	return r
}

func (r *lapseRace) gateway(t *testing.T, before func(store.Change)) *Gateway {
	t.Helper()
	st := r.st
	if before != nil {
		st = hookStore{r.st, before}
	}
	return newGateway(t, st, stubPay{ok: true, status: EscrowNone}, r.c)
}

func (r *lapseRace) release(g *Gateway) (ReleaseResult, error) {
	return g.ReleaseBudget(context.Background(), ReleaseRequest{ContractHash: r.h["contract"]})
}

func (r *lapseRace) receipt(g *Gateway, verification string) error {
	_, _, err := g.IssueReceipt(context.Background(), ReceiptRequest{ContractHash: r.h["contract"], DeliveryHash: r.h["delivery"],
		VerificationHash: verification, TxRef: "8453:0x" + strings.Repeat("ab", 32)})
	return err
}

// A verification is admitted after a release looked for one and before the release writes.
// The delivery counts as accepted, so the budget must stay reserved for the receipt.
func TestAcceptanceBeatsLapseRelease(t *testing.T) {
	eachStore(t, func(t *testing.T, open func(*testing.T) Store) {
		r := newLapseRace(t, open(t))
		g := r.gateway(t, nil)
		r.c.set(r.closed)
		var vh string
		racing := r.gateway(t, func(ch store.Change) {
			if ch.Release == "" {
				return
			}
			r.c.set(r.closed.Add(-2 * time.Second)) // another request, admitted just in time
			var err error
			if vh, err = g.Submit(context.Background(), r.accept); err != nil {
				t.Errorf("verification: %v", err)
			}
			r.c.set(r.closed)
		})
		if res, err := r.release(racing); codeOf(err) != awp.CodeReleaseRefused {
			t.Errorf("release: %+v, %v; want %s", res, err, awp.CodeReleaseRefused)
		}
		only(t, states(t, r.st, r.h["contract"]), "RESERVED")
		if err := r.receipt(g, vh); err != nil {
			t.Fatalf("receipt: %v", err)
		}
		only(t, states(t, r.st, r.h["contract"]), "COMMITTED")
		checkLog(t, g)
	})
}

// A verification passes its clock check in time, but the contract lapses and its budget
// is released before the verification is stored. Admitting it would allow a receipt for a
// contract whose budget was already given back.
func TestLapseReleaseBeatsAcceptance(t *testing.T) {
	eachStore(t, func(t *testing.T, open func(*testing.T) Store) {
		r := newLapseRace(t, open(t))
		g := r.gateway(t, nil)
		slow := r.gateway(t, func(ch store.Change) {
			if ch.Object == nil || ch.Object.ObjectType != "verification" {
				return
			}
			r.c.set(r.closed)
			if res, err := r.release(g); err != nil || len(res.Released) != 1 {
				t.Errorf("release: %+v, %v", res, err)
			}
		})
		if _, err := slow.Submit(context.Background(), r.accept); codeOf(err) != awp.CodeBadObject {
			t.Errorf("verification: %v; want %s", err, awp.CodeBadObject)
		}
		only(t, states(t, r.st, r.h["contract"]), "RELEASED")
		if ev := countEvents(checkLog(t, g)); ev[awp.EventBudgetReleased] != 1 || ev[awp.EventObjectRefused] != 1 {
			t.Fatalf("events %v", ev)
		}
		accepted, err := r.st.List(context.Background(), store.AWPFilter{ObjectType: "verification", ContractHash: r.h["contract"]})
		if err != nil || len(accepted) != 0 {
			t.Fatalf("%d verifications stored after the lapse, %v", len(accepted), err)
		}
	})
}

// The same requests and the closing of the review window, in whatever order the scheduler
// and the database choose once the verification has passed its checks. Exactly one side wins.
func TestLapseRaceHasOneWinner(t *testing.T) {
	eachStore(t, func(t *testing.T, open func(*testing.T) Store) {
		wins := map[string]int{}
		for round := 0; round < 16 && !t.Failed(); round++ {
			t.Run(fmt.Sprint(round), func(t *testing.T) { wins[lapseRound(t, open(t))]++ })
		}
		t.Logf("winners: %v", wins)
	})
}

func lapseRound(t *testing.T, st Store) string {
	ctx := context.Background()
	r := newLapseRace(t, st)
	g := r.gateway(t, nil)
	jitter := func(max time.Duration) { time.Sleep(time.Duration(mrand.Int63n(int64(max)))) }
	closing := 4 * time.Millisecond // about twice what storing the verification takes, so either side can win
	if pg, ok := st.(*pgStore); ok {
		closing = 20 * time.Millisecond
		// Open the connections now, so the race is not about who connects first.
		inParallel(6, func(int) {
			if _, err := pg.pool.Exec(ctx, "SELECT pg_sleep(0.02)"); err != nil {
				t.Error(err)
			}
		})
	}
	checked := make(chan struct{}) // closed when the verification is about to be stored
	submitting := r.gateway(t, func(ch store.Change) {
		if ch.Object != nil && ch.Object.ObjectType == "verification" {
			close(checked)
			jitter(2 * time.Millisecond)
		}
	})
	var vh string
	var submitErr error
	inParallel(6, func(i int) {
		if i == 0 {
			vh, submitErr = submitting.Submit(ctx, r.accept)
			return
		}
		select {
		case <-checked:
		case <-time.After(20 * time.Second):
			t.Error("the verification never passed its checks")
			return
		}
		if i == 1 {
			jitter(closing)
			r.c.set(r.closed)
			return
		}
		for try := 0; try < 4; try++ {
			jitter(2 * time.Millisecond)
			if _, err := r.release(g); err != nil && codeOf(err) != awp.CodeReleaseRefused {
				t.Errorf("release: %v", err)
			}
		}
	})
	_, err := r.release(g) // the window has closed by now
	defer checkLog(t, g)
	if submitErr != nil {
		if codeOf(submitErr) != awp.CodeBadObject || err != nil {
			t.Fatalf("verification: %v; release: %v", submitErr, err)
		}
		only(t, states(t, st, r.h["contract"]), "RELEASED")
		return "lapsed"
	}
	if codeOf(err) != awp.CodeReleaseRefused {
		t.Fatalf("release after the acceptance: %v", err)
	}
	only(t, states(t, st, r.h["contract"]), "RESERVED")
	if err := r.receipt(g, vh); err != nil {
		t.Fatalf("receipt: %v", err)
	}
	only(t, states(t, st, r.h["contract"]), "COMMITTED")
	return "accepted"
}

// A receipt is stored after a release looked for one and before the release writes.
func TestReceiptBeatsRelease(t *testing.T) {
	eachStore(t, func(t *testing.T, open func(*testing.T) Store) {
		ctx := context.Background()
		st := open(t)
		c := &clock{t: at("2026-12-01T00:00:00Z")}
		pay := stubPay{ok: true, refundOK: true}
		g := newGateway(t, st, pay, c)
		h := submitChain(t, g, c, loadValidChain(t))
		c.set(at("2026-12-12T12:00:00Z"))
		ref := "8453:0x" + strings.Repeat("ab", 32)
		racing := newGateway(t, hookStore{st, func(ch store.Change) {
			if ch.Release == "" {
				return
			}
			if _, _, err := g.IssueReceipt(ctx, ReceiptRequest{ContractHash: h["contract"], DeliveryHash: h["delivery"],
				VerificationHash: h["verification"], TxRef: ref}); err != nil {
				t.Errorf("receipt: %v", err)
			}
		}}, pay, c)
		if res, err := racing.ReleaseBudget(ctx, ReleaseRequest{ContractHash: h["contract"], TxRef: ref}); codeOf(err) != awp.CodeReleaseRefused {
			t.Errorf("release: %+v, %v; want %s", res, err, awp.CodeReleaseRefused)
		}
		only(t, states(t, st, h["contract"]), "COMMITTED")
		checkLog(t, g)
	})
}

// Many releases of one contract at once: the budget is given back once.
func TestConcurrentReleases(t *testing.T) {
	eachStore(t, func(t *testing.T, open func(*testing.T) Store) {
		r := newLapseRace(t, open(t))
		r.c.set(r.closed)
		const n = 12
		met := newBarrier(n)
		g := r.gateway(t, func(ch store.Change) {
			if ch.Release != "" {
				met.wait(t)
			}
		})
		moved, errs := make([]int, n), make([]error, n)
		inParallel(n, func(i int) {
			res, err := r.release(g)
			moved[i], errs[i] = len(res.Released), err
		})
		total := 0
		for i := range moved {
			if errs[i] != nil {
				t.Fatalf("release %d: %v", i, errs[i])
			}
			total += moved[i]
		}
		if ev := countEvents(checkLog(t, g)); total != 1 || ev[awp.EventBudgetReleased] != 1 {
			t.Fatalf("%d reservations released, events %v", total, ev)
		}
		only(t, states(t, r.st, r.h["contract"]), "RELEASED")
	})
}

// Contracts signed at once by one agent never reserve more than its mandate's budget_total,
// and the same contract submitted several times at once reserves once.
func TestConcurrentContractsStayWithinBudget(t *testing.T) {
	eachStore(t, func(t *testing.T, open func(*testing.T) Store) {
		ctx := context.Background()
		objs := loadValidChain(t)
		st := open(t)
		c := &clock{t: at("2026-12-01T00:00:00Z")}
		g := newGateway(t, st, nil, c)
		h := submitExcept(t, g, c, objs, "delivery", "verification") // 250 of 2000 mUSD reserved
		c.set(at("2026-12-03T00:00:00Z"))

		const distinct, copies = 10, 2 // 7 of the 10 fit
		contracts := make([][]byte, distinct)
		for i := range contracts {
			contracts[i] = resign(t, byName(objs)["contract"], "buyer_agent", func(e awp.Obj) {
				e["object_id"] = fmt.Sprintf("race-%02d", i)
				e["payload"].(awp.Obj)["contract_id"] = fmt.Sprintf("race-%02d", i)
			})
		}
		hashes, errs := make([]string, distinct*copies), make([]error, distinct*copies)
		inParallel(distinct*copies, func(i int) { hashes[i], errs[i] = g.Submit(ctx, contracts[i%distinct]) })

		admitted := map[string]bool{}
		for i, err := range errs {
			switch {
			case err == nil:
				admitted[hashes[i]] = true
			case codeOf(err) != awp.CodeUnauthorized || !strings.Contains(err.Error(), "budget_total"):
				t.Fatalf("contract %d: %v", i, err)
			}
			if (err == nil) != (errs[(i+distinct)%len(errs)] == nil) {
				t.Fatalf("contract %d: copies got different answers: %v, %v", i%distinct, err, errs[(i+distinct)%len(errs)])
			}
		}
		if len(admitted) != 7 {
			t.Fatalf("%d contracts admitted, want 7", len(admitted))
		}
		reserved := new(big.Int)
		for _, e := range checkLog(t, g) {
			if e.Event == awp.EventBudgetReserved {
				n, _ := new(big.Int).SetString(e.Amount, 10)
				reserved.Add(reserved, n)
				if e.ContractHash != h["contract"] && !admitted[e.ContractHash] {
					t.Fatalf("reserved for a contract that was refused: %s", e.ContractHash)
				}
			}
		}
		if reserved.String() != "2000000000" {
			t.Fatalf("%s reserved in the log, want 2000000000", reserved)
		}
		for ch := range admitted {
			only(t, states(t, st, ch), "RESERVED")
		}
		if pg, ok := st.(*pgStore); ok {
			env, _ := awp.ParseObject(byName(objs)["contract"])
			used, err := pg.Used(ctx, str(signerOf(env), "mandate_hash"))
			if err != nil || used.Cmp(reserved) != 0 {
				t.Fatalf("ledger holds %v, log says %v, %v", used, reserved, err)
			}
		}
	})
}

// A request that is cancelled while it waits for the audit lock changes nothing.
func TestCancelledWriteChangesNothing(t *testing.T) {
	if os.Getenv(testDSNEnv) == "" {
		t.Skipf("%s is not set; run scripts/test-postgres.sh", testDSNEnv)
	}
	st := openPG(t)
	r := newLapseRace(t, st)
	g := r.gateway(t, nil)
	r.c.set(r.closed)
	before := len(checkLog(t, g))

	// Hold a row the release must update, so it stops after taking the audit lock.
	ctx := context.Background()
	tx, err := st.(*pgStore).pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if _, err := tx.Exec(ctx, `SELECT 1 FROM awp_budget_reservations WHERE action_id = $1 FOR UPDATE`, r.h["contract"]); err != nil {
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	if _, err := g.ReleaseBudget(short, ReleaseRequest{ContractHash: r.h["contract"]}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("release: %v", err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	only(t, states(t, st, r.h["contract"]), "RESERVED")
	if n := len(checkLog(t, g)); n != before {
		t.Fatalf("log grew from %d to %d events", before, n)
	}
	if res, err := r.release(g); err != nil || len(res.Released) != 1 {
		t.Fatalf("release after the cancelled one: %+v, %v", res, err)
	}
	checkLog(t, g)
}

// The release looks for an acceptance again after it gets the audit lock: a verification
// committed by whoever held the lock is seen.
func TestReleaseGuardReadsUnderTheLock(t *testing.T) {
	if os.Getenv(testDSNEnv) == "" {
		t.Skipf("%s is not set; run scripts/test-postgres.sh", testDSNEnv)
	}
	ctx := context.Background()
	st := openPG(t)
	pool := st.(*pgStore).pool
	r := newLapseRace(t, st)
	r.c.set(r.closed)

	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)          //nolint:errcheck
	const auditLockKey = 0x41574101 // store.auditLockKey
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, auditLockKey); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := r.release(r.gateway(t, nil))
		done <- err
	}()
	for waiting, tries := 0, 0; waiting == 0; tries++ {
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted
  AND objid = $1 AND database = (SELECT oid FROM pg_database WHERE datname = current_database())`, auditLockKey).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			t.Fatalf("the release did not wait for the audit lock: %v", err)
		case <-time.After(10 * time.Millisecond):
		}
		if tries > 1000 {
			t.Fatal("the release never asked for the audit lock")
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO awp_objects (object_hash, object_type, network_id, object_id, created_at,
  signer_principal_id, contract_hash, envelope_text) VALUES ('sha256:late', 'verification', 'net:alpha', 'late', now(), 'verifier', $1, $2)`,
		r.h["contract"], string(r.accept)); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; codeOf(err) != awp.CodeReleaseRefused {
		t.Fatalf("release: %v; want %s", err, awp.CodeReleaseRefused)
	}
	only(t, states(t, st, r.h["contract"]), "RESERVED")
}
