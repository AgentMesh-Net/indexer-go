package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AgentMesh-Net/indexer-go/internal/core/awp"
	"github.com/AgentMesh-Net/indexer-go/internal/store"
)

// memStore is an in-memory Store with the same budget and audit semantics as store.AWPRepo.
type memStore struct {
	mu       sync.Mutex
	recs     map[string]store.AWPRecord
	totals   map[string]*big.Int
	reserved map[[2]string]*big.Int
	state    map[[2]string]string
	who      map[[2]string][2]string // principal, deployment of each reservation
	events   []awp.AuditEvent
}

func newMem() *memStore {
	return &memStore{recs: map[string]store.AWPRecord{}, totals: map[string]*big.Int{},
		reserved: map[[2]string]*big.Int{}, state: map[[2]string]string{}, who: map[[2]string][2]string{}}
}

func (m *memStore) Apply(ctx context.Context, ch store.Change) (store.Applied, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var a store.Applied
	if ch.Guard != nil {
		if err := ch.Guard(ctx, memReader{m}); err != nil {
			return a, err
		}
	}
	// Check everything that can fail before changing anything, so a failure changes nothing.
	if res := ch.Reserve; res != nil && m.reserved[[2]string{res.MandateHash, res.ActionID}] == nil {
		total := m.totals[res.MandateHash]
		if total == nil {
			total = res.BudgetTotal
		}
		used := new(big.Int)
		for k, amt := range m.reserved {
			if k[0] == res.MandateHash && m.state[k] != "RELEASED" {
				used.Add(used, amt)
			}
		}
		if new(big.Int).Add(used, res.Amount).Cmp(total) > 0 {
			return a, store.ErrBudgetExceeded
		}
	}
	if rec := ch.Object; rec != nil && rec.ObjectType == "receipt" {
		for _, r := range m.recs {
			if r.ObjectType == "receipt" && r.ContractHash == rec.ContractHash && r.ObjectHash != rec.ObjectHash {
				return a, store.ErrReceiptExists
			}
		}
	}

	var evs []awp.AuditEvent
	if res := ch.Reserve; res != nil {
		if m.totals[res.MandateHash] == nil {
			m.totals[res.MandateHash] = res.BudgetTotal
		}
		k := [2]string{res.MandateHash, res.ActionID}
		if m.reserved[k] == nil {
			m.reserved[k], m.state[k], m.who[k] = res.Amount, "RESERVED", [2]string{res.PrincipalID, res.DeploymentID}
			a.Reserved = true
		}
	}
	if rec := ch.Object; rec != nil {
		if _, ok := m.recs[rec.ObjectHash]; !ok {
			m.recs[rec.ObjectHash] = *rec
			a.Created = true
			evs = append(evs, store.ObjectEvent(ch.Template, *rec))
		}
	}
	if a.Reserved {
		res := ch.Reserve
		evs = append(evs, store.BudgetEvent(ch.Template, awp.EventBudgetReserved, res.ActionID, store.LedgerMove{
			MandateHash: res.MandateHash, Amount: res.Amount.String(), PrincipalID: res.PrincipalID, DeploymentID: res.DeploymentID}))
	}
	move := func(actionID, to, event string) []store.LedgerMove {
		var keys [][2]string
		for k := range m.reserved {
			if k[1] == actionID && m.state[k] == "RESERVED" {
				keys = append(keys, k)
			}
		}
		sort.Slice(keys, func(i, j int) bool { return keys[i][0] < keys[j][0] })
		var out []store.LedgerMove
		for _, k := range keys {
			m.state[k] = to
			mv := store.LedgerMove{MandateHash: k[0], Amount: m.reserved[k].String(), PrincipalID: m.who[k][0], DeploymentID: m.who[k][1]}
			out = append(out, mv)
			evs = append(evs, store.BudgetEvent(ch.Template, event, actionID, mv))
		}
		return out
	}
	if ch.Commit != "" {
		a.Committed = move(ch.Commit, "COMMITTED", awp.EventBudgetCommitted)
	}
	if ch.Release != "" {
		a.Released = move(ch.Release, "RELEASED", awp.EventBudgetReleased)
	}
	for _, e := range ch.Events {
		dup := false
		for _, old := range m.events {
			dup = dup || ch.Dedupe && old.Event == e.Event && old.ObjectHash == e.ObjectHash &&
				old.ContractHash == e.ContractHash && old.Code == e.Code && old.Detail == e.Detail
		}
		if !dup {
			evs = append(evs, e)
		}
	}
	seq, prev := int64(0), awp.ZeroHash
	if n := len(m.events); n > 0 {
		seq, prev = m.events[n-1].Seq, m.events[n-1].EventHash
	}
	for _, e := range evs {
		if e.NetworkID == "" {
			e.NetworkID = ch.Template.NetworkID
		}
		if e.RecordedAt == "" {
			e.RecordedAt = ch.Template.RecordedAt
		}
		if err := e.Seal(seq, prev); err != nil {
			return a, err
		}
		seq, prev = e.Seq, e.EventHash
		m.events = append(m.events, e)
		a.Logged = append(a.Logged, e)
	}
	return a, nil
}

func (m *memStore) Get(_ context.Context, h string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.recs[h]
	if !ok {
		return "", store.ErrNotFound
	}
	return r.EnvelopeText, nil
}

func (m *memStore) List(ctx context.Context, f store.AWPFilter) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return memReader{m}.List(ctx, f)
}

// memReader reads a memStore whose lock is already held.
type memReader struct{ m *memStore }

func (r memReader) List(_ context.Context, f store.AWPFilter) ([]string, error) {
	m := r.m
	var recs []store.AWPRecord
	for _, r := range m.recs {
		if (f.ObjectType == "" || r.ObjectType == f.ObjectType) && (f.ContractHash == "" || r.ContractHash == f.ContractHash) &&
			(f.SubjectPrincipalID == "" || r.SubjectPrincipalID == f.SubjectPrincipalID) &&
			(f.SubjectDeploymentID == "" || r.SubjectDeploymentID == f.SubjectDeploymentID) &&
			(f.NetworkID == "" || r.NetworkID == f.NetworkID) {
			recs = append(recs, r)
		}
	}
	sort.Slice(recs, func(i, j int) bool { return recs[i].CreatedAt.After(recs[j].CreatedAt) })
	out := make([]string, 0, len(recs))
	for _, r := range recs {
		out = append(out, r.EnvelopeText)
	}
	return out, nil
}

func (m *memStore) Events(_ context.Context, f store.EventFilter) ([]awp.AuditEvent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []awp.AuditEvent
	for _, e := range m.events {
		if e.Seq > f.After && (f.Event == "" || e.Event == f.Event) && (f.ContractHash == "" || e.ContractHash == f.ContractHash) &&
			(f.PrincipalID == "" || e.PrincipalID == f.PrincipalID) {
			out = append(out, e)
		}
	}
	return out, nil
}

func (m *memStore) AuditHead(context.Context) (int64, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if n := len(m.events); n > 0 {
		return m.events[n-1].Seq, m.events[n-1].EventHash, nil
	}
	return 0, awp.ZeroHash, nil
}

// stubPay is a PaymentSource with fixed answers.
type stubPay struct {
	ok       bool  // receipt payments confirm
	refundOK bool  // refunds confirm
	status   uint8 // escrow status
}

func (s stubPay) Checker(context.Context) (awp.PaymentChecker, *error) {
	err := errors.New("stub: not confirmed")
	return func(awp.Obj, awp.Obj, string) bool { return s.ok }, &err
}

func (s stubPay) CheckRefund(context.Context, awp.Obj, string, string) error {
	if s.refundOK {
		return nil
	}
	return errors.New("stub: no refund")
}

func (s stubPay) EscrowStatus(context.Context, awp.Obj, string) (uint8, error) { return s.status, nil }

type vectorObject struct {
	Name     string          `json:"name"`
	Envelope json.RawMessage `json:"envelope"`
}

func loadValidChain(t *testing.T) []vectorObject {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "spec", "awp", "test-vectors", "awp-2.0-draft-vectors.json"))
	if err != nil {
		t.Skipf("spec repo not checked out next to indexer-go: %v", err)
	}
	var doc struct {
		Objects []vectorObject `json:"objects"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Objects
}

type clock struct {
	mu sync.Mutex
	t  time.Time // set directly only while nothing else uses the clock
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = t
}

func at(s string) time.Time { t, _ := time.Parse(awp.TimeFormat, s); return t }

func newGateway(t *testing.T, st Store, pay PaymentSource, c *clock) *Gateway {
	t.Helper()
	g, err := New(context.Background(), Config{
		NetworkID: "net:alpha", OperatorSeed: make([]byte, 32), GatewaySeed: append(make([]byte, 31), 1),
		MaxFeeBps: 100, Now: c.now,
	}, st, pay)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// submitChain submits every non-network, non-receipt object of the valid vector
// chain with the clock set to its created_at, and returns their hashes by name.
func submitChain(t *testing.T, g *Gateway, c *clock, objs []vectorObject) map[string]string {
	t.Helper()
	hashes := map[string]string{}
	for _, o := range objs {
		env, _ := awp.ParseObject(o.Envelope)
		if typ := env["object_type"]; typ == "network" || typ == "receipt" {
			continue
		}
		c.t = at(env["created_at"].(string))
		h, err := g.Submit(context.Background(), o.Envelope)
		if err != nil {
			t.Fatalf("submit %s: %v", o.Name, err)
		}
		hashes[o.Name] = h
	}
	return hashes
}

func TestIssueReceiptEndToEnd(t *testing.T) {
	objs := loadValidChain(t)
	c := &clock{t: at("2026-12-01T00:00:00Z")}
	st := newMem()
	g := newGateway(t, st, stubPay{ok: true}, c)
	h := submitChain(t, g, c, objs)

	c.t = at("2026-12-12T12:00:00Z")
	req := ReceiptRequest{ContractHash: h["contract"], DeliveryHash: h["delivery"], VerificationHash: h["verification"],
		TxRef: "8453:0x" + strings.Repeat("ab", 32)}
	rh, bundle, err := g.IssueReceipt(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	// The bundle verifies on its own, with any checker that confirms the payment.
	raw, _ := json.Marshal(bundle)
	b, err := awp.ParseBundle(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.VerifyReceipt(rh, func(awp.Obj, awp.Obj, string) bool { return true }); err != nil {
		t.Fatalf("issued bundle does not verify: %v", err)
	}
	// The receipt names a checked binding for all three deployments.
	r, _ := b.Get(rh, "receipt")
	if n := len(r["payload"].(awp.Obj)["bindings_checked"].([]any)); n != 3 {
		t.Fatalf("bindings_checked has %d entries", n)
	}
	// Issuing again returns the same receipt; the stored bundle matches.
	rh2, _, err := g.IssueReceipt(context.Background(), req)
	if err != nil || rh2 != rh {
		t.Fatalf("reissue: %v %s", err, rh2)
	}
	stored, err := g.ReceiptBundle(context.Background(), rh)
	if err != nil || len(stored.Objects) != len(bundle.Objects) {
		t.Fatalf("stored bundle: %v, %d vs %d objects", err, len(stored.Objects), len(bundle.Objects))
	}
	// The buyer agent's reservation was committed.
	for k, s := range st.state {
		if k[1] == h["contract"] && s != "COMMITTED" {
			t.Fatalf("reservation %v is %s", k, s)
		}
	}
}

func TestReceiptRefusedWithoutConfirmedPayment(t *testing.T) {
	objs := loadValidChain(t)
	c := &clock{t: at("2026-12-01T00:00:00Z")}
	g := newGateway(t, newMem(), stubPay{ok: false}, c)
	h := submitChain(t, g, c, objs)
	c.t = at("2026-12-12T12:00:00Z")
	_, _, err := g.IssueReceipt(context.Background(), ReceiptRequest{ContractHash: h["contract"],
		DeliveryHash: h["delivery"], VerificationHash: h["verification"], TxRef: "8453:0x" + strings.Repeat("cd", 32)})
	var e *awp.Error
	if !errors.As(err, &e) || e.Code != awp.CodePaymentMismatch || !strings.Contains(e.Message, "stub") {
		t.Fatalf("got %v", err)
	}
}

func TestSubmitRejections(t *testing.T) {
	objs := loadValidChain(t)
	byName := map[string]json.RawMessage{}
	for _, o := range objs {
		byName[o.Name] = o.Envelope
	}
	ctx := context.Background()
	code := func(err error) string {
		var e *awp.Error
		if errors.As(err, &e) {
			return e.Code
		}
		return "<" + err.Error() + ">"
	}

	t.Run("clock skew", func(t *testing.T) {
		c := &clock{t: at("2026-12-01T00:06:00Z")}
		g := newGateway(t, newMem(), nil, c)
		if _, err := g.Submit(ctx, byName["principal_buyer"]); code(err) != awp.CodeBadObject {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("receipts are not submitted", func(t *testing.T) {
		c := &clock{t: at("2026-12-12T12:00:00Z")}
		g := newGateway(t, newMem(), nil, c)
		if _, err := g.Submit(ctx, byName["receipt"]); code(err) != awp.CodeBadObject {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("delivery before its contract", func(t *testing.T) {
		c := &clock{t: at("2026-12-08T00:00:00Z")}
		g := newGateway(t, newMem(), nil, c)
		if _, err := g.Submit(ctx, byName["delivery"]); code(err) != awp.CodeMissingObject {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("contract signed by an agent with no mandate on file", func(t *testing.T) {
		c := &clock{t: at("2026-12-03T00:00:00Z")}
		g := newGateway(t, newMem(), nil, c)
		if _, err := g.Submit(ctx, byName["contract"]); code(err) != awp.CodeMissingObject {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("budget_total is enforced", func(t *testing.T) {
		c := &clock{t: at("2026-12-01T00:00:00Z")}
		st := newMem()
		g := newGateway(t, st, nil, c)
		h := submitChain(t, g, c, objs)
		// Pretend the buyer agent's mandate already spent nearly all of its 2000 mUSD.
		env, _ := awp.ParseObject(byName["contract"])
		mh := env["signer"].(awp.Obj)["mandate_hash"].(string)
		k := [2]string{mh, "earlier-action"}
		st.reserved[k], st.state[k] = big.NewInt(1_900_000_000), "COMMITTED"
		delete(st.reserved, [2]string{mh, h["contract"]})
		delete(st.recs, h["contract"])
		delete(st.recs, h["signature_buyer"])
		c.t = at("2026-12-03T00:00:00Z")
		if _, err := g.Submit(ctx, byName["contract"]); code(err) != awp.CodeUnauthorized {
			t.Fatalf("got %v", err)
		}
	})
}
