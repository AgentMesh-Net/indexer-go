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

// memStore is an in-memory Store with the same budget semantics as store.AWPRepo.
type memStore struct {
	mu       sync.Mutex
	recs     map[string]store.AWPRecord
	totals   map[string]*big.Int
	reserved map[[2]string]*big.Int
	state    map[[2]string]string
}

func newMem() *memStore {
	return &memStore{recs: map[string]store.AWPRecord{}, totals: map[string]*big.Int{},
		reserved: map[[2]string]*big.Int{}, state: map[[2]string]string{}}
}

func (m *memStore) Insert(_ context.Context, rec store.AWPRecord, res *store.Reservation) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if res != nil {
		if m.totals[res.MandateHash] == nil {
			m.totals[res.MandateHash] = res.BudgetTotal
		}
		k := [2]string{res.MandateHash, res.ActionID}
		if m.reserved[k] == nil {
			used := new(big.Int)
			for kk, a := range m.reserved {
				if kk[0] == res.MandateHash && m.state[kk] != "RELEASED" {
					used.Add(used, a)
				}
			}
			if new(big.Int).Add(used, res.Amount).Cmp(m.totals[res.MandateHash]) > 0 {
				return false, store.ErrBudgetExceeded
			}
			m.reserved[k], m.state[k] = res.Amount, "RESERVED"
		}
	}
	if _, ok := m.recs[rec.ObjectHash]; ok {
		return false, nil
	}
	m.recs[rec.ObjectHash] = rec
	return true, nil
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

func (m *memStore) List(_ context.Context, f store.AWPFilter) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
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

func (m *memStore) CommitReservations(_ context.Context, actionID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k := range m.reserved {
		if k[1] == actionID && m.state[k] == "RESERVED" {
			m.state[k] = "COMMITTED"
		}
	}
	return nil
}

type stubPay struct{ ok bool }

func (s stubPay) Checker(context.Context) (awp.PaymentChecker, *error) {
	err := errors.New("stub: not confirmed")
	return func(awp.Obj, awp.Obj, string) bool { return s.ok }, &err
}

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

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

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
