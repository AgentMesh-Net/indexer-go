package gateway

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/AgentMesh-Net/indexer-go/internal/core/awp"
	"github.com/AgentMesh-Net/indexer-go/internal/store"
)

func codeOf(err error) string {
	var e *awp.Error
	if errors.As(err, &e) {
		return e.Code
	}
	if err == nil {
		return "<nil>"
	}
	return "<" + err.Error() + ">"
}

func byName(objs []vectorObject) map[string]json.RawMessage {
	m := map[string]json.RawMessage{}
	for _, o := range objs {
		m[o.Name] = o.Envelope
	}
	return m
}

// submitExcept submits the valid chain like submitChain, skipping the named objects.
func submitExcept(t *testing.T, g *Gateway, c *clock, objs []vectorObject, skip ...string) map[string]string {
	t.Helper()
	var keep []vectorObject
outer:
	for _, o := range objs {
		for _, s := range skip {
			if o.Name == s {
				continue outer
			}
		}
		keep = append(keep, o)
	}
	return submitChain(t, g, c, keep)
}

func countEvents(events []awp.AuditEvent) map[string]int {
	n := map[string]int{}
	for _, e := range events {
		n[e.Event]++
	}
	return n
}

func TestAuditLogRecordsTheDeal(t *testing.T) {
	ctx := context.Background()
	objs := loadValidChain(t)
	c := &clock{t: at("2026-12-01T00:00:00Z")}
	st := newMem()
	g := newGateway(t, st, stubPay{ok: false}, c)
	h := submitChain(t, g, c, objs)

	c.t = at("2026-12-12T12:00:00Z")
	// Receipts are issued, not submitted: the attempt is refused and kept as evidence.
	if _, err := g.Submit(ctx, byName(objs)["receipt"]); codeOf(err) != awp.CodeBadObject {
		t.Fatalf("submitting a receipt: %v", err)
	}
	// Unsigned noise is refused but not logged.
	if _, err := g.Submit(ctx, []byte(`{"not":"an envelope"}`)); err == nil {
		t.Fatal("noise accepted")
	}
	req := ReceiptRequest{ContractHash: h["contract"], DeliveryHash: h["delivery"], VerificationHash: h["verification"],
		TxRef: "8453:0x" + strings.Repeat("ab", 32)}
	for i := 0; i < 2; i++ { // the identical refusal is logged once
		if _, _, err := g.IssueReceipt(ctx, req); codeOf(err) != awp.CodePaymentMismatch {
			t.Fatalf("receipt without payment: %v", err)
		}
	}
	g.pay = stubPay{ok: true}
	rh, _, err := g.IssueReceipt(ctx, req)
	if err != nil {
		t.Fatal(err)
	}

	head, err := g.AuditHead(ctx)
	if err != nil {
		t.Fatal(err)
	}
	events, _ := g.AuditEvents(ctx, store.EventFilter{})
	net, _ := g.Network()
	if err := awp.VerifyAuditLog(events, head, net); err != nil {
		t.Fatalf("log does not verify: %v", err)
	}
	// The wire form verifies too.
	raw, _ := json.Marshal(events)
	var wire []awp.AuditEvent
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatal(err)
	}
	if err := awp.VerifyAuditLog(wire, head, net); err != nil {
		t.Fatalf("wire log does not verify: %v", err)
	}

	submitted := 0
	for _, o := range objs {
		if typ := o.Name; typ != "network" && typ != "receipt" {
			submitted++
		}
	}
	want := map[string]int{
		awp.EventObjectAdmitted: submitted + 1, // plus the gateway's own network descriptor
		awp.EventBudgetReserved: 1, awp.EventObjectRefused: 1, awp.EventReceiptRefused: 1,
		awp.EventReceiptIssued: 1, awp.EventBudgetCommitted: 1,
	}
	if got := countEvents(events); len(got) != len(want) {
		t.Fatalf("event counts %v, want %v", got, want)
	} else {
		for k, v := range want {
			if got[k] != v {
				t.Fatalf("event counts %v, want %v", got, want)
			}
		}
	}
	for _, e := range events {
		switch e.Event {
		case awp.EventObjectRefused:
			if len(e.Evidence) == 0 || e.ContractHash != h["contract"] || e.Code != awp.CodeBadObject {
				t.Fatalf("refusal event %+v", e)
			}
		case awp.EventReceiptIssued:
			if e.ObjectHash != rh {
				t.Fatalf("receipt event names %s, not %s", e.ObjectHash, rh)
			}
		case awp.EventBudgetCommitted, awp.EventBudgetReserved:
			if e.Amount != "250000000" || e.MandateHash == "" || e.DeploymentID == "" {
				t.Fatalf("budget event %+v", e)
			}
		}
	}

	// The contract's own trail, in order.
	trail, _ := g.AuditEvents(ctx, store.EventFilter{ContractHash: h["contract"]})
	var kinds []string
	for _, e := range trail {
		kinds = append(kinds, e.Event)
	}
	if kinds[0] != awp.EventObjectAdmitted || kinds[1] != awp.EventBudgetReserved ||
		kinds[len(kinds)-2] != awp.EventReceiptIssued || kinds[len(kinds)-1] != awp.EventBudgetCommitted {
		t.Fatalf("contract trail %v", kinds)
	}

	// Rewriting a stored event is detected.
	st.events[3].Detail = "edited"
	events, _ = g.AuditEvents(ctx, store.EventFilter{})
	if err := awp.VerifyAuditLog(events, head, net); codeOf(err) != awp.CodeAuditMismatch {
		t.Fatalf("edited log: %v", err)
	}
}

func TestEmptyAuditHead(t *testing.T) {
	// A store without even the network descriptor event: the head is seq 0 over the zero hash.
	st := newMem()
	g := newGateway(t, st, nil, &clock{t: at("2026-12-01T00:00:00Z")})
	st.events = nil
	head, err := g.AuditHead(context.Background())
	net, _ := g.Network()
	if err != nil || head.Seq != 0 || head.EventHash != awp.ZeroHash || awp.VerifyAuditLog(nil, head, net) != nil {
		t.Fatalf("empty head %+v, %v", head, err)
	}
}

func reservationStates(st *memStore, contractHash string) []string {
	var out []string
	for k, s := range st.state {
		if k[1] == contractHash {
			out = append(out, s)
		}
	}
	return out
}

func TestReleaseBudget(t *testing.T) {
	ctx := context.Background()
	objs := loadValidChain(t)
	setup := func(pay stubPay, skip ...string) (*Gateway, *memStore, *clock, map[string]string) {
		c := &clock{t: at("2026-12-01T00:00:00Z")}
		st := newMem()
		g := newGateway(t, st, pay, c)
		return g, st, c, submitExcept(t, g, c, objs, skip...)
	}
	refund := "8453:0x" + strings.Repeat("ef", 32)

	t.Run("refunded on chain", func(t *testing.T) {
		g, st, c, h := setup(stubPay{refundOK: true})
		c.t = at("2026-12-05T00:00:00Z")
		res, err := g.ReleaseBudget(ctx, ReleaseRequest{ContractHash: h["contract"], TxRef: refund})
		if err != nil || res.Reason != "refunded" || len(res.Released) != 1 || res.Released[0].Amount != "250000000" {
			t.Fatalf("release: %+v, %v", res, err)
		}
		if s := reservationStates(st, h["contract"]); len(s) != 1 || s[0] != "RELEASED" {
			t.Fatalf("states %v", s)
		}
		again, err := g.ReleaseBudget(ctx, ReleaseRequest{ContractHash: h["contract"], TxRef: refund})
		if err != nil || len(again.Released) != 0 {
			t.Fatalf("second release: %+v, %v", again, err)
		}
		released, _ := g.AuditEvents(ctx, store.EventFilter{Event: awp.EventBudgetReleased})
		if len(released) != 1 || !strings.HasPrefix(released[0].Detail, "refunded by "+refund) {
			t.Fatalf("release events %+v", released)
		}
		// A receipt can no longer commit what was released.
		g.pay = stubPay{ok: true, refundOK: true}
		c.t = at("2026-12-12T12:00:00Z")
		if _, _, err := g.IssueReceipt(ctx, ReceiptRequest{ContractHash: h["contract"], DeliveryHash: h["delivery"],
			VerificationHash: h["verification"], TxRef: refund}); err != nil {
			t.Fatal(err)
		}
		if s := reservationStates(st, h["contract"]); s[0] != "RELEASED" {
			t.Fatalf("receipt changed a released reservation to %v", s)
		}
	})
	t.Run("refund not confirmed", func(t *testing.T) {
		g, st, _, h := setup(stubPay{})
		if _, err := g.ReleaseBudget(ctx, ReleaseRequest{ContractHash: h["contract"], TxRef: refund}); codeOf(err) != awp.CodePaymentMismatch {
			t.Fatalf("got %v", err)
		}
		if s := reservationStates(st, h["contract"]); s[0] != "RESERVED" {
			t.Fatalf("states %v", s)
		}
	})
	t.Run("lapse waits for the review window", func(t *testing.T) {
		g, _, c, h := setup(stubPay{}, "delivery", "verification")
		c.t = at("2026-12-13T00:05:00Z") // review_due_at + 300 s, not after it
		if _, err := g.ReleaseBudget(ctx, ReleaseRequest{ContractHash: h["contract"]}); codeOf(err) != awp.CodeReleaseRefused {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("no lapse once the delivery was accepted", func(t *testing.T) {
		g, _, c, h := setup(stubPay{})
		c.t = at("2026-12-20T00:00:00Z")
		_, err := g.ReleaseBudget(ctx, ReleaseRequest{ContractHash: h["contract"]})
		if codeOf(err) != awp.CodeReleaseRefused || !strings.Contains(err.Error(), "accepted") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("no lapse while the escrow holds funds", func(t *testing.T) {
		g, _, c, h := setup(stubPay{status: EscrowFunded}, "delivery", "verification")
		c.t = at("2026-12-20T00:00:00Z")
		if _, err := g.ReleaseBudget(ctx, ReleaseRequest{ContractHash: h["contract"]}); codeOf(err) != awp.CodeReleaseRefused {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("lapsed", func(t *testing.T) {
		g, st, c, h := setup(stubPay{status: EscrowNone}, "delivery", "verification")
		c.t = at("2026-12-20T00:00:00Z")
		res, err := g.ReleaseBudget(ctx, ReleaseRequest{ContractHash: h["contract"]})
		if err != nil || res.Reason != "lapsed" || len(res.Released) != 1 {
			t.Fatalf("release: %+v, %v", res, err)
		}
		if s := reservationStates(st, h["contract"]); s[0] != "RELEASED" {
			t.Fatalf("states %v", s)
		}
	})
	t.Run("no release after a receipt", func(t *testing.T) {
		g, _, c, h := setup(stubPay{ok: true, refundOK: true})
		c.t = at("2026-12-12T12:00:00Z")
		if _, _, err := g.IssueReceipt(ctx, ReceiptRequest{ContractHash: h["contract"], DeliveryHash: h["delivery"],
			VerificationHash: h["verification"], TxRef: refund}); err != nil {
			t.Fatal(err)
		}
		if _, err := g.ReleaseBudget(ctx, ReleaseRequest{ContractHash: h["contract"], TxRef: refund}); codeOf(err) != awp.CodeReleaseRefused {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("unknown contract", func(t *testing.T) {
		g, _, _, _ := setup(stubPay{})
		if _, err := g.ReleaseBudget(ctx, ReleaseRequest{ContractHash: "sha256:" + strings.Repeat("0", 64)}); codeOf(err) != awp.CodeMissingObject {
			t.Fatalf("got %v", err)
		}
	})
}

// resign re-signs a vector object as the named test key after edit changes it.
func resign(t *testing.T, raw json.RawMessage, keyName string, edit func(awp.Obj)) []byte {
	t.Helper()
	env, err := awp.ParseObject(raw)
	if err != nil {
		t.Fatal(err)
	}
	edit(env)
	delete(env, "signature")
	seed := sha256.Sum256([]byte("amn-test-vector:" + keyName))
	if err := awp.Sign(ed25519.NewKeyFromSeed(seed[:]), env); err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(env)
	return out
}

func TestDeadlineFieldsUseGatewayClock(t *testing.T) {
	ctx := context.Background()
	objs := loadValidChain(t)
	c := &clock{t: at("2026-12-01T00:00:00Z")}
	g := newGateway(t, newMem(), nil, c)
	submitExcept(t, g, c, objs, "delivery", "verification")
	d := byName(objs)["delivery"]

	// Signed an hour after the claimed submission time: refused.
	c.t = at("2026-12-08T01:00:00Z")
	backdated := resign(t, d, "provider_subagent", func(e awp.Obj) { e["created_at"] = "2026-12-08T01:00:00Z" })
	if _, err := g.Submit(ctx, backdated); codeOf(err) != awp.CodeBadObject || !strings.Contains(err.Error(), "submitted_at") {
		t.Fatalf("backdated delivery: %v", err)
	}
	// Honest timestamps within the skew: admitted.
	c.t = at("2026-12-08T00:04:00Z")
	if _, err := g.Submit(ctx, d); err != nil {
		t.Fatalf("delivery: %v", err)
	}
	// A verification signed after review_due_at but claiming checked_at before it: refused.
	c.t = at("2026-12-13T02:00:00Z")
	late := resign(t, byName(objs)["verification"], "verifier", func(e awp.Obj) {
		e["created_at"] = "2026-12-13T02:00:00Z"
		e["payload"].(awp.Obj)["checked_at"] = "2026-12-12T23:59:00Z"
	})
	if _, err := g.Submit(ctx, late); codeOf(err) != awp.CodeBadObject || !strings.Contains(err.Error(), "checked_at") {
		t.Fatalf("backdated verification: %v", err)
	}
}
