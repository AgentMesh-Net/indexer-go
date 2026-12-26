// Package gateway runs one AWP 2.0-draft micro-network gateway (spec/awp, section 9.1):
// it admits signed objects, keeps the budget ledger, issues work receipts only
// after checking every receipt rule, including payment on chain, and records all
// of it in a hash-chained audit log (section 9.2).
package gateway

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/big"
	"sort"
	"strings"
	"time"

	"github.com/AgentMesh-Net/indexer-go/internal/core/awp"
	"github.com/AgentMesh-Net/indexer-go/internal/store"
)

// MaxClockSkew is the largest created_at offset the gateway accepts (spec 6.4).
const MaxClockSkew = 300 * time.Second

// Store is the persistence the gateway needs; store.AWPRepo implements it.
type Store interface {
	// Apply makes one state change and appends its audit events atomically.
	Apply(ctx context.Context, ch store.Change) (store.Applied, error)
	Get(ctx context.Context, hash string) (string, error)
	List(ctx context.Context, f store.AWPFilter) ([]string, error)
	Events(ctx context.Context, f store.EventFilter) ([]awp.AuditEvent, error)
	AuditHead(ctx context.Context) (int64, string, error)
}

// PaymentSource reads the settlement chain; chain.PaymentVerifier implements it.
type PaymentSource interface {
	// Checker builds a receipt payment checker per request (spec 8.1).
	Checker(ctx context.Context) (awp.PaymentChecker, *error)
	// CheckRefund confirms that txRef refunded the contract's escrow (spec 6.3).
	CheckRefund(ctx context.Context, contractPayment awp.Obj, contractHash, txRef string) error
	// EscrowStatus reads the escrow's state for the contract.
	EscrowStatus(ctx context.Context, contractPayment awp.Obj, contractHash string) (uint8, error)
}

// Escrow states of AgentMeshWorkEscrow.
const (
	EscrowNone uint8 = iota
	EscrowFunded
	EscrowReleased
	EscrowRefunded
)

// Asset is a settlement asset listed in the network descriptor.
type Asset struct {
	ChainID string `json:"chain_id"`
	Asset   string `json:"asset"`
	Symbol  string `json:"symbol"`
}

// Config describes the micro-network this gateway serves.
type Config struct {
	NetworkID    string
	OperatorSeed []byte // root key of the operator principal; signs the network descriptor
	GatewaySeed  []byte // gateway key; signs receipts
	MaxFeeBps    int
	Assets       []Asset
	Now          func() time.Time // defaults to time.Now
}

// Gateway is a micro-network gateway.
type Gateway struct {
	cfg         Config
	store       Store
	pay         PaymentSource
	gw          awp.Key
	network     awp.Obj
	networkHash string
}

func (g *Gateway) now() time.Time {
	if g.cfg.Now != nil {
		return g.cfg.Now().UTC()
	}
	return time.Now().UTC()
}

// New loads or signs the network descriptor and returns a ready gateway.
func New(ctx context.Context, cfg Config, st Store, pay PaymentSource) (*Gateway, error) {
	if len(cfg.OperatorSeed) != 32 || len(cfg.GatewaySeed) != 32 {
		return nil, errors.New("operator and gateway seeds must be 32 bytes")
	}
	g := &Gateway{cfg: cfg, store: st, pay: pay, gw: awp.KeyFromSeed(cfg.GatewaySeed)}
	op := awp.KeyFromSeed(cfg.OperatorSeed)
	assets := make([]any, 0, len(cfg.Assets))
	for _, a := range cfg.Assets {
		assets = append(assets, awp.Obj{"chain_id": a.ChainID, "asset": strings.ToLower(a.Asset), "symbol": a.Symbol})
	}
	payload := awp.Obj{
		"network_id": cfg.NetworkID, "operator_principal_id": op.PrincipalID(),
		"gateway_keys": []any{g.gw.PubkeyB64()}, "settlement_assets": assets,
		"max_fee_bps": json.Number(fmt.Sprint(cfg.MaxFeeBps)),
	}
	want, err := awp.Canonical(payload)
	if err != nil {
		return nil, err
	}
	// Reuse a stored descriptor with the same content, so receipts keep one network_hash across restarts.
	texts, err := st.List(ctx, store.AWPFilter{ObjectType: "network", NetworkID: cfg.NetworkID, SubjectPrincipalID: op.PrincipalID()})
	if err != nil {
		return nil, err
	}
	for _, t := range texts {
		env, err := awp.ParseObject([]byte(t))
		if err != nil {
			continue
		}
		if got, err := awp.Canonical(env["payload"]); err == nil && string(got) == string(want) {
			g.network = env
			break
		}
	}
	if g.network == nil {
		env, err := op.SignRoot("network", cfg.NetworkID+"-"+g.now().Format("20060102T150405Z"), cfg.NetworkID, g.now(), payload)
		if err != nil {
			return nil, err
		}
		if _, err := g.submit(ctx, env, true); err != nil {
			return nil, fmt.Errorf("store network descriptor: %w", err)
		}
		g.network = env
	}
	if g.networkHash, err = awp.ObjectHash(g.network); err != nil {
		return nil, err
	}
	return g, nil
}

// Network returns the signed network descriptor and its hash.
func (g *Gateway) Network() (awp.Obj, string) { return g.network, g.networkHash }

func awpErr(code, format string, a ...any) error {
	return &awp.Error{Code: code, Message: fmt.Sprintf(format, a...)}
}

// event is the template for audit events recorded now.
func (g *Gateway) event() awp.AuditEvent {
	return awp.AuditEvent{NetworkID: g.cfg.NetworkID, RecordedAt: g.now().Format(awp.TimeFormat)}
}

// record appends events that describe no state change, such as refusals. A failure
// to record is logged; the caller still answers with the refusal itself.
func (g *Gateway) record(ctx context.Context, events ...awp.AuditEvent) {
	if _, err := g.store.Apply(ctx, store.Change{Template: g.event(), Events: events, Dedupe: true}); err != nil {
		log.Printf("awp audit: cannot record %s: %v", events[0].Event, err)
	}
}

// Submit admits one signed object (POST /v2/objects). A refused object whose
// signature verifies is recorded in the audit log, with the envelope as evidence.
func (g *Gateway) Submit(ctx context.Context, raw []byte) (string, error) {
	env, err := awp.ParseObject(raw)
	if err != nil {
		return "", err
	}
	h, err := g.submit(ctx, env, false)
	var e *awp.Error
	if err != nil && errors.As(err, &e) && awp.VerifyEnvelope(env) == nil {
		oh, herr := awp.ObjectHash(env)
		evidence, merr := json.Marshal(env)
		if herr == nil && merr == nil {
			p, s := payloadOf(env), signerOf(env)
			ev := awp.AuditEvent{Event: awp.EventObjectRefused, ObjectHash: oh, ObjectType: str(env, "object_type"),
				PrincipalID: str(s, "principal_id"), DeploymentID: str(s, "deployment_id"),
				Code: e.Code, Detail: e.Message, Evidence: evidence}
			if ev.ObjectType == "contract" {
				ev.ContractHash = oh
			} else if c := str(p, "contract_hash"); strings.HasPrefix(c, "sha256:") && len(c) == 71 {
				ev.ContractHash = c
			}
			g.record(ctx, ev)
		}
	}
	return h, err
}

func str(o awp.Obj, k string) string { s, _ := o[k].(string); return s }

func payloadOf(env awp.Obj) awp.Obj { p, _ := env["payload"].(awp.Obj); return p }
func signerOf(env awp.Obj) awp.Obj  { s, _ := env["signer"].(awp.Obj); return s }

func (g *Gateway) submit(ctx context.Context, env awp.Obj, internal bool) (string, error) {
	h, rec, res, err := g.prepare(ctx, env, internal)
	if err != nil {
		return "", err
	}
	ch := store.Change{Object: &rec, Reserve: res, Template: g.event()}
	if !internal {
		// Judge the time fields again at the moment of storing. A verification that passed just
		// before the review window closed must not be stored after the contract has lapsed (spec 6.3).
		// This relies on one clock: gateways that share a database need synchronized clocks.
		ch.Guard = func(context.Context, store.Reader) error { return g.checkTimes(env) }
	}
	if _, err := g.store.Apply(ctx, ch); err != nil {
		if errors.Is(err, store.ErrBudgetExceeded) {
			return "", awpErr(awp.CodeUnauthorized, "%v", err)
		}
		return "", err
	}
	return h, nil
}

// checkClock rejects a time field more than MaxClockSkew from the gateway clock (spec 6.4).
func (g *Gateway) checkClock(value, field string) error {
	t, err := time.Parse(awp.TimeFormat, value)
	if err != nil {
		return awpErr(awp.CodeBadObject, "%s is not a timestamp", field)
	}
	if d := g.now().Sub(t); d > MaxClockSkew || d < -MaxClockSkew {
		return awpErr(awp.CodeBadObject, "%s is %s away from the gateway clock (max %s)", field, d.Round(time.Second), MaxClockSkew)
	}
	return nil
}

// checkTimes judges env's time fields by the gateway's clock, not the signer's (spec 6.4).
func (g *Gateway) checkTimes(env awp.Obj) error {
	if err := g.checkClock(str(env, "created_at"), "created_at"); err != nil {
		return err
	}
	switch str(env, "object_type") {
	case "delivery":
		return g.checkClock(str(payloadOf(env), "submitted_at"), "submitted_at")
	case "verification":
		return g.checkClock(str(payloadOf(env), "checked_at"), "checked_at")
	}
	return nil
}

// prepare verifies env, checks the signer's authority, and returns its record
// and the budget reservation it needs, without storing anything.
func (g *Gateway) prepare(ctx context.Context, env awp.Obj, internal bool) (string, store.AWPRecord, *store.Reservation, error) {
	var rec store.AWPRecord
	if err := awp.VerifyEnvelope(env); err != nil {
		return "", rec, nil, err
	}
	if err := awp.ValidateObject(env); err != nil {
		return "", rec, nil, err
	}
	typ := str(env, "object_type")
	if !internal {
		if typ == "receipt" || typ == "network" {
			return "", rec, nil, awpErr(awp.CodeBadObject, "%s objects are issued by the gateway, not submitted", typ)
		}
		if str(env, "network_id") != g.cfg.NetworkID {
			return "", rec, nil, awpErr(awp.CodeBadObject, "this gateway serves %s, not %s", g.cfg.NetworkID, str(env, "network_id"))
		}
		if err := g.checkTimes(env); err != nil {
			return "", rec, nil, err
		}
	}
	h, err := awp.ObjectHash(env)
	if err != nil {
		return "", rec, nil, err
	}
	res, err := g.admit(ctx, env, h)
	if err != nil {
		return "", rec, nil, err
	}
	text, err := json.Marshal(env)
	if err != nil {
		return "", rec, nil, err
	}
	p, s := payloadOf(env), signerOf(env)
	rec = store.AWPRecord{
		ObjectHash: h, ObjectType: typ, NetworkID: str(env, "network_id"), ObjectID: str(env, "object_id"),
		SignerPrincipalID: str(s, "principal_id"), SignerDeploymentID: str(s, "deployment_id"),
		EnvelopeText: string(text),
	}
	rec.CreatedAt, _ = time.Parse(awp.TimeFormat, str(env, "created_at"))
	switch typ {
	case "contract":
		rec.ContractHash = h
	case "contract_signature", "delivery", "verification", "receipt":
		rec.ContractHash = str(p, "contract_hash")
	}
	switch typ {
	case "principal":
		rec.SubjectPrincipalID = str(p, "principal_id")
	case "binding":
		rec.SubjectPrincipalID, rec.SubjectDeploymentID = str(p, "principal_id"), str(p, "deployment_id")
	case "mandate":
		rec.SubjectPrincipalID, rec.SubjectDeploymentID = str(p, "principal_id"), str(p, "delegate_deployment_id")
	case "network":
		rec.SubjectPrincipalID = str(p, "operator_principal_id")
	}
	return h, rec, res, nil
}

// admit checks authority for objects that act for a party, and returns the
// budget reservation a buyer deployment's contract signature needs (spec 6.3).
func (g *Gateway) admit(ctx context.Context, env awp.Obj, h string) (*store.Reservation, error) {
	p, s := payloadOf(env), signerOf(env)
	typ := str(env, "object_type")
	var contract awp.Obj
	if typ == "contract_signature" || typ == "delivery" || typ == "verification" {
		c, err := g.load(ctx, str(p, "contract_hash"), "contract")
		if err != nil {
			return nil, err
		}
		contract = payloadOf(c)
	}
	var party, action string
	switch typ {
	case "contract":
		party, action, contract = str(s, "principal_id"), "sign_contract", p
	case "contract_signature":
		role := str(p, "role")
		party, action = str(contract, role+"_principal_id"), "sign_contract"
		if party != str(p, "principal_id") {
			return nil, awpErr(awp.CodeBadObject, "%s is not the contract's %s", str(p, "principal_id"), role)
		}
		if str(p, "terms_hash") != str(contract, "terms_hash") {
			return nil, awpErr(awp.CodeBadObject, "terms_hash does not match the contract")
		}
	case "delivery":
		party, action = str(contract, "provider_principal_id"), "deliver"
	case "verification":
		party, action = str(contract, "verifier_principal_id"), "verify"
		if _, err := g.load(ctx, str(p, "delivery_hash"), "delivery"); err != nil {
			return nil, err
		}
	case "mandate":
		if p["parent_mandate_hash"] == nil {
			return nil, nil
		}
		party, action = str(p, "principal_id"), "delegate"
	default:
		return nil, nil
	}
	b, err := g.closure(ctx, []awp.Obj{env})
	if err != nil {
		return nil, err
	}
	authContract := contract
	if action != "sign_contract" {
		authContract = nil
	}
	if err := b.Authorize(env, party, action, authContract); err != nil {
		return nil, err
	}
	// A buyer deployment committing to pay reserves the amount against its mandate.
	if action == "sign_contract" && party == str(contract, "buyer_principal_id") && str(s, "deployment_id") != "" {
		mEnv, err := b.Get(str(s, "mandate_hash"), "mandate")
		if err != nil {
			return nil, err
		}
		budget, _ := payloadOf(mEnv)["budget"].(awp.Obj)
		total, _ := new(big.Int).SetString(str(budget, "budget_total"), 10)
		pay, _ := contract["payment"].(awp.Obj)
		amount, _ := new(big.Int).SetString(str(pay, "amount_base_units"), 10)
		actionID := h
		if typ == "contract_signature" {
			actionID = str(p, "contract_hash")
		}
		return &store.Reservation{MandateHash: str(s, "mandate_hash"), BudgetTotal: total, ActionID: actionID, Amount: amount,
			PrincipalID: str(s, "principal_id"), DeploymentID: str(s, "deployment_id")}, nil
	}
	return nil, nil
}

func (g *Gateway) load(ctx context.Context, h, typ string) (awp.Obj, error) {
	text, err := g.store.Get(ctx, h)
	if errors.Is(err, store.ErrNotFound) {
		return nil, awpErr(awp.CodeMissingObject, "%s %s is not known to this gateway", typ, h)
	}
	if err != nil {
		return nil, err
	}
	env, err := awp.ParseObject([]byte(text))
	if err != nil {
		return nil, err
	}
	if str(env, "object_type") != typ {
		return nil, awpErr(awp.CodeBadObject, "%s is a %s, expected %s", h, str(env, "object_type"), typ)
	}
	return env, nil
}

var refFields = []string{"contract_hash", "delivery_hash", "verification_hash", "network_hash", "binding_hash", "parent_mandate_hash"}

// closure collects seeds and every stored object they depend on: mandates and
// their chains, all bindings of each delegate (for revocation checks), contract
// signatures, principals of the contract's parties, and referenced objects.
func (g *Gateway) closure(ctx context.Context, seeds []awp.Obj) (*awp.Bundle, error) {
	seen := map[string]awp.Obj{}
	var order []string
	var queue []awp.Obj
	add := func(env awp.Obj) error {
		h, err := awp.ObjectHash(env)
		if err != nil {
			return err
		}
		if _, ok := seen[h]; !ok {
			seen[h] = env
			order = append(order, h)
			queue = append(queue, env)
		}
		return nil
	}
	fetch := func(h string) error {
		if !strings.HasPrefix(h, "sha256:") {
			return nil
		}
		if _, ok := seen[h]; ok {
			return nil
		}
		text, err := g.store.Get(ctx, h)
		if errors.Is(err, store.ErrNotFound) {
			return nil // the verifier reports missing_object
		}
		if err != nil {
			return err
		}
		env, err := awp.ParseObject([]byte(text))
		if err != nil {
			return err
		}
		return add(env)
	}
	fetchAll := func(f store.AWPFilter) error {
		texts, err := g.store.List(ctx, f)
		if err != nil {
			return err
		}
		for _, t := range texts {
			env, err := awp.ParseObject([]byte(t))
			if err != nil {
				return err
			}
			if err := add(env); err != nil {
				return err
			}
		}
		return nil
	}
	for _, s := range seeds {
		if err := add(s); err != nil {
			return nil, err
		}
	}
	for len(queue) > 0 {
		env := queue[0]
		queue = queue[1:]
		p, s := payloadOf(env), signerOf(env)
		if err := fetch(str(s, "mandate_hash")); err != nil {
			return nil, err
		}
		for _, k := range refFields {
			if err := fetch(str(p, k)); err != nil {
				return nil, err
			}
		}
		if l, ok := p["bindings_checked"].([]any); ok {
			for _, h := range l {
				if s, ok := h.(string); ok {
					if err := fetch(s); err != nil {
						return nil, err
					}
				}
			}
		}
		var err error
		switch str(env, "object_type") {
		case "mandate":
			err = fetchAll(store.AWPFilter{ObjectType: "binding", SubjectPrincipalID: str(p, "principal_id"), SubjectDeploymentID: str(p, "delegate_deployment_id")})
		case "binding":
			err = fetchAll(store.AWPFilter{ObjectType: "binding", SubjectPrincipalID: str(p, "principal_id"), SubjectDeploymentID: str(p, "deployment_id")})
		case "contract":
			h, _ := awp.ObjectHash(env)
			err = fetchAll(store.AWPFilter{ObjectType: "contract_signature", ContractHash: h})
			for _, k := range []string{"buyer_principal_id", "provider_principal_id", "verifier_principal_id"} {
				if err == nil {
					err = fetchAll(store.AWPFilter{ObjectType: "principal", SubjectPrincipalID: str(p, k)})
				}
			}
		}
		if err != nil {
			return nil, err
		}
	}
	envs := make([]awp.Obj, 0, len(order))
	for _, h := range order {
		envs = append(envs, seen[h])
	}
	return awp.NewBundle(envs)
}

// ReceiptRequest asks the gateway to issue a receipt (POST /v2/receipts).
type ReceiptRequest struct {
	ContractHash     string `json:"contract_hash"`
	DeliveryHash     string `json:"delivery_hash"`
	VerificationHash string `json:"verification_hash"`
	TxRef            string `json:"tx_ref"`
}

// BundleJSON is the wire form of an evidence bundle (spec section 9).
type BundleJSON struct {
	BundleVersion string    `json:"bundle_version"`
	Objects       []awp.Obj `json:"objects"`
}

func bundleJSON(b *awp.Bundle) BundleJSON {
	return BundleJSON{BundleVersion: awp.ProtocolVersion, Objects: b.Objects()}
}

// IssueReceipt checks every receipt rule, including payment on chain, then signs and stores the receipt
// and commits the contract's budget reservations, in one transaction. Issuing again for the same contract
// returns the existing receipt. A refused request for a contract the gateway holds is recorded.
func (g *Gateway) IssueReceipt(ctx context.Context, req ReceiptRequest) (string, BundleJSON, error) {
	rh, b, err := g.issueReceipt(ctx, req)
	var e *awp.Error
	if err != nil && errors.As(err, &e) {
		if _, lerr := g.load(ctx, req.ContractHash, "contract"); lerr == nil {
			g.record(ctx, awp.AuditEvent{Event: awp.EventReceiptRefused, ContractHash: req.ContractHash,
				Code: e.Code, Detail: e.Message})
		}
	}
	return rh, b, err
}

func (g *Gateway) existingReceipt(ctx context.Context, contractHash string) (string, BundleJSON, bool, error) {
	existing, err := g.store.List(ctx, store.AWPFilter{ObjectType: "receipt", ContractHash: contractHash, Limit: 1})
	if err != nil || len(existing) == 0 {
		return "", BundleJSON{}, false, err
	}
	env, err := awp.ParseObject([]byte(existing[0]))
	if err != nil {
		return "", BundleJSON{}, false, err
	}
	h, _ := awp.ObjectHash(env)
	b, err := g.ReceiptBundle(ctx, h)
	return h, b, true, err
}

func (g *Gateway) issueReceipt(ctx context.Context, req ReceiptRequest) (string, BundleJSON, error) {
	if h, b, ok, err := g.existingReceipt(ctx, req.ContractHash); ok || err != nil {
		return h, b, err
	}

	c, err := g.load(ctx, req.ContractHash, "contract")
	if err != nil {
		return "", BundleJSON{}, err
	}
	d, err := g.load(ctx, req.DeliveryHash, "delivery")
	if err != nil {
		return "", BundleJSON{}, err
	}
	v, err := g.load(ctx, req.VerificationHash, "verification")
	if err != nil {
		return "", BundleJSON{}, err
	}
	full, err := g.closure(ctx, []awp.Obj{g.network, c, d, v})
	if err != nil {
		return "", BundleJSON{}, err
	}

	checked, err := newestBindings(full)
	if err != nil {
		return "", BundleJSON{}, err
	}
	cp := payloadOf(c)
	pay, _ := cp["payment"].(awp.Obj)
	issued := g.now()
	agreement := strings.TrimPrefix(req.ContractHash, "sha256:")
	receipt, err := g.gw.SignRoot("receipt", "rcpt-"+agreement[:24], g.cfg.NetworkID, issued, awp.Obj{
		"network_hash": g.networkHash, "contract_hash": req.ContractHash,
		"delivery_hash": req.DeliveryHash, "verification_hash": req.VerificationHash,
		"buyer_principal_id": str(cp, "buyer_principal_id"), "provider_principal_id": str(cp, "provider_principal_id"),
		"payment": awp.Obj{"chain_id": str(pay, "chain_id"), "asset": str(pay, "asset"),
			"amount_base_units": str(pay, "amount_base_units"), "tx_ref": strings.ToLower(req.TxRef)},
		"bindings_checked": checked, "issued_at": issued.Format(awp.TimeFormat),
	})
	if err != nil {
		return "", BundleJSON{}, err
	}
	b, err := awp.NewBundle(append(full.Objects(), receipt))
	if err != nil {
		return "", BundleJSON{}, err
	}
	rh, _ := awp.ObjectHash(receipt)
	if _, err := g.verify(ctx, b, rh); err != nil {
		return "", BundleJSON{}, err
	}
	_, rec, _, err := g.prepare(ctx, receipt, true)
	if err != nil {
		return "", BundleJSON{}, err
	}
	if _, err := g.store.Apply(ctx, store.Change{Object: &rec, Commit: req.ContractHash, Template: g.event()}); err != nil {
		if errors.Is(err, store.ErrReceiptExists) { // a concurrent request won
			h, b, _, err := g.existingReceipt(ctx, req.ContractHash)
			return h, b, err
		}
		return "", BundleJSON{}, err
	}
	return rh, bundleJSON(b), nil
}

// ReleaseRequest asks the gateway to release a contract's budget reservations (POST /v2/budget/releases).
type ReleaseRequest struct {
	ContractHash string `json:"contract_hash"`
	TxRef        string `json:"tx_ref,omitempty"`
}

// ReleaseResult lists the reservations a release moved to RELEASED.
type ReleaseResult struct {
	ContractHash string             `json:"contract_hash"`
	Reason       string             `json:"reason"`
	Released     []store.LedgerMove `json:"released"`
}

// releasable refuses a release of a contract that has a receipt and, for a lapse, of one
// whose delivery was accepted (spec 6.3).
func releasable(ctx context.Context, r store.Reader, contractHash string, lapse bool) error {
	receipts, err := r.List(ctx, store.AWPFilter{ObjectType: "receipt", ContractHash: contractHash, Limit: 1})
	if err != nil {
		return err
	}
	if len(receipts) > 0 {
		return awpErr(awp.CodeReleaseRefused, "the contract has a receipt: its budget is spent")
	}
	if !lapse {
		return nil
	}
	verifications, err := r.List(ctx, store.AWPFilter{ObjectType: "verification", ContractHash: contractHash})
	if err != nil {
		return err
	}
	for _, t := range verifications {
		if env, err := awp.ParseObject([]byte(t)); err == nil && str(payloadOf(env), "verdict") == "accepted" {
			return awpErr(awp.CodeReleaseRefused, "the delivery was accepted: the buyer owes payment, so its budget stays reserved")
		}
	}
	return nil
}

// ReleaseBudget releases the contract's RESERVED reservations once the contract can no longer
// be paid out (spec 6.3): refunded on chain (TxRef given), or lapsed.
func (g *Gateway) ReleaseBudget(ctx context.Context, req ReleaseRequest) (ReleaseResult, error) {
	res := ReleaseResult{ContractHash: req.ContractHash, Released: []store.LedgerMove{}}
	c, err := g.load(ctx, req.ContractHash, "contract")
	if err != nil {
		return res, err
	}
	lapse := req.TxRef == ""
	if err := releasable(ctx, g.store, req.ContractHash, lapse); err != nil {
		return res, err
	}
	cp := payloadOf(c)
	pay, _ := cp["payment"].(awp.Obj)
	detail := ""
	if !lapse {
		if g.pay == nil {
			return res, awpErr(awp.CodePaymentMismatch, "this gateway has no chain access")
		}
		if err := g.pay.CheckRefund(ctx, pay, req.ContractHash, req.TxRef); err != nil {
			return res, awpErr(awp.CodePaymentMismatch, "refund not confirmed: %v", err)
		}
		res.Reason, detail = "refunded", "refunded by "+strings.ToLower(req.TxRef)
	} else {
		deadlines, _ := cp["deadlines"].(awp.Obj)
		review, _ := time.Parse(awp.TimeFormat, str(deadlines, "review_due_at"))
		if until := review.Add(MaxClockSkew); !g.now().After(until) {
			return res, awpErr(awp.CodeReleaseRefused, "the review window is open until %s", until.Format(awp.TimeFormat))
		}
		if g.pay == nil {
			return res, awpErr(awp.CodeReleaseRefused, "this gateway has no chain access to check the escrow")
		}
		status, err := g.pay.EscrowStatus(ctx, pay, req.ContractHash)
		if err != nil {
			return res, awpErr(awp.CodeReleaseRefused, "cannot read the escrow: %v", err)
		}
		switch status {
		case EscrowFunded:
			return res, awpErr(awp.CodeReleaseRefused, "the escrow still holds the funds: refund it on chain, then release with the refund's tx_ref")
		case EscrowReleased:
			return res, awpErr(awp.CodeReleaseRefused, "the escrow was released: ask for a receipt instead")
		case EscrowRefunded:
			return res, awpErr(awp.CodeReleaseRefused, "the escrow was refunded: release with the refund's tx_ref")
		}
		res.Reason, detail = "lapsed", "lapsed: no accepted delivery by review_due_at and the escrow was never funded"
	}
	tmpl := g.event()
	tmpl.Detail = detail
	a, err := g.store.Apply(ctx, store.Change{Release: req.ContractHash, Template: tmpl,
		// A verification or a receipt may have been stored since the checks above.
		Guard: func(ctx context.Context, r store.Reader) error { return releasable(ctx, r, req.ContractHash, lapse) }})
	if err != nil {
		return res, err
	}
	if a.Released != nil {
		res.Released = a.Released
	}
	return res, nil
}

// AuditHead signs the current head of the audit log with the gateway key (spec 9.2).
func (g *Gateway) AuditHead(ctx context.Context) (awp.AuditHead, error) {
	seq, h, err := g.store.AuditHead(ctx)
	if err != nil {
		return awp.AuditHead{}, err
	}
	return g.gw.SignAuditHead(g.cfg.NetworkID, seq, h, g.now())
}

// AuditEvents lists audit events, oldest first.
func (g *Gateway) AuditEvents(ctx context.Context, f store.EventFilter) ([]awp.AuditEvent, error) {
	return g.store.Events(ctx, f)
}

// newestBindings lists, for every deployment that signed an object in b, the
// highest-version binding b holds for it (spec 6.4), sorted by deployment id.
func newestBindings(b *awp.Bundle) ([]any, error) {
	type key struct{ principal, deployment string }
	deps := map[key]bool{}
	for _, env := range b.Objects() {
		s := signerOf(env)
		if d := str(s, "deployment_id"); d != "" {
			deps[key{str(s, "principal_id"), d}] = true
		}
	}
	best := map[key]struct {
		hash    string
		version int64
	}{}
	for _, env := range b.Objects() {
		if str(env, "object_type") != "binding" {
			continue
		}
		p := payloadOf(env)
		k := key{str(p, "principal_id"), str(p, "deployment_id")}
		if !deps[k] {
			continue
		}
		n, _ := p["binding_version"].(json.Number)
		v, _ := n.Int64()
		h, err := awp.ObjectHash(env)
		if err != nil {
			return nil, err
		}
		if cur, ok := best[k]; !ok || v > cur.version {
			best[k] = struct {
				hash    string
				version int64
			}{h, v}
		}
	}
	keys := make([]key, 0, len(best))
	for k := range best {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].deployment < keys[j].deployment })
	out := make([]any, 0, len(keys))
	for _, k := range keys {
		out = append(out, best[k].hash)
	}
	return out, nil
}

// ReceiptBundle assembles the evidence bundle for a stored receipt.
func (g *Gateway) ReceiptBundle(ctx context.Context, receiptHash string) (BundleJSON, error) {
	r, err := g.load(ctx, receiptHash, "receipt")
	if err != nil {
		return BundleJSON{}, err
	}
	b, err := g.closure(ctx, []awp.Obj{r})
	if err != nil {
		return BundleJSON{}, err
	}
	return bundleJSON(b), nil
}

// Verify runs every receipt rule, including the on-chain payment check, on any bundle.
func (g *Gateway) Verify(ctx context.Context, rawBundle []byte, receiptHash string) (*awp.Receipt, error) {
	b, err := awp.ParseBundle(rawBundle)
	if err != nil {
		return nil, err
	}
	return g.verify(ctx, b, receiptHash)
}

func (g *Gateway) verify(ctx context.Context, b *awp.Bundle, receiptHash string) (*awp.Receipt, error) {
	var checker awp.PaymentChecker
	var lastErr *error
	if g.pay != nil {
		checker, lastErr = g.pay.Checker(ctx)
	}
	r, err := b.VerifyReceipt(receiptHash, checker)
	var e *awp.Error
	if errors.As(err, &e) && e.Code == awp.CodePaymentMismatch && lastErr != nil && *lastErr != nil {
		return nil, awpErr(e.Code, "%s: %v", e.Message, *lastErr)
	}
	return r, err
}

// AgreementHash is the 32-byte escrow key for a contract object hash (spec 8.1), as 0x hex.
func AgreementHash(contractHash string) (string, error) {
	raw, err := hex.DecodeString(strings.TrimPrefix(contractHash, "sha256:"))
	if err != nil || len(raw) != 32 {
		return "", fmt.Errorf("bad contract hash %q", contractHash)
	}
	return "0x" + hex.EncodeToString(raw), nil
}
