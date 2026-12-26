package awp

import (
	"encoding/json"
	"math/big"
	"sort"
	"time"
)

// Bundles, authority, contract activation and receipt validity: spec sections 6-9.

const maxChain = 8

// PaymentChecker confirms that the receipt's payment really happened (spec 8.1).
// It receives the receipt payment, the contract payment and the contract's object hash.
type PaymentChecker func(receiptPayment, contractPayment Obj, contractHash string) bool

// Bundle is a set of envelopes keyed by object hash, kept in first-seen order.
type Bundle struct {
	byHash  map[string]Obj
	order   []string
	checked map[string]bool
}

// ParseBundle decodes {"bundle_version": "2.0-draft", "objects": [...]}.
func ParseBundle(raw []byte) (b *Bundle, err error) {
	defer catch(&err)
	var doc struct {
		Version string            `json:"bundle_version"`
		Objects []json.RawMessage `json:"objects"`
	}
	if e := json.Unmarshal(raw, &doc); e != nil || doc.Version != "2.0-draft" || doc.Objects == nil {
		fail(CodeBadObject, "not a 2.0-draft evidence bundle")
	}
	envs := make([]Obj, 0, len(doc.Objects))
	for _, r := range doc.Objects {
		o, e := ParseObject(r)
		if e != nil {
			panic(e)
		}
		envs = append(envs, o)
	}
	return NewBundle(envs)
}

// NewBundle indexes envelopes by object hash; duplicates are ignored.
func NewBundle(envs []Obj) (b *Bundle, err error) {
	defer catch(&err)
	b = &Bundle{byHash: map[string]Obj{}, checked: map[string]bool{}}
	for _, env := range envs {
		h := objectHash(env)
		if _, dup := b.byHash[h]; !dup {
			b.byHash[h] = env
			b.order = append(b.order, h)
		}
	}
	return b, nil
}

// Len is the number of distinct envelopes.
func (b *Bundle) Len() int { return len(b.order) }

// get returns a verified, validated envelope of the given type.
func (b *Bundle) get(h, objectType string) Obj {
	env, ok := b.byHash[h]
	if !ok {
		fail(CodeMissingObject, "%s %s is not in the bundle", objectType, h)
	}
	if !b.checked[h] {
		verifyEnvelope(env)
		validators[env["object_type"].(string)](env)
		b.checked[h] = true
	}
	if env["object_type"] != objectType {
		fail(CodeBadObject, "%s is a %v, expected %s", h, env["object_type"], objectType)
	}
	return env
}

func (b *Bundle) ofType(objectType string) []string {
	var out []string
	for _, h := range b.order {
		if b.byHash[h]["object_type"] == objectType {
			out = append(out, h)
		}
	}
	return out
}

func payloadField(env Obj, k string) any {
	p, _ := env["payload"].(Obj)
	return p[k]
}

func (b *Bundle) principal(pid string) Obj {
	for _, h := range b.ofType("principal") {
		if payloadField(b.byHash[h], "principal_id") == pid {
			return payload(b.get(h, "principal"))
		}
	}
	fail(CodeMissingObject, "principal object for %s is not in the bundle", pid)
	return nil
}

func within(t time.Time, p Obj) bool {
	return !t.Before(ts(p["valid_from"], "valid_from")) && t.Before(ts(p["expires_at"], "expires_at"))
}

func amt(v any) *big.Int { return amount(v, "amount") }

func strSet(v any) map[string]bool {
	out := map[string]bool{}
	l, _ := v.([]any)
	for _, x := range l {
		out[x.(string)] = true
	}
	return out
}

func subset(a, b map[string]bool) bool {
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return true
}

type versioned struct {
	hash    string
	binding Obj
	version int64
}

// bindingsFor returns every binding in the bundle for one principal and
// deployment. Two bindings with the same version are rejected.
func (b *Bundle) bindingsFor(pid, dep string) []versioned {
	var out []versioned
	seen := map[int64]bool{}
	for _, h := range b.ofType("binding") {
		if payloadField(b.byHash[h], "principal_id") != pid || payloadField(b.byHash[h], "deployment_id") != dep {
			continue
		}
		p := payload(b.get(h, "binding"))
		v := integer(p["binding_version"], "binding_version", 1, maxSafeInt)
		if seen[v] {
			fail(CodeBadObject, "two bindings for %s share version %d", dep, v)
		}
		seen[v] = true
		out = append(out, versioned{h, p, v})
	}
	return out
}

// bindingInEffect is the highest-version binding whose valid_from <= t (6.4).
func (b *Bundle) bindingInEffect(pid, dep string, t time.Time) versioned {
	var best *versioned
	for _, x := range b.bindingsFor(pid, dep) {
		if ts(x.binding["valid_from"], "valid_from").After(t) {
			continue
		}
		if best == nil || x.version > best.version {
			x := x
			best = &x
		}
	}
	if best == nil {
		fail(CodeUnauthorized, "no binding of %s is in effect at %s", dep, t.Format(time.RFC3339))
	}
	return *best
}

// signingDeployments is the deployment that signed env plus every delegator in its mandate chain.
func (b *Bundle) signingDeployments(env Obj, out map[string]bool) {
	for i := 0; i <= maxChain && !rootSigned(env); i++ {
		s := signer(env)
		out[s["deployment_id"].(string)] = true
		env = b.get(s["mandate_hash"].(string), "mandate")
		if payload(env)["parent_mandate_hash"] == nil {
			return
		}
	}
}

// checkMandate returns the mandate payload if it and its whole chain are valid at t (6.2).
func (b *Bundle) checkMandate(mh string, t time.Time, depth int) Obj {
	if depth >= maxChain {
		fail(CodeUnauthorized, "mandate chain longer than %d", maxChain)
	}
	env := b.get(mh, "mandate")
	m := payload(env)
	if !within(t, m) {
		fail(CodeUnauthorized, "mandate %s is not valid at %s", mh, t.Format(time.RFC3339))
	}
	if m["parent_mandate_hash"] == nil {
		return m
	}
	parentHash := m["parent_mandate_hash"].(string)
	parent := b.checkMandate(parentHash, t, depth+1)
	pa, ca := strSet(parent["allowed_actions"]), strSet(m["allowed_actions"])
	if !pa["delegate"] || integer(parent["max_depth"], "max_depth", 0, 8) < 1 {
		fail(CodeUnauthorized, "the parent mandate does not allow delegation")
	}
	if m["principal_id"] != parent["principal_id"] {
		fail(CodeUnauthorized, "a delegated mandate must keep the parent's principal")
	}
	if !subset(ca, pa) {
		fail(CodeUnauthorized, "a delegated mandate allows actions its parent does not")
	}
	if integer(m["max_depth"], "max_depth", 0, 8) > integer(parent["max_depth"], "max_depth", 0, 8)-1 {
		fail(CodeUnauthorized, "a delegated mandate must reduce max_depth")
	}
	if ts(m["valid_from"], "valid_from").Before(ts(parent["valid_from"], "valid_from")) ||
		ts(m["expires_at"], "expires_at").After(ts(parent["expires_at"], "expires_at")) {
		fail(CodeUnauthorized, "a delegated mandate outlives its parent")
	}
	cb, pb := m["budget"].(Obj), parent["budget"].(Obj)
	if cb["chain_id"] != pb["chain_id"] || cb["asset"] != pb["asset"] ||
		amt(cb["amount_per_action"]).Cmp(amt(pb["amount_per_action"])) > 0 ||
		amt(cb["budget_total"]).Cmp(amt(pb["budget_total"])) > 0 {
		fail(CodeUnauthorized, "a delegated mandate widens the budget")
	}
	if parent["counterparties"] != nil &&
		(m["counterparties"] == nil || !subset(strSet(m["counterparties"]), strSet(parent["counterparties"]))) {
		fail(CodeUnauthorized, "a delegated mandate widens counterparties")
	}
	if signer(env)["mandate_hash"] != parentHash {
		fail(CodeUnauthorized, "a delegated mandate must be signed under its parent")
	}
	// Authority cascades: the delegator must still be authorized at t, not only when it signed.
	b.authorizeAt(env, m["principal_id"].(string), "delegate", nil, "", t, depth+1)
	return m
}

// authorize checks that env's signer may perform action for principal party
// at the object's created_at (6.1, 6.4).
func (b *Bundle) authorize(env Obj, party, action string, contract Obj, counterparty string, depth int) {
	b.authorizeAt(env, party, action, contract, counterparty, time.Time{}, depth)
}

// authorizeAt is authorize at time at; the zero time means the object's created_at.
func (b *Bundle) authorizeAt(env Obj, party, action string, contract Obj, counterparty string, at time.Time, depth int) {
	s := signer(env)
	if s["principal_id"] != party {
		fail(CodeUnauthorized, "%v is signed for %v, not %s", env["object_type"], s["principal_id"], party)
	}
	if rootSigned(env) {
		return
	}
	t := at
	if t.IsZero() {
		t = ts(env["created_at"], "created_at")
	}
	m := b.checkMandate(s["mandate_hash"].(string), t, depth)
	if m["principal_id"] != party || m["delegate_deployment_id"] != s["deployment_id"] {
		fail(CodeUnauthorized, "the mandate does not name this principal and deployment")
	}
	bind := payload(b.get(m["binding_hash"].(string), "binding"))
	if bind["principal_id"] != party || bind["deployment_id"] != s["deployment_id"] ||
		bind["deployment_pubkey"] != s["pubkey"] {
		fail(CodeUnauthorized, "the binding does not match the signer")
	}
	if eff := b.bindingInEffect(party, s["deployment_id"].(string), t); eff.hash != m["binding_hash"] {
		fail(CodeUnauthorized, "binding version %v was superseded by version %d (%v)",
			bind["binding_version"], eff.version, eff.binding["status"])
	}
	if bind["status"] != "active" || !within(t, bind) {
		fail(CodeUnauthorized, "the binding is %v or not valid at signing time", bind["status"])
	}
	if !strSet(m["allowed_actions"])[action] {
		fail(CodeUnauthorized, "the mandate does not allow %s", action)
	}
	if contract != nil && action == "sign_contract" && party == contract["buyer_principal_id"] {
		pay, bud := contract["payment"].(Obj), m["budget"].(Obj)
		if pay["chain_id"] != bud["chain_id"] || pay["asset"] != bud["asset"] {
			fail(CodeUnauthorized, "the contract pays in an asset the mandate does not cover")
		}
		if amt(pay["amount_base_units"]).Cmp(amt(bud["amount_per_action"])) > 0 {
			fail(CodeUnauthorized, "the contract amount exceeds the mandate's amount_per_action")
		}
	}
	if counterparty != "" && m["counterparties"] != nil && !strSet(m["counterparties"])[counterparty] {
		fail(CodeUnauthorized, "the counterparty is not allowed by the mandate")
	}
}

// activeContract returns the contract envelope and its accepted signature envelopes (section 7).
func (b *Bundle) activeContract(ch string) (Obj, []Obj) {
	cEnv := b.get(ch, "contract")
	c := payload(cEnv)
	buyer, provider := c["buyer_principal_id"].(string), c["provider_principal_id"].(string)
	other := map[string]string{buyer: provider, provider: buyer}
	signerParty := signer(cEnv)["principal_id"].(string)
	b.authorize(cEnv, signerParty, "sign_contract", c, other[signerParty], 0)

	roles := map[string]string{"buyer": buyer, "provider": provider, "verifier": c["verifier_principal_id"].(string)}
	needed := map[string]bool{"buyer": true, "provider": true}
	if roles["verifier"] != buyer {
		needed["verifier"] = true
	}
	accepted := map[string]Obj{}
	var sigs []Obj
	for _, h := range b.ofType("contract_signature") {
		if payloadField(b.byHash[h], "contract_hash") != ch {
			continue
		}
		err := try(func() {
			env := b.get(h, "contract_signature")
			s := payload(env)
			role := s["role"].(string)
			if accepted[role] != nil || !needed[role] || s["principal_id"] != roles[role] || s["terms_hash"] != c["terms_hash"] {
				return
			}
			b.authorize(env, roles[role], "sign_contract", c, other[roles[role]], 0)
			accepted[role] = s
			sigs = append(sigs, env)
		})
		_ = err // an invalid signature simply does not count
	}
	for _, r := range []string{"buyer", "provider", "verifier"} {
		if needed[r] && accepted[r] == nil {
			fail(CodeContractNotActive, "no valid contract_signature for %s", r)
		}
	}
	return cEnv, sigs
}

type declaration struct {
	by    string
	names map[string]bool
}

func related(a, c string, principals map[string]Obj, decls []declaration) bool {
	if strSet(principals[a]["affiliations"])[c] || strSet(principals[c]["affiliations"])[a] {
		return true
	}
	for _, d := range decls {
		if (d.by == a && d.names[c]) || (d.by == c && d.names[a]) {
			return true
		}
	}
	return false
}

func relNames(v any) map[string]bool {
	out := map[string]bool{}
	l, _ := v.([]any)
	for _, r := range l {
		out[r.(Obj)["principal_id"].(string)] = true
	}
	return out
}

// Receipt summarizes a valid receipt.
type Receipt struct {
	ReceiptHash, NetworkID, ContractID string
	Buyer, Provider, Verifier          string
	ChainID, Asset, AmountBaseUnits    string
}

// VerifyReceipt checks every section 8 rule for the receipt with hash rh.
func (b *Bundle) VerifyReceipt(rh string, checker PaymentChecker) (out *Receipt, err error) {
	defer catch(&err)
	rEnv := b.get(rh, "receipt")
	r := payload(rEnv)

	n := payload(b.get(r["network_hash"].(string), "network"))
	if n["network_id"] != rEnv["network_id"] || !strSet(n["gateway_keys"])[signer(rEnv)["pubkey"].(string)] {
		fail(CodeGatewayNotListed, "the receipt is not signed by a gateway of its network")
	}

	ch := r["contract_hash"].(string)
	cEnv, sigEnvs := b.activeContract(ch)
	c := payload(cEnv)
	buyer, provider := c["buyer_principal_id"].(string), c["provider_principal_id"].(string)
	verifier := c["verifier_principal_id"].(string)
	if r["buyer_principal_id"] != buyer || r["provider_principal_id"] != provider {
		fail(CodeBadObject, "the receipt names different parties than the contract")
	}
	cp := c["payment"].(Obj)
	if integer(cp["fee_bps"], "fee_bps", 0, maxFeeBps) > integer(n["max_fee_bps"], "max_fee_bps", 0, maxFeeBps) {
		fail(CodeFeeOverCap, "fee %v bps exceeds the network cap %v", cp["fee_bps"], n["max_fee_bps"])
	}

	dh := r["delivery_hash"].(string)
	dEnv := b.get(dh, "delivery")
	d := payload(dEnv)
	if d["contract_hash"] != ch {
		fail(CodeBadObject, "the delivery belongs to another contract")
	}
	b.authorize(dEnv, provider, "deliver", nil, "", 0)
	deadlines := c["deadlines"].(Obj)
	submitted := ts(d["submitted_at"], "submitted_at")
	if submitted.After(ts(deadlines["delivery_due_at"], "delivery_due_at")) {
		fail(CodeLateDelivery, "the delivery was submitted after delivery_due_at")
	}

	vEnv := b.get(r["verification_hash"].(string), "verification")
	v := payload(vEnv)
	b.authorize(vEnv, verifier, "verify", nil, "", 0)
	if v["delivery_hash"] != dh || v["contract_hash"] != ch || v["verdict"] != "accepted" {
		fail(CodeNotAccepted, "the designated verifier did not accept this delivery")
	}

	checkedByDep := map[string]Obj{}
	for _, h := range r["bindings_checked"].([]any) {
		p := payload(b.get(h.(string), "binding"))
		dep := p["deployment_id"].(string)
		if checkedByDep[dep] != nil {
			fail(CodeBadObject, "bindings_checked lists %s twice", dep)
		}
		checkedByDep[dep] = p
	}
	deps := map[string]bool{}
	for _, env := range append(append([]Obj{cEnv}, sigEnvs...), dEnv, vEnv) {
		b.signingDeployments(env, deps)
	}
	for _, dep := range sortedKeys(deps) {
		p := checkedByDep[dep]
		if p == nil {
			fail(CodeStatusUnchecked, "the gateway did not check the binding status of %s", dep)
		}
		var newest int64
		for _, x := range b.bindingsFor(p["principal_id"].(string), dep) {
			if x.version > newest {
				newest = x.version
			}
		}
		if v := integer(p["binding_version"], "binding_version", 1, maxSafeInt); v != newest {
			fail(CodeStatusUnchecked, "bindings_checked names version %d of %s, but version %d is in the bundle", v, dep, newest)
		}
	}

	rp := r["payment"].(Obj)
	if rp["chain_id"] != cp["chain_id"] || rp["asset"] != cp["asset"] || rp["amount_base_units"] != cp["amount_base_units"] {
		fail(CodePaymentMismatch, "the receipt payment differs from the contract")
	}
	if checker == nil || !checker(rp, cp, ch) {
		fail(CodePaymentMismatch, "payment %v is not confirmed", rp["tx_ref"])
	}

	principals := map[string]Obj{}
	for _, p := range []string{buyer, provider, verifier} {
		principals[p] = b.principal(p)
	}
	var decls []declaration
	for _, env := range sigEnvs {
		s := payload(env)
		decls = append(decls, declaration{s["principal_id"].(string), relNames(s["declared_relationships"])})
	}
	decls = append(decls, declaration{verifier, relNames(v["declared_relationships"])})
	if related(buyer, provider, principals, decls) {
		fail(CodeNotIndependent, "buyer and provider are related")
	}
	if related(verifier, provider, principals, decls) {
		fail(CodeNotIndependent, "the verifier is related to the provider")
	}

	checked := ts(v["checked_at"], "checked_at")
	if checked.Before(submitted) || checked.After(ts(deadlines["review_due_at"], "review_due_at")) ||
		checked.After(ts(r["issued_at"], "issued_at")) {
		fail(CodeBadTimeOrder, "need submitted_at <= checked_at <= review_due_at and checked_at <= issued_at")
	}

	return &Receipt{
		ReceiptHash: rh, NetworkID: n["network_id"].(string), ContractID: c["contract_id"].(string),
		Buyer: buyer, Provider: provider, Verifier: verifier,
		ChainID: cp["chain_id"].(string), Asset: cp["asset"].(string), AmountBaseUnits: cp["amount_base_units"].(string),
	}, nil
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
