package awp

import (
	"regexp"
	"strconv"
	"strings"
)

var reTxRef = regexp.MustCompile(`^[1-9][0-9]{0,19}:0x[0-9a-f]{64}$`)

// Per-object payload rules, spec section 5.

const maxFeeBps = 1000

var actions = map[string]bool{"quote": true, "sign_contract": true, "deliver": true, "verify": true, "delegate": true}

func principalList(v any, field string) []string {
	l := list(v, field, 0, 256)
	seen := map[string]bool{}
	out := make([]string, 0, len(l))
	for i, x := range l {
		p := principal(x, field+"["+itoa(i)+"]")
		if seen[p] {
			fail(CodeBadObject, "%s has duplicates", field)
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

func relationships(v any, field string) {
	for i, x := range list(v, field, 0, 64) {
		f := field + "[" + itoa(i) + "]"
		r := fields(x, f, []string{"principal_id", "relation"})
		principal(r["principal_id"], f+".principal_id")
		str(r["relation"], f+".relation", 1, 100)
	}
}

func validity(p Obj, field string) {
	if !ts(p["valid_from"], field+".valid_from").Before(ts(p["expires_at"], field+".expires_at")) {
		fail(CodeBadObject, "%s: valid_from must be before expires_at", field)
	}
}

func rootOf(env Obj, pid, what string) {
	if !rootSigned(env) || signer(env)["principal_id"] != pid {
		fail(CodeBadObject, "%s must be signed by the root key of %s", what, pid)
	}
}

func vPrincipal(env Obj) {
	p := fields(env["payload"], "principal", []string{"principal_id", "kind", "display_name",
		"verification_level", "attestations", "affiliations"})
	pid := principal(p["principal_id"], "principal_id")
	rootOf(env, pid, "principal")
	if k := p["kind"]; k != "person" && k != "organization" {
		fail(CodeBadObject, "kind must be person or organization")
	}
	str(p["display_name"], "display_name", 1, 200)
	switch p["verification_level"] {
	case "none", "self", "kyc", "kyb":
	default:
		fail(CodeBadObject, "verification_level must be none, self, kyc or kyb")
	}
	for i, a := range list(p["attestations"], "attestations", 0, 32) {
		f := "attestations[" + itoa(i) + "]"
		att := fields(a, f, []string{"issuer", "type", "ref"})
		for _, k := range []string{"issuer", "type", "ref"} {
			str(att[k], f+"."+k, 1, 200)
		}
	}
	for _, a := range principalList(p["affiliations"], "affiliations") {
		if a == pid {
			fail(CodeBadObject, "a principal cannot list itself in affiliations")
		}
	}
}

func vNetwork(env Obj) {
	p := fields(env["payload"], "network", []string{"network_id", "operator_principal_id", "gateway_keys",
		"settlement_assets", "max_fee_bps"})
	if networkID(p["network_id"], "network_id") != env["network_id"] {
		fail(CodeBadObject, "payload.network_id must equal envelope network_id")
	}
	rootOf(env, principal(p["operator_principal_id"], "operator_principal_id"), "network")
	seen := map[string]bool{}
	for i, k := range list(p["gateway_keys"], "gateway_keys", 1, 16) {
		b64(k, "gateway_keys["+itoa(i)+"]", 32)
		if seen[k.(string)] {
			fail(CodeBadObject, "gateway_keys must be distinct")
		}
		seen[k.(string)] = true
	}
	for i, a := range list(p["settlement_assets"], "settlement_assets", 0, 32) {
		f := "settlement_assets[" + itoa(i) + "]"
		sa := fields(a, f, []string{"chain_id", "asset", "symbol"})
		chainID(sa["chain_id"], f+".chain_id")
		asset(sa["asset"], f+".asset")
		str(sa["symbol"], f+".symbol", 1, 16)
	}
	integer(p["max_fee_bps"], "max_fee_bps", 0, maxFeeBps)
}

func vBinding(env Obj) {
	p := fields(env["payload"], "binding", []string{"principal_id", "deployment_id", "deployment_pubkey",
		"binding_version", "status", "valid_from", "expires_at"})
	rootOf(env, principal(p["principal_id"], "principal_id"), "binding")
	pub := b64(p["deployment_pubkey"], "deployment_pubkey", 32)
	if d, _ := p["deployment_id"].(string); !reDeploy.MatchString(d) || d != DeploymentID(pub) {
		fail(CodeBadObject, "deployment_id must match deployment_pubkey")
	}
	integer(p["binding_version"], "binding_version", 1, maxSafeInt)
	switch p["status"] {
	case "active", "suspended", "revoked":
	default:
		fail(CodeBadObject, "status must be active, suspended or revoked")
	}
	validity(p, "binding")
}

func budget(v any, field string) Obj {
	b := fields(v, field, []string{"chain_id", "asset", "amount_per_action", "budget_total"})
	chainID(b["chain_id"], field+".chain_id")
	asset(b["asset"], field+".asset")
	if amount(b["amount_per_action"], field+".amount_per_action").Cmp(amount(b["budget_total"], field+".budget_total")) > 0 {
		fail(CodeBadObject, "%s: amount_per_action exceeds budget_total", field)
	}
	return b
}

func vMandate(env Obj) {
	p := fields(env["payload"], "mandate", []string{"principal_id", "delegate_deployment_id", "binding_hash",
		"parent_mandate_hash", "allowed_actions", "budget", "counterparties", "valid_from", "expires_at", "max_depth"})
	pid := principal(p["principal_id"], "principal_id")
	match(reDeploy, p["delegate_deployment_id"], "delegate_deployment_id", "a deployment id")
	hashRef(p["binding_hash"], "binding_hash")
	if p["parent_mandate_hash"] == nil {
		rootOf(env, pid, "root mandate")
	} else {
		hashRef(p["parent_mandate_hash"], "parent_mandate_hash")
		if rootSigned(env) || signer(env)["principal_id"] != pid {
			fail(CodeBadObject, "a delegated mandate is signed by the parent's delegate deployment")
		}
	}
	acts := list(p["allowed_actions"], "allowed_actions", 1, len(actions))
	seen := map[string]bool{}
	for _, a := range acts {
		s, _ := a.(string)
		if !actions[s] || seen[s] {
			fail(CodeBadObject, "allowed_actions must be a non-empty subset of the defined actions")
		}
		seen[s] = true
	}
	budget(p["budget"], "budget")
	if p["counterparties"] != nil {
		principalList(p["counterparties"], "counterparties")
	}
	validity(p, "mandate")
	integer(p["max_depth"], "max_depth", 0, 8)
}

func vContract(env Obj) {
	p := fields(env["payload"], "contract", []string{"contract_id", "buyer_principal_id", "provider_principal_id",
		"verifier_principal_id", "terms", "terms_hash", "payment", "deadlines", "dispute_policy_id"}, "split")
	str(p["contract_id"], "contract_id", 1, 128)
	buyer := principal(p["buyer_principal_id"], "buyer_principal_id")
	provider := principal(p["provider_principal_id"], "provider_principal_id")
	verifier := principal(p["verifier_principal_id"], "verifier_principal_id")
	if buyer == provider {
		fail(CodeBadObject, "buyer and provider must differ")
	}
	if verifier == provider {
		fail(CodeBadObject, "the verifier must not be the provider")
	}
	if s := signer(env)["principal_id"]; s != buyer && s != provider {
		fail(CodeBadObject, "a contract offer is signed by the buyer or the provider")
	}
	terms, ok := p["terms"].(Obj)
	if !ok || len(terms) == 0 {
		fail(CodeBadObject, "terms must be a non-empty object")
	}
	if hashRef(p["terms_hash"], "terms_hash") != termsHash(terms) {
		fail(CodeBadObject, "terms_hash does not match terms")
	}
	pay := fields(p["payment"], "payment", []string{"chain_id", "asset", "amount_base_units", "fee_bps", "fee_recipient", "escrow", "payee"})
	chainID(pay["chain_id"], "payment.chain_id")
	asset(pay["asset"], "payment.asset")
	if amount(pay["amount_base_units"], "payment.amount_base_units").Sign() == 0 {
		fail(CodeBadObject, "payment.amount_base_units must be positive")
	}
	integer(pay["fee_bps"], "payment.fee_bps", 0, maxFeeBps)
	principal(pay["fee_recipient"], "payment.fee_recipient")
	asset(pay["escrow"], "payment.escrow")
	asset(pay["payee"], "payment.payee")
	d := fields(p["deadlines"], "deadlines", []string{"delivery_due_at", "review_due_at"})
	if !ts(d["delivery_due_at"], "delivery_due_at").Before(ts(d["review_due_at"], "review_due_at")) {
		fail(CodeBadObject, "delivery_due_at must be before review_due_at")
	}
	if s, ok := p["split"]; ok {
		var total int64
		for i, e := range list(s, "split", 1, 64) {
			f := "split[" + itoa(i) + "]"
			entry := fields(e, f, []string{"principal_id", "share_bps"})
			principal(entry["principal_id"], f+".principal_id")
			total += integer(entry["share_bps"], f+".share_bps", 1, 10000)
		}
		if total != 10000 {
			fail(CodeBadObject, "split shares must sum to 10000")
		}
	}
	str(p["dispute_policy_id"], "dispute_policy_id", 1, 128)
}

func vContractSignature(env Obj) {
	p := fields(env["payload"], "contract_signature", []string{"contract_hash", "role", "principal_id",
		"terms_hash", "declared_relationships"})
	hashRef(p["contract_hash"], "contract_hash")
	switch p["role"] {
	case "buyer", "provider", "verifier":
	default:
		fail(CodeBadObject, "role must be buyer, provider or verifier")
	}
	if principal(p["principal_id"], "principal_id") != signer(env)["principal_id"] {
		fail(CodeBadObject, "principal_id must equal signer.principal_id")
	}
	hashRef(p["terms_hash"], "terms_hash")
	relationships(p["declared_relationships"], "declared_relationships")
}

func vDelivery(env Obj) {
	p := fields(env["payload"], "delivery", []string{"contract_hash", "artifacts", "submitted_at"})
	hashRef(p["contract_hash"], "contract_hash")
	for i, a := range list(p["artifacts"], "artifacts", 1, 64) {
		f := "artifacts[" + itoa(i) + "]"
		art := fields(a, f, []string{"name", "hash_algorithm", "digest", "size_bytes", "media_type", "uri"})
		str(art["name"], f+".name", 1, 200)
		if art["hash_algorithm"] != "sha256" {
			fail(CodeBadObject, "hash_algorithm must be sha256")
		}
		match(reHex64, art["digest"], f+".digest", "64 lowercase hex")
		integer(art["size_bytes"], f+".size_bytes", 0, maxSafeInt)
		str(art["media_type"], f+".media_type", 1, 100)
		str(art["uri"], f+".uri", 1, 2000)
	}
	ts(p["submitted_at"], "submitted_at")
}

func vVerification(env Obj) {
	p := fields(env["payload"], "verification", []string{"contract_hash", "delivery_hash", "verdict", "reasons",
		"declared_relationships", "checked_at"})
	hashRef(p["contract_hash"], "contract_hash")
	hashRef(p["delivery_hash"], "delivery_hash")
	if v := p["verdict"]; v != "accepted" && v != "rejected" {
		fail(CodeBadObject, "verdict must be accepted or rejected")
	}
	str(p["reasons"], "reasons", 0, 4000)
	relationships(p["declared_relationships"], "declared_relationships")
	ts(p["checked_at"], "checked_at")
}

func vReceipt(env Obj) {
	p := fields(env["payload"], "receipt", []string{"network_hash", "contract_hash", "delivery_hash",
		"verification_hash", "buyer_principal_id", "provider_principal_id", "payment", "bindings_checked", "issued_at"})
	for _, k := range []string{"network_hash", "contract_hash", "delivery_hash", "verification_hash"} {
		hashRef(p[k], k)
	}
	principal(p["buyer_principal_id"], "buyer_principal_id")
	principal(p["provider_principal_id"], "provider_principal_id")
	pay := fields(p["payment"], "payment", []string{"chain_id", "asset", "amount_base_units", "tx_ref"})
	chainID(pay["chain_id"], "payment.chain_id")
	asset(pay["asset"], "payment.asset")
	amount(pay["amount_base_units"], "payment.amount_base_units")
	if ref := str(pay["tx_ref"], "payment.tx_ref", 1, 200); !reTxRef.MatchString(ref) || ref[:strings.IndexByte(ref, ':')] != pay["chain_id"] {
		fail(CodeBadObject, "payment.tx_ref must be <chain_id>:0x<64 lowercase hex>")
	}
	seen := map[string]bool{}
	for i, h := range list(p["bindings_checked"], "bindings_checked", 0, 64) {
		ref := hashRef(h, "bindings_checked["+itoa(i)+"]")
		if seen[ref] {
			fail(CodeBadObject, "bindings_checked must list distinct binding hashes")
		}
		seen[ref] = true
	}
	ts(p["issued_at"], "issued_at")
	if !rootSigned(env) {
		fail(CodeBadObject, "a receipt is signed by a gateway key, not a deployment")
	}
}

var validators = map[string]func(Obj){
	"principal": vPrincipal, "network": vNetwork, "binding": vBinding, "mandate": vMandate,
	"contract": vContract, "contract_signature": vContractSignature, "delivery": vDelivery,
	"verification": vVerification, "receipt": vReceipt,
}

// ValidateObject checks an envelope's payload against its section 5 rules.
// Call VerifyEnvelope first.
func ValidateObject(env Obj) (err error) {
	defer catch(&err)
	validators[env["object_type"].(string)](env)
	return nil
}

func itoa(i int) string { return strconv.Itoa(i) }
