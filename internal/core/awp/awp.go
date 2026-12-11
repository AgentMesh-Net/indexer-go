// Package awp verifies AgentMesh-Net Accountable Work Protocol (AWP) 2.0-draft
// objects: envelopes, per-object rules, authority chains and work receipts.
//
// Spec: spec/awp/accountable-work-protocol-2.0-draft.md. This is an independent
// implementation written from the spec; spec/awp/test-vectors is the shared
// conformance suite with the Python reference implementation.
package awp

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/AgentMesh-Net/indexer-go/internal/core/canonicaljson"
)

const (
	Protocol        = "agentmesh-net"
	ProtocolVersion = "2.0-draft"
	SignDomain      = "AMN/2.0-draft/sign\n"
	maxSafeInt      = 1<<53 - 1
)

// Result codes from spec section 8.
const (
	CodeBadSignature      = "bad_signature"
	CodeBadObject         = "bad_object"
	CodeMissingObject     = "missing_object"
	CodeGatewayNotListed  = "gateway_not_listed"
	CodeContractNotActive = "contract_not_active"
	CodeFeeOverCap        = "fee_over_cap"
	CodeUnauthorized      = "unauthorized"
	CodeLateDelivery      = "late_delivery"
	CodeNotAccepted       = "not_accepted"
	CodeStatusUnchecked   = "status_unchecked"
	CodePaymentMismatch   = "payment_mismatch"
	CodeNotIndependent    = "not_independent"
	CodeBadTimeOrder      = "bad_time_order"
)

// Error is a failed protocol rule. Code is one of the Code* constants.
type Error struct {
	Code    string
	Message string
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

// Obj is a decoded JSON object. Numbers are json.Number so integers stay exact.
type Obj = map[string]any

// Rule checks unwind with panic(*Error); every exported function recovers it.
func fail(code, format string, a ...any) {
	panic(&Error{Code: code, Message: fmt.Sprintf(format, a...)})
}

func catch(err *error) {
	if r := recover(); r != nil {
		e, ok := r.(*Error)
		if !ok {
			panic(r)
		}
		*err = e
	}
}

// try runs f and returns the rule it broke, or nil.
func try(f func()) (e *Error) {
	defer func() {
		if r := recover(); r != nil {
			var ok bool
			if e, ok = r.(*Error); !ok {
				panic(r)
			}
		}
	}()
	f()
	return nil
}

// ParseObject decodes one JSON object, keeping numbers exact.
func ParseObject(raw []byte) (Obj, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, &Error{CodeBadObject, "invalid JSON: " + err.Error()}
	}
	if dec.More() {
		return nil, &Error{CodeBadObject, "trailing data after JSON object"}
	}
	o, ok := v.(Obj)
	if !ok {
		return nil, &Error{CodeBadObject, "not a JSON object"}
	}
	return o, nil
}

// ── encoding checks (spec section 2) ────────────────────────────────────────

var (
	reTS        = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$`)
	reAmount    = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)
	reChain     = regexp.MustCompile(`^[1-9][0-9]{0,19}$`)
	reAsset     = regexp.MustCompile(`^0x[0-9a-f]{40}$`)
	reNetwork   = regexp.MustCompile(`^net:[a-z0-9][a-z0-9.-]{1,62}$`)
	reB64       = regexp.MustCompile(`^[A-Za-z0-9+/]*={0,2}$`)
	reHash      = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	rePrincipal = regexp.MustCompile(`^amn:pr:[0-9a-f]{40}$`)
	reDeploy    = regexp.MustCompile(`^amn:dep:[0-9a-f]{40}$`)
	reHex64     = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func fields(v any, field string, required []string, optional ...string) Obj {
	o, ok := v.(Obj)
	if !ok {
		fail(CodeBadObject, "%s must be an object", field)
	}
	allowed := map[string]bool{}
	for _, k := range required {
		allowed[k] = true
		if _, ok := o[k]; !ok {
			fail(CodeBadObject, "%s missing %s", field, k)
		}
	}
	for _, k := range optional {
		allowed[k] = true
	}
	for k := range o {
		if !allowed[k] {
			fail(CodeBadObject, "%s has unknown field %s", field, k)
		}
	}
	return o
}

func str(v any, field string, lo, hi int) string {
	s, ok := v.(string)
	if n := utf8.RuneCountInString(s); !ok || n < lo || n > hi {
		fail(CodeBadObject, "%s must be a string of %d-%d chars", field, lo, hi)
	}
	return s
}

func integer(v any, field string, lo, hi int64) int64 {
	n, ok := v.(json.Number)
	if !ok {
		fail(CodeBadObject, "%s must be an integer", field)
	}
	i, err := strconv.ParseInt(string(n), 10, 64)
	if err != nil || i < lo || i > hi {
		fail(CodeBadObject, "%s must be an integer in [%d, %d]", field, lo, hi)
	}
	return i
}

func ts(v any, field string) time.Time {
	s, ok := v.(string)
	if !ok || !reTS.MatchString(s) {
		fail(CodeBadObject, "%s must be YYYY-MM-DDTHH:MM:SSZ", field)
	}
	t, err := time.Parse("2006-01-02T15:04:05Z", s)
	if err != nil {
		fail(CodeBadObject, "%s is not a real date", field)
	}
	return t
}

func amount(v any, field string) *big.Int {
	s, ok := v.(string)
	if !ok || !reAmount.MatchString(s) || len(s) > 78 {
		fail(CodeBadObject, "%s must be a decimal string of base units", field)
	}
	n, _ := new(big.Int).SetString(s, 10)
	return n
}

func match(re *regexp.Regexp, v any, field, what string) string {
	s, ok := v.(string)
	if !ok || !re.MatchString(s) {
		fail(CodeBadObject, "%s must be %s", field, what)
	}
	return s
}

func chainID(v any, f string) string   { return match(reChain, v, f, "a decimal chain id string") }
func asset(v any, f string) string     { return match(reAsset, v, f, "a lowercase 0x address") }
func hashRef(v any, f string) string   { return match(reHash, v, f, "sha256:<64 hex>") }
func principal(v any, f string) string { return match(rePrincipal, v, f, "a principal id") }
func networkID(v any, f string) string { return match(reNetwork, v, f, "net:<name>") }

func b64(v any, field string, n int) []byte {
	s, ok := v.(string)
	if !ok || strings.ContainsAny(s, "-_") || !reB64.MatchString(s) {
		fail(CodeBadObject, "%s must be standard base64", field)
	}
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(raw) != n {
		fail(CodeBadObject, "%s must decode to %d bytes", field, n)
	}
	return raw
}

func list(v any, field string, lo, hi int) []any {
	l, ok := v.([]any)
	if !ok || len(l) < lo || len(l) > hi {
		fail(CodeBadObject, "%s must be a list of %d-%d entries", field, lo, hi)
	}
	return l
}

// ── identifiers and hashes (spec section 3) ─────────────────────────────────

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// PrincipalID derives a principal id from a root public key.
func PrincipalID(pub []byte) string { return "amn:pr:" + sha256Hex(pub)[:40] }

// DeploymentID derives a deployment id from a deployment public key.
func DeploymentID(pub []byte) string { return "amn:dep:" + sha256Hex(pub)[:40] }

func canonical(v any) []byte {
	raw, err := json.Marshal(v)
	if err != nil {
		fail(CodeBadObject, "cannot encode: %v", err)
	}
	out, err := canonicaljson.CanonicalizeRaw(raw)
	if err != nil {
		fail(CodeBadObject, "cannot canonicalize: %v", err)
	}
	return out
}

// ObjectHash is "sha256:" + hex(SHA-256(JCS(envelope))), signature included.
func ObjectHash(env Obj) (h string, err error) {
	defer catch(&err)
	return "sha256:" + sha256Hex(canonical(env)), nil
}

func objectHash(env Obj) string { return "sha256:" + sha256Hex(canonical(env)) }

func termsHash(terms Obj) string { return "sha256:" + sha256Hex(canonical(terms)) }

// ── envelope (spec section 4) ───────────────────────────────────────────────

var envelopeFields = []string{"protocol", "protocol_version", "network_id", "object_type",
	"object_id", "created_at", "payload", "signer", "signature"}

var objectTypes = map[string]bool{"principal": true, "network": true, "binding": true, "mandate": true,
	"contract": true, "contract_signature": true, "delivery": true, "verification": true, "receipt": true}

// Preimage is the domain prefix followed by JCS of the envelope without "signature".
func Preimage(env Obj) (p []byte, err error) {
	defer catch(&err)
	return preimage(env), nil
}

func preimage(env Obj) []byte {
	body := make(Obj, len(env))
	for k, v := range env {
		if k != "signature" {
			body[k] = v
		}
	}
	return append([]byte(SignDomain), canonical(body)...)
}

// Sign fills in env["signature"] with an Ed25519 signature over Preimage(env).
func Sign(priv ed25519.PrivateKey, env Obj) (err error) {
	defer catch(&err)
	env["signature"] = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, preimage(env)))
	return nil
}

// VerifyEnvelope checks envelope structure and signature.
func VerifyEnvelope(env Obj) (err error) {
	defer catch(&err)
	verifyEnvelope(env)
	return nil
}

func verifyEnvelope(env Obj) {
	fields(env, "envelope", envelopeFields)
	if env["protocol"] != Protocol || env["protocol_version"] != ProtocolVersion {
		fail(CodeBadObject, "unsupported protocol or version")
	}
	networkID(env["network_id"], "network_id")
	if ot, _ := env["object_type"].(string); !objectTypes[ot] {
		fail(CodeBadObject, "unknown object_type %v", env["object_type"])
	}
	str(env["object_id"], "object_id", 1, 128)
	ts(env["created_at"], "created_at")
	if _, ok := env["payload"].(Obj); !ok {
		fail(CodeBadObject, "payload must be an object")
	}
	signer := fields(env["signer"], "signer", []string{"algo", "pubkey", "principal_id"}, "deployment_id", "mandate_hash")
	if signer["algo"] != "ed25519" {
		fail(CodeBadObject, "signer.algo must be ed25519")
	}
	pub := b64(signer["pubkey"], "signer.pubkey", ed25519.PublicKeySize)
	principal(signer["principal_id"], "signer.principal_id")
	_, hasDep := signer["deployment_id"]
	_, hasMandate := signer["mandate_hash"]
	switch {
	case hasDep != hasMandate:
		fail(CodeBadObject, "signer.deployment_id and signer.mandate_hash go together")
	case hasDep:
		if signer["deployment_id"] != DeploymentID(pub) {
			fail(CodeBadObject, "signer.deployment_id does not match signer.pubkey")
		}
		hashRef(signer["mandate_hash"], "signer.mandate_hash")
	case signer["principal_id"] != PrincipalID(pub):
		fail(CodeBadObject, "signer.principal_id does not match signer.pubkey")
	}
	sig := b64(env["signature"], "signature", ed25519.SignatureSize)
	if !ed25519.Verify(pub, preimage(env), sig) {
		fail(CodeBadSignature, "signature does not verify on %v %v", env["object_type"], env["object_id"])
	}
}

func signer(env Obj) Obj  { return env["signer"].(Obj) }
func payload(env Obj) Obj { return env["payload"].(Obj) }

func rootSigned(env Obj) bool {
	_, dep := signer(env)["deployment_id"]
	return !dep
}
