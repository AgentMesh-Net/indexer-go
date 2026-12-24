package awp

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// Gateway audit log (spec section 9.2): hash-chained events and a signed head.

const (
	// AuditHeadDomain prefixes the signed bytes of an audit head.
	AuditHeadDomain = "AMN/2.0-draft/audit-head\n"
	// CodeAuditMismatch reports an audit log that does not verify.
	CodeAuditMismatch = "audit_mismatch"
	// MaxAuditDetail is the longest detail string an event may carry.
	MaxAuditDetail = 1000
)

// ZeroHash is the prev_hash of the first event and the event_hash of an empty log's head.
var ZeroHash = "sha256:" + strings.Repeat("0", 64)

// Audit event types (spec 9.2).
const (
	EventObjectAdmitted  = "object_admitted"
	EventObjectRefused   = "object_refused"
	EventBudgetReserved  = "budget_reserved"
	EventBudgetCommitted = "budget_committed"
	EventBudgetReleased  = "budget_released"
	EventReceiptIssued   = "receipt_issued"
	EventReceiptRefused  = "receipt_refused"
)

var eventTypes = map[string]bool{EventObjectAdmitted: true, EventObjectRefused: true, EventBudgetReserved: true,
	EventBudgetCommitted: true, EventBudgetReleased: true, EventReceiptIssued: true, EventReceiptRefused: true}

// AuditEvent is one entry of a gateway's audit log. Empty optional strings encode as JSON null.
type AuditEvent struct {
	NetworkID    string
	Seq          int64
	PrevHash     string
	RecordedAt   string
	Event        string
	ObjectHash   string
	ObjectType   string
	ContractHash string
	PrincipalID  string
	DeploymentID string
	MandateHash  string
	Amount       string // amount_base_units
	Code         string
	Detail       string

	EventHash string          // set by Seal; not part of the hashed body
	Evidence  json.RawMessage // a refused envelope; outside the hash
}

func orNull(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// Body is the hashed part of the event: exactly the fields of spec 9.2.
func (e AuditEvent) Body() Obj {
	return Obj{
		"network_id": e.NetworkID, "seq": json.Number(fmt.Sprint(e.Seq)), "prev_hash": e.PrevHash,
		"recorded_at": e.RecordedAt, "event": e.Event,
		"object_hash": orNull(e.ObjectHash), "object_type": orNull(e.ObjectType),
		"contract_hash": orNull(e.ContractHash), "principal_id": orNull(e.PrincipalID),
		"deployment_id": orNull(e.DeploymentID), "mandate_hash": orNull(e.MandateHash),
		"amount_base_units": orNull(e.Amount), "code": orNull(e.Code), "detail": e.Detail,
	}
}

// Hash is "sha256:" + hex(SHA-256(JCS(Body()))).
func (e AuditEvent) Hash() (h string, err error) {
	defer catch(&err)
	return "sha256:" + sha256Hex(canonical(e.Body())), nil
}

// Seal makes e the event after (prevSeq, prevHash) and fills in its hash.
// Detail is cut to MaxAuditDetail characters first.
func (e *AuditEvent) Seal(prevSeq int64, prevHash string) error {
	if utf8.RuneCountInString(e.Detail) > MaxAuditDetail {
		e.Detail = string([]rune(e.Detail)[:MaxAuditDetail])
	}
	e.Seq, e.PrevHash = prevSeq+1, prevHash
	h, err := e.Hash()
	if err != nil {
		return err
	}
	e.EventHash = h
	return nil
}

// MarshalJSON writes the body plus event_hash and, if present, evidence.
func (e AuditEvent) MarshalJSON() ([]byte, error) {
	o := e.Body()
	o["event_hash"] = e.EventHash
	if len(e.Evidence) > 0 {
		o["evidence"] = e.Evidence
	}
	return json.Marshal(o)
}

// UnmarshalJSON reads an event, rejecting unknown fields and non-string values where strings belong.
func (e *AuditEvent) UnmarshalJSON(raw []byte) error {
	o, err := ParseObject(raw)
	if err != nil {
		return err
	}
	allowed := map[string]bool{"event_hash": true, "evidence": true}
	for k := range e.Body() {
		allowed[k] = true
		if _, ok := o[k]; !ok {
			return &Error{CodeAuditMismatch, "event is missing " + k}
		}
	}
	for k := range o {
		if !allowed[k] {
			return &Error{CodeAuditMismatch, "event has unknown field " + k}
		}
	}
	get := func(k string, nullable bool) (string, error) {
		switch v := o[k].(type) {
		case string:
			return v, nil
		case nil:
			if nullable {
				return "", nil
			}
		}
		return "", &Error{CodeAuditMismatch, fmt.Sprintf("event field %s must be a string", k)}
	}
	var out AuditEvent
	for _, f := range []struct {
		k        string
		dst      *string
		nullable bool
	}{
		{"network_id", &out.NetworkID, false}, {"prev_hash", &out.PrevHash, false},
		{"recorded_at", &out.RecordedAt, false}, {"event", &out.Event, false},
		{"object_hash", &out.ObjectHash, true}, {"object_type", &out.ObjectType, true},
		{"contract_hash", &out.ContractHash, true}, {"principal_id", &out.PrincipalID, true},
		{"deployment_id", &out.DeploymentID, true}, {"mandate_hash", &out.MandateHash, true},
		{"amount_base_units", &out.Amount, true}, {"code", &out.Code, true}, {"detail", &out.Detail, false},
	} {
		if *f.dst, err = get(f.k, f.nullable); err != nil {
			return err
		}
	}
	for _, k := range []string{"object_type", "principal_id", "deployment_id", "code", "object_hash",
		"contract_hash", "mandate_hash", "amount_base_units"} {
		if s, ok := o[k].(string); ok && s == "" {
			// "" and null must not both be possible spellings of one event.
			return &Error{CodeAuditMismatch, fmt.Sprintf("event field %s is an empty string; absent values are null", k)}
		}
	}
	n, ok := o["seq"].(json.Number)
	if !ok {
		return &Error{CodeAuditMismatch, "event seq must be an integer"}
	}
	if out.Seq, err = n.Int64(); err != nil || out.Seq < 1 || out.Seq > maxSafeInt {
		return &Error{CodeAuditMismatch, "event seq must be an integer in [1, 2^53-1]"}
	}
	if h, present := o["event_hash"]; present {
		if out.EventHash, ok = h.(string); !ok {
			return &Error{CodeAuditMismatch, "event_hash must be a string"}
		}
	}
	if ev, present := o["evidence"]; present && ev != nil {
		if out.Evidence, err = json.Marshal(ev); err != nil {
			return err
		}
	}
	*e = out
	return nil
}

func (e AuditEvent) check(networkID string) {
	if e.NetworkID != networkID {
		fail(CodeAuditMismatch, "event %d belongs to %q, not %q", e.Seq, e.NetworkID, networkID)
	}
	if !eventTypes[e.Event] {
		fail(CodeAuditMismatch, "unknown event type %q", e.Event)
	}
	if !reTS.MatchString(e.RecordedAt) {
		fail(CodeAuditMismatch, "event %d: recorded_at must be YYYY-MM-DDTHH:MM:SSZ", e.Seq)
	}
	if _, err := time.Parse(TimeFormat, e.RecordedAt); err != nil {
		fail(CodeAuditMismatch, "event %d: recorded_at is not a real date", e.Seq)
	}
	for k, v := range map[string]string{"object_hash": e.ObjectHash, "contract_hash": e.ContractHash, "mandate_hash": e.MandateHash} {
		if v != "" && !reHash.MatchString(v) {
			fail(CodeAuditMismatch, "event %d: %s is not a sha256 hash", e.Seq, k)
		}
	}
	if e.Amount != "" && !reAmount.MatchString(e.Amount) {
		fail(CodeAuditMismatch, "event %d: amount_base_units must be a decimal string", e.Seq)
	}
	if utf8.RuneCountInString(e.Detail) > MaxAuditDetail {
		fail(CodeAuditMismatch, "event %d: detail must be at most %d chars", e.Seq, MaxAuditDetail)
	}
	if len(e.Evidence) > 0 {
		env, err := ParseObject(e.Evidence)
		if err != nil || e.ObjectHash == "" || objectHash(env) != e.ObjectHash {
			fail(CodeAuditMismatch, "event %d: evidence does not match object_hash", e.Seq)
		}
		if err := VerifyEnvelope(env); err != nil {
			fail(CodeAuditMismatch, "event %d: evidence envelope: %v", e.Seq, err)
		}
	}
}

// AuditHead is a gateway's signed commitment to its log up to Seq.
type AuditHead struct {
	NetworkID     string `json:"network_id"`
	Seq           int64  `json:"seq"`
	EventHash     string `json:"event_hash"`
	SignedAt      string `json:"signed_at"`
	GatewayPubkey string `json:"gateway_pubkey"`
	Signature     string `json:"signature"`
}

func (h AuditHead) preimage() []byte {
	return append([]byte(AuditHeadDomain), canonical(Obj{
		"network_id": h.NetworkID, "seq": json.Number(fmt.Sprint(h.Seq)), "event_hash": h.EventHash,
		"signed_at": h.SignedAt, "gateway_pubkey": h.GatewayPubkey,
	})...)
}

// SignAuditHead signs the head of a log whose last event is (seq, eventHash) with gateway key k.
func (k Key) SignAuditHead(networkID string, seq int64, eventHash string, at time.Time) (h AuditHead, err error) {
	defer catch(&err)
	h = AuditHead{NetworkID: networkID, Seq: seq, EventHash: eventHash,
		SignedAt: at.UTC().Format(TimeFormat), GatewayPubkey: k.PubkeyB64()}
	h.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(k.priv, h.preimage()))
	return h, nil
}

// VerifyAuditHead checks the head's form and that a key listed in the network descriptor signed it.
func VerifyAuditHead(head AuditHead, network Obj) (err error) {
	defer catch(&err)
	verifyAuditHead(head, network)
	return nil
}

func verifyAuditHead(head AuditHead, network Obj) {
	if e := try(func() { verifyEnvelope(network); validators[network["object_type"].(string)](network) }); e != nil {
		fail(CodeAuditMismatch, "network descriptor: %s", e.Message)
	}
	if network["object_type"] != "network" {
		fail(CodeAuditMismatch, "the descriptor is not a network object")
	}
	net := payload(network)
	if head.NetworkID != net["network_id"] {
		fail(CodeAuditMismatch, "head is for %q, the descriptor for %v", head.NetworkID, net["network_id"])
	}
	if head.Seq < 0 || head.Seq > maxSafeInt || !reHash.MatchString(head.EventHash) || !reTS.MatchString(head.SignedAt) {
		fail(CodeAuditMismatch, "malformed head")
	}
	listed := false
	for _, k := range net["gateway_keys"].([]any) {
		listed = listed || k == head.GatewayPubkey
	}
	if !listed {
		fail(CodeAuditMismatch, "the head is signed by a key the network does not list")
	}
	var pub, sig []byte
	if e := try(func() {
		pub = b64(head.GatewayPubkey, "head.gateway_pubkey", ed25519.PublicKeySize)
		sig = b64(head.Signature, "head.signature", ed25519.SignatureSize)
	}); e != nil {
		fail(CodeAuditMismatch, "%s", e.Message)
	}
	if !ed25519.Verify(pub, head.preimage(), sig) {
		fail(CodeAuditMismatch, "head signature does not verify")
	}
}

// VerifyAuditLog checks events 1..head.Seq against the signed head (spec 9.2).
func VerifyAuditLog(events []AuditEvent, head AuditHead, network Obj) (err error) {
	defer catch(&err)
	verifyAuditHead(head, network)
	if int64(len(events)) != head.Seq {
		fail(CodeAuditMismatch, "the head covers %d events, %d given", head.Seq, len(events))
	}
	prev := ZeroHash
	for i, e := range events {
		e.check(head.NetworkID)
		if e.Seq != int64(i+1) {
			fail(CodeAuditMismatch, "expected event %d, got %d", i+1, e.Seq)
		}
		if e.PrevHash != prev {
			fail(CodeAuditMismatch, "event %d does not follow event %d", i+1, i)
		}
		h := "sha256:" + sha256Hex(canonical(e.Body()))
		if e.EventHash != "" && e.EventHash != h {
			fail(CodeAuditMismatch, "event %d hash does not match its content", i+1)
		}
		prev = h
	}
	if prev != head.EventHash {
		fail(CodeAuditMismatch, "the head does not name the last event")
	}
	return nil
}
