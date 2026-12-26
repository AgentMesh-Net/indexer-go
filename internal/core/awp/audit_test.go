package awp

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"
)

// vectorSeed is the private seed of a named test-vector key (spec section 12).
func vectorSeed(name string) []byte {
	s := sha256.Sum256([]byte("amn-test-vector:" + name))
	return s[:]
}

type auditVectors struct {
	Objects []struct {
		Name     string          `json:"name"`
		Envelope json.RawMessage `json:"envelope"`
	} `json:"objects"`
	Audit struct {
		HeadDomain    string       `json:"head_domain"`
		NetworkObject string       `json:"network_object"`
		Events        []AuditEvent `json:"events"`
		Head          AuditHead    `json:"head"`
		Cases         []struct {
			Name   string            `json:"name"`
			Expect string            `json:"expect"`
			Events []json.RawMessage `json:"events"`
			Head   AuditHead         `json:"head"`
		} `json:"cases"`
	} `json:"audit"`
}

func loadAudit(t *testing.T) (*auditVectors, Obj) {
	t.Helper()
	raw, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Skipf("spec repo not checked out next to indexer-go: %v", err)
	}
	var doc auditVectors
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for _, o := range doc.Objects {
		if o.Name == doc.Audit.NetworkObject {
			net, err := ParseObject(o.Envelope)
			if err != nil {
				t.Fatal(err)
			}
			return &doc, net
		}
	}
	t.Fatal("network object not in vectors")
	return nil, nil
}

// Every event hash in the Python-generated log is reproduced here.
func TestAuditVectorHashes(t *testing.T) {
	doc, _ := loadAudit(t)
	if doc.Audit.HeadDomain != AuditHeadDomain {
		t.Fatalf("head domain %q", doc.Audit.HeadDomain)
	}
	prev := ZeroHash
	for _, e := range doc.Audit.Events {
		h, err := e.Hash()
		if err != nil || h != e.EventHash || e.PrevHash != prev {
			t.Fatalf("event %d: hash %s (vector %s), prev %s (want %s), err %v", e.Seq, h, e.EventHash, e.PrevHash, prev, err)
		}
		prev = h
	}
}

func TestAuditVectorCases(t *testing.T) {
	doc, net := loadAudit(t)
	for _, c := range doc.Audit.Cases {
		t.Run(c.Name, func(t *testing.T) {
			var events []AuditEvent
			var err error
			for _, raw := range c.Events {
				var e AuditEvent
				if err = json.Unmarshal(raw, &e); err != nil {
					break
				}
				events = append(events, e)
			}
			if err == nil {
				err = VerifyAuditLog(events, c.Head, net)
			}
			var e *Error
			switch {
			case c.Expect == "valid" && err != nil:
				t.Fatalf("expected valid, got %v", err)
			case c.Expect != "valid" && (!errors.As(err, &e) || e.Code != c.Expect):
				t.Fatalf("expected %s, got %v", c.Expect, err)
			}
		})
	}
}

// Re-signing the vector head from the gateway seed gives the same bytes (Ed25519 is deterministic).
func TestAuditHeadResign(t *testing.T) {
	doc, _ := loadAudit(t)
	h := doc.Audit.Head
	at, _ := time.Parse(TimeFormat, h.SignedAt)
	got, err := KeyFromSeed(vectorSeed("gateway")).SignAuditHead(h.NetworkID, h.Seq, h.EventHash, at)
	if err != nil || got != h {
		t.Fatalf("re-signed head differs: %+v vs %+v (%v)", got, h, err)
	}
}

// Events survive a JSON round trip unchanged, and the empty-string spelling of null is refused.
func TestAuditEventJSON(t *testing.T) {
	doc, _ := loadAudit(t)
	for _, e := range doc.Audit.Events {
		raw, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		var back AuditEvent
		if err := json.Unmarshal(raw, &back); err != nil {
			t.Fatal(err)
		}
		h1, _ := e.Hash()
		h2, _ := back.Hash()
		var wantEv, gotEv bytes.Buffer
		_ = json.Compact(&wantEv, e.Evidence)
		_ = json.Compact(&gotEv, back.Evidence)
		if h1 != h2 || back.EventHash != e.EventHash || wantEv.String() != gotEv.String() {
			t.Fatalf("event %d changed in a round trip", e.Seq)
		}
	}
	bad := []byte(`{"network_id":"net:alpha","seq":1,"prev_hash":"` + ZeroHash + `","recorded_at":"2026-12-01T00:00:00Z",
"event":"object_admitted","object_hash":null,"object_type":"","contract_hash":null,"principal_id":null,
"deployment_id":null,"mandate_hash":null,"amount_base_units":null,"code":null,"detail":""}`)
	var e AuditEvent
	if err := json.Unmarshal(bad, &e); err == nil {
		t.Fatal("an empty object_type was accepted")
	}
}
