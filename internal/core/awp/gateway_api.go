package awp

import (
	"crypto/ed25519"
	"encoding/base64"
	"time"
)

// Helpers a micro-network gateway needs beyond receipt verification.

// TimeFormat is the only timestamp form AWP accepts (spec section 2).
const TimeFormat = "2006-01-02T15:04:05Z"

// Authorize checks, on this bundle, that env's signer may perform action for
// principal party at the object's created_at (spec 6.1, 6.4). contract is the
// contract payload when action is sign_contract, else nil.
func (b *Bundle) Authorize(env Obj, party, action string, contract Obj) (err error) {
	defer catch(&err)
	counterparty := ""
	if contract != nil {
		buyer, _ := contract["buyer_principal_id"].(string)
		provider, _ := contract["provider_principal_id"].(string)
		switch party {
		case buyer:
			counterparty = provider
		case provider:
			counterparty = buyer
		}
	}
	b.authorize(env, party, action, contract, counterparty, 0)
	return nil
}

// Get returns a verified and validated envelope of the given type from the bundle.
func (b *Bundle) Get(h, objectType string) (env Obj, err error) {
	defer catch(&err)
	return b.get(h, objectType), nil
}

// Objects returns the bundle's envelopes in first-seen order.
func (b *Bundle) Objects() []Obj {
	out := make([]Obj, 0, len(b.order))
	for _, h := range b.order {
		out = append(out, b.byHash[h])
	}
	return out
}

// Key is an Ed25519 key used as a root, deployment or gateway key.
type Key struct{ priv ed25519.PrivateKey }

// KeyFromSeed builds a key from a 32-byte seed.
func KeyFromSeed(seed []byte) Key { return Key{ed25519.NewKeyFromSeed(seed)} }

// PublicKey is the raw 32-byte public key.
func (k Key) PublicKey() []byte { return k.priv.Public().(ed25519.PublicKey) }

// PubkeyB64 is the standard-base64 public key.
func (k Key) PubkeyB64() string { return base64.StdEncoding.EncodeToString(k.PublicKey()) }

// PrincipalID is the principal id this key would have as a root key.
func (k Key) PrincipalID() string { return PrincipalID(k.PublicKey()) }

// SignRoot builds and signs an envelope with k as a root-style signer
// (principal root key or network gateway key).
func (k Key) SignRoot(objectType, objectID, networkID string, createdAt time.Time, payload Obj) (Obj, error) {
	env := Obj{
		"protocol": Protocol, "protocol_version": ProtocolVersion, "network_id": networkID,
		"object_type": objectType, "object_id": objectID,
		"created_at": createdAt.UTC().Format(TimeFormat),
		"payload":    payload,
		"signer":     Obj{"algo": "ed25519", "pubkey": k.PubkeyB64(), "principal_id": k.PrincipalID()},
	}
	if err := Sign(k.priv, env); err != nil {
		return nil, err
	}
	return env, nil
}

// Canonical returns the RFC 8785 bytes of v.
func Canonical(v any) (out []byte, err error) {
	defer catch(&err)
	return canonical(v), nil
}

// CodeReleaseRefused is the gateway error for a budget release whose conditions do not hold (spec 6.3, 9.1).
const CodeReleaseRefused = "release_refused"
