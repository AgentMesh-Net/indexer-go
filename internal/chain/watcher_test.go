package chain

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/crypto"
)

// Signatures emitted by settlement-evm/src/AgentMeshEscrow.sol.
var wantSigs = map[string]string{
	eventCreated:   "EscrowCreated(bytes32,address,uint256,uint64)",
	eventWorkerSet: "WorkerSet(bytes32,address)",
	eventReleased:  "EscrowReleased(bytes32,address,address,uint256,uint256)",
	eventRefunded:  "EscrowRefunded(bytes32,address,uint256)",
}

func parseWatcherABI(t *testing.T) abi.ABI {
	t.Helper()
	parsed, err := abi.JSON(strings.NewReader(settlementABIJSON))
	if err != nil {
		t.Fatalf("parse inline ABI: %v", err)
	}
	return parsed
}

func TestWatcherEventSignaturesMatchContract(t *testing.T) {
	parsed := parseWatcherABI(t)
	for name, sig := range wantSigs {
		ev, ok := parsed.Events[name]
		if !ok {
			t.Fatalf("inline ABI is missing event %s", name)
		}
		if ev.Sig != sig {
			t.Errorf("event %s: sig = %s, want %s", name, ev.Sig, sig)
		}
		if want := crypto.Keccak256Hash([]byte(sig)); ev.ID != want {
			t.Errorf("event %s: topic0 = %s, want %s", name, ev.ID.Hex(), want.Hex())
		}
	}
}

// TestWatcherEventIDsMatchForgeArtifact compares against the compiled
// contract ABI when settlement-evm sits next to indexer-go (monorepo layout).
func TestWatcherEventIDsMatchForgeArtifact(t *testing.T) {
	path := filepath.Join("..", "..", "..", "settlement-evm", "out", "AgentMeshEscrow.sol", "AgentMeshEscrow.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("forge artifact not found at %s: %v", path, err)
	}
	var artifact struct {
		ABI json.RawMessage `json:"abi"`
	}
	if err := json.Unmarshal(raw, &artifact); err != nil {
		t.Fatalf("decode artifact: %v", err)
	}
	contractABI, err := abi.JSON(strings.NewReader(string(artifact.ABI)))
	if err != nil {
		t.Fatalf("parse artifact ABI: %v", err)
	}
	parsed := parseWatcherABI(t)
	for name := range wantSigs {
		got, want := parsed.Events[name], contractABI.Events[name]
		if want.ID != got.ID {
			t.Errorf("event %s: watcher topic0 %s != contract topic0 %s", name, got.ID.Hex(), want.ID.Hex())
		}
		for i, in := range want.Inputs {
			if i >= len(got.Inputs) || got.Inputs[i].Indexed != in.Indexed {
				t.Errorf("event %s: input %d indexed flag differs from contract", name, i)
			}
		}
	}
}
