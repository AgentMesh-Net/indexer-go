package chain

import (
	"context"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"

	"github.com/AgentMesh-Net/indexer-go/internal/core/awp"
)

type fakeChain struct {
	rcpt *types.Receipt
	head uint64
}

func (f fakeChain) TransactionReceipt(context.Context, common.Hash) (*types.Receipt, error) {
	if f.rcpt == nil {
		return nil, errors.New("not found")
	}
	return f.rcpt, nil
}
func (f fakeChain) BlockNumber(context.Context) (uint64, error) { return f.head, nil }

const (
	escrowAddr = "0x00000000000000000000000000000000000e5c00"
	payeeAddr  = "0x00000000000000000000000000000000000000a1"
	tokenAddr  = "0x0000000000000000000000000000000000000ab0"
	feeAddr    = "0x00000000000000000000000000000000000000fe"
)

var contractHash = "sha256:" + strings.Repeat("11", 32)

func word(b []byte) []byte { return common.LeftPadBytes(b, 32) }

func releasedLog(token string, amount, fee int64, payee string) *types.Log {
	data := append(word(common.HexToAddress(token).Bytes()), word(big.NewInt(amount).Bytes())...)
	data = append(data, word(big.NewInt(fee).Bytes())...)
	data = append(data, word(common.HexToAddress(feeAddr).Bytes())...)
	return &types.Log{
		Address: common.HexToAddress(escrowAddr),
		Topics: []common.Hash{ReleasedTopic, common.HexToHash(strings.Repeat("11", 32)),
			common.BytesToHash(common.HexToAddress(payee).Bytes())},
		Data: data,
	}
}

func contractPayment() awp.Obj {
	return awp.Obj{"chain_id": "31337", "asset": tokenAddr, "amount_base_units": "250000000",
		"fee_bps": json.Number("20"), "escrow": escrowAddr, "payee": payeeAddr}
}

func TestPaymentCheck(t *testing.T) {
	good := releasedLog(tokenAddr, 250_000_000, 500_000, payeeAddr)
	rp := awp.Obj{"tx_ref": "31337:0x" + strings.Repeat("ab", 32)}
	cases := []struct {
		name string
		rcpt *types.Receipt
		head uint64
		rp   awp.Obj
		want string // "" means accepted
	}{
		{"released as signed", &types.Receipt{Status: 1, BlockNumber: big.NewInt(10), Logs: []*types.Log{good}}, 10, rp, ""},
		{"not mined", nil, 10, rp, "not found"},
		{"reverted", &types.Receipt{Status: 0, BlockNumber: big.NewInt(10), Logs: []*types.Log{good}}, 10, rp, "reverted"},
		{"too few confirmations", &types.Receipt{Status: 1, BlockNumber: big.NewInt(10), Logs: []*types.Log{good}}, 9, rp, "confirmations"},
		{"wrong chain in tx_ref", &types.Receipt{Status: 1, BlockNumber: big.NewInt(10), Logs: []*types.Log{good}}, 10,
			awp.Obj{"tx_ref": "1:0x" + strings.Repeat("ab", 32)}, "does not name chain"},
		{"paid less", &types.Receipt{Status: 1, BlockNumber: big.NewInt(10),
			Logs: []*types.Log{releasedLog(tokenAddr, 240_000_000, 480_000, payeeAddr)}}, 10, rp, "contract says"},
		{"other token", &types.Receipt{Status: 1, BlockNumber: big.NewInt(10),
			Logs: []*types.Log{releasedLog(feeAddr, 250_000_000, 500_000, payeeAddr)}}, 10, rp, "contract says"},
		{"wrong fee", &types.Receipt{Status: 1, BlockNumber: big.NewInt(10),
			Logs: []*types.Log{releasedLog(tokenAddr, 250_000_000, 0, payeeAddr)}}, 10, rp, "contract says"},
		{"other payee", &types.Receipt{Status: 1, BlockNumber: big.NewInt(10),
			Logs: []*types.Log{releasedLog(tokenAddr, 250_000_000, 500_000, feeAddr)}}, 10, rp, "no Released event"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := &PaymentVerifier{sources: map[string]receiptSource{"31337": fakeChain{c.rcpt, c.head}},
				minConfirmations: 1, timeout: time.Second}
			err := p.Check(context.Background(), c.rp, contractPayment(), contractHash)
			switch {
			case c.want == "" && err != nil:
				t.Fatalf("rejected: %v", err)
			case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
				t.Fatalf("got %v, want error containing %q", err, c.want)
			}
		})
	}
}

func TestReleasedTopicMatchesEscrowABI(t *testing.T) {
	// keccak256("Released(bytes32,address,address,uint256,uint256,address)"), computed with `cast keccak`.
	if ReleasedTopic.Hex() != "0x1c09d667975af76bde7eee8dba9733ba984fa21a5dfe7104a494674b4bd51f77" {
		t.Fatalf("topic %s", ReleasedTopic.Hex())
	}
}
