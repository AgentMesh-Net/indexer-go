package chain

import (
	"context"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	ethereum "github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"

	"github.com/AgentMesh-Net/indexer-go/internal/core/awp"
)

type fakeChain struct {
	rcpt *types.Receipt
	head uint64
	call []byte // what CallContract returns
}

func (f fakeChain) TransactionReceipt(context.Context, common.Hash) (*types.Receipt, error) {
	if f.rcpt == nil {
		return nil, errors.New("not found")
	}
	return f.rcpt, nil
}
func (f fakeChain) BlockNumber(context.Context) (uint64, error) { return f.head, nil }
func (f fakeChain) CallContract(_ context.Context, msg ethereum.CallMsg, _ *big.Int) ([]byte, error) {
	if len(msg.Data) != 36 || msg.To == nil || *msg.To != common.HexToAddress(escrowAddr) {
		return nil, errors.New("unexpected call")
	}
	return f.call, nil
}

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
			p := &PaymentVerifier{sources: map[string]receiptSource{"31337": fakeChain{rcpt: c.rcpt, head: c.head}},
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

func refundedLog(token string, amount int64) *types.Log {
	return &types.Log{
		Address: common.HexToAddress(escrowAddr),
		Topics: []common.Hash{RefundedTopic, common.HexToHash(strings.Repeat("11", 32)),
			common.BytesToHash(common.HexToAddress(feeAddr).Bytes())},
		Data: append(word(common.HexToAddress(token).Bytes()), word(big.NewInt(amount).Bytes())...),
	}
}

func TestRefundCheck(t *testing.T) {
	ref := "31337:0x" + strings.Repeat("CD", 32) // tx_ref case is not significant
	mined := func(logs ...*types.Log) *types.Receipt {
		return &types.Receipt{Status: 1, BlockNumber: big.NewInt(10), Logs: logs}
	}
	cases := []struct {
		name string
		rcpt *types.Receipt
		want string
	}{
		{"refunded as signed", mined(refundedLog(tokenAddr, 250_000_000)), ""},
		{"a release is not a refund", mined(releasedLog(tokenAddr, 250_000_000, 500_000, payeeAddr)), "no Refunded event"},
		{"partial amount", mined(refundedLog(tokenAddr, 1)), "contract says"},
		{"other token", mined(refundedLog(feeAddr, 250_000_000)), "contract says"},
		{"reverted", &types.Receipt{Status: 0, BlockNumber: big.NewInt(10), Logs: []*types.Log{refundedLog(tokenAddr, 250_000_000)}}, "reverted"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := &PaymentVerifier{sources: map[string]receiptSource{"31337": fakeChain{rcpt: c.rcpt, head: 10}},
				minConfirmations: 1, timeout: time.Second}
			err := p.CheckRefund(context.Background(), contractPayment(), contractHash, ref)
			switch {
			case c.want == "" && err != nil:
				t.Fatalf("rejected: %v", err)
			case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
				t.Fatalf("got %v, want error containing %q", err, c.want)
			}
		})
	}
}

func TestEscrowStatus(t *testing.T) {
	ret := func(status int64) []byte { return append(make([]byte, 8*32), word(big.NewInt(status).Bytes())...) }
	for _, c := range []struct {
		name string
		out  []byte
		want uint8
		err  string
	}{
		{"never funded", ret(0), 0, ""},
		{"refunded", ret(3), 3, ""},
		{"not an escrow", []byte{}, 0, "returned 0 bytes"},
		{"unknown status", ret(7), 0, "unknown status"},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := &PaymentVerifier{sources: map[string]receiptSource{"31337": fakeChain{call: c.out}}, timeout: time.Second}
			got, err := p.EscrowStatus(context.Background(), contractPayment(), contractHash)
			if c.err == "" && (err != nil || got != c.want) || c.err != "" && (err == nil || !strings.Contains(err.Error(), c.err)) {
				t.Fatalf("got %d, %v", got, err)
			}
		})
	}
}

func TestEscrowConstantsMatchABI(t *testing.T) {
	// Computed with `cast keccak "Refunded(bytes32,address,address,uint256)"` and `cast sig "escrows(bytes32)"`.
	if RefundedTopic.Hex() != "0x2e0668a62a5f556368dca9c7113e20f2852c05155548243804bf714ce72b25a6" || common.Bytes2Hex(escrowsSelector) != "2d83549c" {
		t.Fatalf("topic %s selector %x", RefundedTopic.Hex(), escrowsSelector)
	}
}
