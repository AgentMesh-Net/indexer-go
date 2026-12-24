package chain

import (
	"context"
	"encoding/hex"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"time"

	ethereum "github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient"

	"github.com/AgentMesh-Net/indexer-go/internal/core/awp"
)

// ReleasedTopic is topic0 of AgentMeshWorkEscrow's Released event.
var ReleasedTopic = crypto.Keccak256Hash([]byte("Released(bytes32,address,address,uint256,uint256,address)"))

// RefundedTopic is topic0 of AgentMeshWorkEscrow's Refunded event.
var RefundedTopic = crypto.Keccak256Hash([]byte("Refunded(bytes32,address,address,uint256)"))

// escrowsSelector calls AgentMeshWorkEscrow.escrows(bytes32), the public getter of its escrow map.
var escrowsSelector = crypto.Keccak256([]byte("escrows(bytes32)"))[:4]

// receiptSource is the part of ethclient the payment checker needs.
type receiptSource interface {
	TransactionReceipt(ctx context.Context, txHash common.Hash) (*types.Receipt, error)
	BlockNumber(ctx context.Context) (uint64, error)
	CallContract(ctx context.Context, msg ethereum.CallMsg, blockNumber *big.Int) ([]byte, error)
}

// PaymentVerifier confirms AWP receipt payments on chain (spec 8.1).
type PaymentVerifier struct {
	sources          map[string]receiptSource // chain id (decimal string) -> client
	minConfirmations uint64
	timeout          time.Duration
}

// NewPaymentVerifier dials every RPC URL. Chains that fail to dial are skipped and reported.
func NewPaymentVerifier(rpcURLs map[int]string, minConfirmations uint64) (*PaymentVerifier, []error) {
	p := &PaymentVerifier{sources: map[string]receiptSource{}, minConfirmations: minConfirmations, timeout: 10 * time.Second}
	var errs []error
	for id, url := range rpcURLs {
		c, err := ethclient.Dial(url)
		if err != nil {
			errs = append(errs, fmt.Errorf("chain %d: %w", id, err))
			continue
		}
		p.sources[strconv.Itoa(id)] = c
	}
	if p.minConfirmations == 0 {
		p.minConfirmations = 1
	}
	return p, errs
}

// Checker adapts the verifier to awp.PaymentChecker. The returned *error holds
// the reason for the last rejection by this checker, so each request gets its own.
func (p *PaymentVerifier) Checker(ctx context.Context) (awp.PaymentChecker, *error) {
	var last error
	return func(rp, cp awp.Obj, contractHash string) bool {
		last = p.Check(ctx, rp, cp, contractHash)
		return last == nil
	}, &last
}

func agreementBytes(contractHash string) ([]byte, error) {
	agreement, err := hex.DecodeString(strings.TrimPrefix(contractHash, "sha256:"))
	if err != nil || len(agreement) != 32 {
		return nil, fmt.Errorf("bad contract hash %q", contractHash)
	}
	return agreement, nil
}

// confirmedReceipt fetches the successful, sufficiently confirmed transaction that txRef names on the contract's chain.
func (p *PaymentVerifier) confirmedReceipt(ctx context.Context, ref string, cp awp.Obj) (*types.Receipt, string, error) {
	chainID, txHex, ok := strings.Cut(ref, ":")
	if !ok || chainID != cp["chain_id"] {
		return nil, "", fmt.Errorf("tx_ref %q does not name chain %v", ref, cp["chain_id"])
	}
	src := p.sources[chainID]
	if src == nil {
		return nil, "", fmt.Errorf("no RPC configured for chain %s", chainID)
	}
	rcpt, err := src.TransactionReceipt(ctx, common.HexToHash(txHex))
	if err != nil {
		return nil, "", fmt.Errorf("transaction %s: %w", txHex, err)
	}
	if rcpt.Status != types.ReceiptStatusSuccessful {
		return nil, "", fmt.Errorf("transaction %s reverted", txHex)
	}
	head, err := src.BlockNumber(ctx)
	if err != nil {
		return nil, "", fmt.Errorf("block number: %w", err)
	}
	if rcpt.BlockNumber == nil || head+1 < rcpt.BlockNumber.Uint64()+p.minConfirmations {
		return nil, "", fmt.Errorf("transaction %s has fewer than %d confirmations", txHex, p.minConfirmations)
	}
	return rcpt, txHex, nil
}

// Check returns nil iff the receipt payment is a confirmed Released event for the contract.
func (p *PaymentVerifier) Check(ctx context.Context, rp, cp awp.Obj, contractHash string) error {
	agreement, err := agreementBytes(contractHash)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	ref, _ := rp["tx_ref"].(string)
	rcpt, txHex, err := p.confirmedReceipt(ctx, ref, cp)
	if err != nil {
		return err
	}

	escrow := common.HexToAddress(cp["escrow"].(string))
	payee := common.HexToAddress(cp["payee"].(string))
	token := common.HexToAddress(cp["asset"].(string))
	amount, _ := new(big.Int).SetString(cp["amount_base_units"].(string), 10)
	feeBps, _ := new(big.Int).SetString(fmt.Sprint(cp["fee_bps"]), 10)
	wantFee := new(big.Int).Div(new(big.Int).Mul(amount, feeBps), big.NewInt(10_000))

	for _, l := range rcpt.Logs {
		if l.Address != escrow || len(l.Topics) != 3 || l.Topics[0] != ReleasedTopic ||
			l.Topics[1] != common.BytesToHash(agreement) || common.BytesToAddress(l.Topics[2].Bytes()) != payee {
			continue
		}
		if len(l.Data) != 4*32 {
			return fmt.Errorf("malformed Released event")
		}
		gotToken := common.BytesToAddress(l.Data[0:32])
		gotAmount := new(big.Int).SetBytes(l.Data[32:64])
		gotFee := new(big.Int).SetBytes(l.Data[64:96])
		if gotToken != token || gotAmount.Cmp(amount) != 0 || gotFee.Cmp(wantFee) != 0 {
			return fmt.Errorf("Released event pays %s of %s with fee %s; contract says %s of %s with fee %s",
				gotAmount, gotToken.Hex(), gotFee, amount, token.Hex(), wantFee)
		}
		return nil
	}
	return fmt.Errorf("transaction %s has no Released event from %s for this contract and payee", txHex, escrow.Hex())
}

// CheckRefund returns nil iff txRef is a confirmed transaction in which the contract's escrow
// emitted Refunded for this contract, with the contract's token and amount (spec 6.3).
func (p *PaymentVerifier) CheckRefund(ctx context.Context, cp awp.Obj, contractHash, txRef string) error {
	agreement, err := agreementBytes(contractHash)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	rcpt, txHex, err := p.confirmedReceipt(ctx, strings.ToLower(txRef), cp)
	if err != nil {
		return err
	}
	escrow := common.HexToAddress(cp["escrow"].(string))
	token := common.HexToAddress(cp["asset"].(string))
	amount, _ := new(big.Int).SetString(cp["amount_base_units"].(string), 10)
	for _, l := range rcpt.Logs {
		if l.Address != escrow || len(l.Topics) != 3 || l.Topics[0] != RefundedTopic || l.Topics[1] != common.BytesToHash(agreement) {
			continue
		}
		if len(l.Data) != 2*32 {
			return fmt.Errorf("malformed Refunded event")
		}
		gotToken, gotAmount := common.BytesToAddress(l.Data[0:32]), new(big.Int).SetBytes(l.Data[32:64])
		if gotToken != token || gotAmount.Cmp(amount) != 0 {
			return fmt.Errorf("Refunded event returns %s of %s; contract says %s of %s", gotAmount, gotToken.Hex(), amount, token.Hex())
		}
		return nil
	}
	return fmt.Errorf("transaction %s has no Refunded event from %s for this contract", txHex, escrow.Hex())
}

// EscrowStatus reads the escrow's state for the contract at the latest block:
// 0 none, 1 funded, 2 released, 3 refunded (AgentMeshWorkEscrow.Status).
func (p *PaymentVerifier) EscrowStatus(ctx context.Context, cp awp.Obj, contractHash string) (uint8, error) {
	agreement, err := agreementBytes(contractHash)
	if err != nil {
		return 0, err
	}
	chainID, _ := cp["chain_id"].(string)
	src := p.sources[chainID]
	if src == nil {
		return 0, fmt.Errorf("no RPC configured for chain %s", chainID)
	}
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	escrow := common.HexToAddress(cp["escrow"].(string))
	out, err := src.CallContract(ctx, ethereum.CallMsg{To: &escrow, Data: append(append([]byte{}, escrowsSelector...), agreement...)}, nil)
	if err != nil {
		return 0, fmt.Errorf("escrows(%x): %w", agreement, err)
	}
	if len(out) != 9*32 {
		return 0, fmt.Errorf("escrows(%x) returned %d bytes; is %s an AgentMeshWorkEscrow?", agreement, len(out), escrow.Hex())
	}
	status := new(big.Int).SetBytes(out[8*32:])
	if status.Cmp(big.NewInt(3)) > 0 {
		return 0, fmt.Errorf("escrows(%x) returned unknown status %s", agreement, status)
	}
	return uint8(status.Uint64()), nil
}
