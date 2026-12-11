package chain

import (
	"context"
	"encoding/hex"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient"

	"github.com/AgentMesh-Net/indexer-go/internal/core/awp"
)

// ReleasedTopic is topic0 of AgentMeshWorkEscrow's Released event.
var ReleasedTopic = crypto.Keccak256Hash([]byte("Released(bytes32,address,address,uint256,uint256,address)"))

// receiptSource is the part of ethclient the payment checker needs.
type receiptSource interface {
	TransactionReceipt(ctx context.Context, txHash common.Hash) (*types.Receipt, error)
	BlockNumber(ctx context.Context) (uint64, error)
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

// Check returns nil iff the receipt payment is a confirmed Released event for the contract.
func (p *PaymentVerifier) Check(ctx context.Context, rp, cp awp.Obj, contractHash string) error {
	ref, _ := rp["tx_ref"].(string)
	chainID, txHex, ok := strings.Cut(ref, ":")
	if !ok || chainID != cp["chain_id"] {
		return fmt.Errorf("tx_ref %q does not name chain %v", ref, cp["chain_id"])
	}
	src := p.sources[chainID]
	if src == nil {
		return fmt.Errorf("no RPC configured for chain %s", chainID)
	}
	agreement, err := hex.DecodeString(strings.TrimPrefix(contractHash, "sha256:"))
	if err != nil || len(agreement) != 32 {
		return fmt.Errorf("bad contract hash %q", contractHash)
	}
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()

	rcpt, err := src.TransactionReceipt(ctx, common.HexToHash(txHex))
	if err != nil {
		return fmt.Errorf("transaction %s: %w", txHex, err)
	}
	if rcpt.Status != types.ReceiptStatusSuccessful {
		return fmt.Errorf("transaction %s reverted", txHex)
	}
	head, err := src.BlockNumber(ctx)
	if err != nil {
		return fmt.Errorf("block number: %w", err)
	}
	if rcpt.BlockNumber == nil || head+1 < rcpt.BlockNumber.Uint64()+p.minConfirmations {
		return fmt.Errorf("transaction %s has fewer than %d confirmations", txHex, p.minConfirmations)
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
