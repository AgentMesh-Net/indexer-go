package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/AgentMesh-Net/indexer-go/internal/chain"
	"github.com/AgentMesh-Net/indexer-go/internal/config"
	"github.com/AgentMesh-Net/indexer-go/internal/gateway"
	"github.com/AgentMesh-Net/indexer-go/internal/store"
)

func startAWPGateway(ctx context.Context, cfg config.Config, pool *pgxpool.Pool) (*gateway.Gateway, *store.AWPRepo, error) {
	opSeed, err := hex.DecodeString(cfg.AWPOperatorSeedHex)
	if err != nil || len(opSeed) != 32 {
		return nil, nil, fmt.Errorf("AMN_AWP_OPERATOR_SEED must be 32 bytes of hex")
	}
	gwSeed, err := hex.DecodeString(cfg.AWPGatewaySeedHex)
	if err != nil || len(gwSeed) != 32 {
		return nil, nil, fmt.Errorf("AMN_AWP_GATEWAY_SEED must be 32 bytes of hex")
	}
	var assets []gateway.Asset
	if err := json.Unmarshal([]byte(cfg.AWPAssetsJSON), &assets); err != nil {
		return nil, nil, fmt.Errorf("AMN_AWP_ASSETS_JSON: %w", err)
	}
	pv, errs := chain.NewPaymentVerifier(cfg.AWPRPCURLs, uint64(cfg.AWPMinConfirmations))
	for _, e := range errs {
		log.Printf("awp payment verifier: %v", e)
	}
	repo := store.NewAWPRepo(pool)
	gw, err := gateway.New(ctx, gateway.Config{
		NetworkID: cfg.AWPNetworkID, OperatorSeed: opSeed, GatewaySeed: gwSeed,
		MaxFeeBps: cfg.AWPMaxFeeBps, Assets: assets,
	}, repo, pv)
	return gw, repo, err
}
