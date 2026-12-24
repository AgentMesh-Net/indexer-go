package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/AgentMesh-Net/indexer-go/internal/chain"
	"github.com/AgentMesh-Net/indexer-go/internal/config"
	"github.com/AgentMesh-Net/indexer-go/internal/gateway"
	"github.com/AgentMesh-Net/indexer-go/internal/store"
)

// loadSeed reads a 32-byte hex seed from the environment variable env or from the file
// named by env+"_FILE". The file must not be readable by group or others.
func loadSeed(env, hexValue, file string) ([]byte, error) {
	switch {
	case hexValue != "" && file != "":
		return nil, fmt.Errorf("set %s or %s_FILE, not both", env, env)
	case file != "":
		info, err := os.Stat(file)
		if err != nil {
			return nil, fmt.Errorf("%s_FILE: %w", env, err)
		}
		if info.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("%s_FILE %s is readable by group or others (mode %04o); chmod 600 it", env, file, info.Mode().Perm())
		}
		raw, err := os.ReadFile(file)
		if err != nil {
			return nil, fmt.Errorf("%s_FILE: %w", env, err)
		}
		hexValue = strings.TrimSpace(string(raw))
	}
	seed, err := hex.DecodeString(hexValue)
	if err != nil || len(seed) != 32 {
		return nil, fmt.Errorf("%s must be 32 bytes of hex", env)
	}
	return seed, nil
}

func startAWPGateway(ctx context.Context, cfg config.Config, pool *pgxpool.Pool) (*gateway.Gateway, *store.AWPRepo, error) {
	opSeed, err := loadSeed("AMN_AWP_OPERATOR_SEED", cfg.AWPOperatorSeedHex, cfg.AWPOperatorSeedFile)
	if err != nil {
		return nil, nil, err
	}
	gwSeed, err := loadSeed("AMN_AWP_GATEWAY_SEED", cfg.AWPGatewaySeedHex, cfg.AWPGatewaySeedFile)
	if err != nil {
		return nil, nil, err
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
