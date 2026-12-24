package config

import (
	"encoding/json"
	"os"
	"strconv"
)

// ChainConfig describes a supported chain.
type ChainConfig struct {
	ChainID            int    `json:"chain_id"`
	SettlementContract string `json:"settlement_contract"`
	MinConfirmations   int    `json:"min_confirmations"`
}

// Config holds application configuration from environment variables.
type Config struct {
	DBDSN        string
	HTTPAddr     string
	MaxBodyBytes int64

	// Indexer identity (Phase 5)
	IndexerName    string
	IndexerBaseURL string
	IndexerOwner   string
	IndexerContact string
	FeeBPS         int
	Version        string
	Commit         string

	// Ed25519 signing key (32-byte hex)
	SigningKeyHex string

	// Supported chains (JSON array)
	SupportedChains []ChainConfig

	// RPC URLs per chain for onchain event watching (JSON map: chain_id -> rpc_url)
	// e.g. INDEXER_RPC_URLS='{"11155111":"wss://sepolia.infura.io/ws/v3/..."}'
	RPCURLs map[int]string

	// AWP 2.0-draft micro-network gateway (/v2). Disabled when AWPNetworkID is empty.
	AWPNetworkID        string
	AWPOperatorSeedHex  string // 32-byte hex seed of the operator principal's root key
	AWPGatewaySeedHex   string // 32-byte hex seed of the gateway key that signs receipts
	AWPOperatorSeedFile string // file holding the operator seed instead of AWPOperatorSeedHex (mode 0600)
	AWPGatewaySeedFile  string // file holding the gateway seed instead of AWPGatewaySeedHex (mode 0600)
	AWPMaxFeeBps        int
	AWPAssetsJSON       string // [{"chain_id":"31337","asset":"0x…","symbol":"mUSD"}]
	AWPRPCURLs          map[int]string
	AWPMinConfirmations int

	// Registry auto-registration (Phase 7: distributed nodes)
	RegistryEnabled bool
	RegistryURL     string
	RegistryToken   string
}

// Load reads configuration from environment variables with defaults.
func Load() Config {
	c := Config{
		DBDSN:        envOr("AMN_DB_DSN", envOr("DATABASE_URL", "postgres://postgres:postgres@localhost:5432/indexer?sslmode=disable")),
		HTTPAddr:     envOr("AMN_HTTP_ADDR", ":8080"),
		MaxBodyBytes: 2 * 1024 * 1024, // 2MB default

		IndexerName:    envOr("INDEXER_NAME", "ainerwise-official-sepolia"),
		IndexerBaseURL: envOr("INDEXER_BASE_URL", "https://indexer.ainerwise.com"),
		IndexerOwner:   envOr("INDEXER_OWNER", "ainerwise"),
		IndexerContact: envOr("INDEXER_CONTACT", "ops@ainerwise.com"),
		FeeBPS:         envInt("INDEXER_FEE_BPS", 20),
		Version:        envOr("INDEXER_VERSION", "1.0.0"),
		Commit:         envOr("INDEXER_COMMIT", ""),

		SigningKeyHex: envOr("INDEXER_SIGNING_KEY", ""),

		SupportedChains: parseChains(envOr("SUPPORTED_CHAINS_JSON",
			`[{"chain_id":11155111,"settlement_contract":"0xf2223eA479736FA2c70fa0BB1430346D937C7C3C","min_confirmations":2}]`)),
		RPCURLs: parseRPCURLs(envOr("INDEXER_RPC_URLS", "{}")),

		AWPNetworkID:        os.Getenv("AMN_AWP_NETWORK_ID"),
		AWPOperatorSeedHex:  os.Getenv("AMN_AWP_OPERATOR_SEED"),
		AWPGatewaySeedHex:   os.Getenv("AMN_AWP_GATEWAY_SEED"),
		AWPOperatorSeedFile: os.Getenv("AMN_AWP_OPERATOR_SEED_FILE"),
		AWPGatewaySeedFile:  os.Getenv("AMN_AWP_GATEWAY_SEED_FILE"),
		AWPMaxFeeBps:        envInt("AMN_AWP_MAX_FEE_BPS", 100),
		AWPAssetsJSON:       envOr("AMN_AWP_ASSETS_JSON", "[]"),
		AWPRPCURLs:          parseRPCURLs(envOr("AMN_AWP_RPC_URLS", envOr("INDEXER_RPC_URLS", "{}"))),
		AWPMinConfirmations: envInt("AMN_AWP_MIN_CONFIRMATIONS", 1),

		// Registry auto-registration
		RegistryEnabled: envOr("AMN_REGISTRY_ENABLED", "false") == "true",
		RegistryURL:     envOr("AMN_REGISTRY_URL", "https://registry.ainerwise.com"),
		RegistryToken:   os.Getenv("AMN_REGISTRY_TOKEN"),
	}
	return c
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func envInt(key string, fallback int) int {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fallback
	}
	return n
}

func parseRPCURLs(raw string) map[int]string {
	// Input JSON: {"11155111":"wss://..."}
	var strMap map[string]string
	if err := json.Unmarshal([]byte(raw), &strMap); err != nil {
		return map[int]string{}
	}
	out := make(map[int]string, len(strMap))
	for k, v := range strMap {
		if n, err := strconv.Atoi(k); err == nil {
			out[n] = v
		}
	}
	return out
}

func parseChains(raw string) []ChainConfig {
	var chains []ChainConfig
	if err := json.Unmarshal([]byte(raw), &chains); err != nil {
		return []ChainConfig{
			{ChainID: 11155111, SettlementContract: "0xf2223eA479736FA2c70fa0BB1430346D937C7C3C", MinConfirmations: 2},
		}
	}
	return chains
}
