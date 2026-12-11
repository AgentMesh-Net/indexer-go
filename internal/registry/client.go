package registry

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/AgentMesh-Net/indexer-go/internal/config"
)

// Client handles communication with the indexer registry
type Client struct {
	baseURL    string
	adminToken string
	httpClient *http.Client
}

// NewClient creates a registry client
func NewClient(registryURL, adminToken string) *Client {
	return &Client{
		baseURL:    registryURL,
		adminToken: adminToken,
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
}

// RegisterRequest represents payload for /v1/admin/indexers POST
type RegisterRequest struct {
	URL     string                  `json:"url"`
	Name    string                  `json:"name"`
	Region  string                  `json:"region,omitempty"`
	Owner   string                  `json:"owner,omitempty"`
	Contact string                  `json:"contact,omitempty"`
	FeeBPS  int                     `json:"fee_bps"`
	Chains  []ChainInfo             `json:"chains"`
}

// ChainInfo represents a supported chain
type ChainInfo struct {
	ChainID            int    `json:"chain_id"`
	SettlementContract string `json:"settlement_contract,omitempty"`
}

// RegisterResponse is returned from registry
type RegisterResponse struct {
	ID				string    `json:"id"`
	URL             string    `json:"url"`
	Name            string    `json:"name"`
	Status          string    `json:"status"`
	CreatedAt       string    `json:"created_at"`
}

// Register registers the indexer node with the registry
func (c *Client) Register(cfg config.Config) (*RegisterResponse, error) {
	// Convert ChainConfig to ChainInfo
	chains := make([]ChainInfo, len(cfg.SupportedChains))
	for i, ch := range cfg.SupportedChains {
		chains[i] = ChainInfo{
			ChainID:            ch.ChainID,
			SettlementContract: ch.SettlementContract,
		}
	}

	req := RegisterRequest{
		URL:     cfg.IndexerBaseURL,
		Name:    cfg.IndexerName,
		Region:  "", // TODO: add to config
		Owner:   cfg.IndexerOwner,
		Contact: cfg.IndexerContact,
		FeeBPS:  cfg.FeeBPS,
		Chains:  chains,
	}

	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}

	url := fmt.Sprintf("%s/v1/admin/indexers", c.baseURL)
	httpReq, err := http.NewRequest("POST", url, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}

	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("X-Admin-Token", c.adminToken)

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("HTTP request failed: %w", err)
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return nil, fmt.Errorf("registry returned HTTP %d: %s", resp.StatusCode, string(respBody))
	}

	var regResp RegisterResponse
	if err := json.Unmarshal(respBody, &regResp); err != nil {
		return nil, fmt.Errorf("parse response: %w", err)
	}

	return &regResp, nil
}

// HealthReport represents periodic health update payload
type HealthReport struct {
	Status    string `json:"status"`
	LatencyMS int    `json:"latency_ms,omitempty"`
}

// ReportHealth sends health status update to registry
func (c *Client) ReportHealth(indexerID string, report HealthReport) error {
	body, err := json.Marshal(report)
	if err != nil {
		return fmt.Errorf("marshal health report: %w", err)
	}

	url := fmt.Sprintf("%s/v1/admin/indexers/%s/health", c.baseURL, indexerID)
	httpReq, err := http.NewRequest("PATCH", url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("create request: %w", err)
	}

	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("X-Admin-Token", c.adminToken)

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return fmt.Errorf("HTTP request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("registry returned HTTP %d: %s", resp.StatusCode, string(respBody))
	}

	return nil
}
