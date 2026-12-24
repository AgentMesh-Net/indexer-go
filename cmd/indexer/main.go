package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/AgentMesh-Net/indexer-go/internal/api"
	"github.com/AgentMesh-Net/indexer-go/internal/chain"
	"github.com/AgentMesh-Net/indexer-go/internal/config"
	"github.com/AgentMesh-Net/indexer-go/internal/registry"
	"github.com/AgentMesh-Net/indexer-go/internal/store"
	"github.com/AgentMesh-Net/indexer-go/migrations"
)

func main() {
	cfg := config.Load()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pool, err := store.NewPool(ctx, cfg.DBDSN)
	if err != nil {
		log.Fatalf("database connection failed: %v", err)
	}
	defer pool.Close()

	for _, migFile := range []string{"001_init.sql", "002_tasks.sql", "003_onchain_sync.sql", "004_awp.sql", "005_awp_audit.sql"} {
		migrationSQL, err := migrations.FS.ReadFile(migFile)
		if err != nil {
			log.Fatalf("read migration file %s: %v", migFile, err)
		}
		if err := store.RunMigrations(ctx, pool, string(migrationSQL)); err != nil {
			log.Fatalf("migration %s failed: %v", migFile, err)
		}
		log.Printf("migration %s applied", migFile)
	}

	repo := store.NewPostgresRepo(pool)
	taskRepo := store.NewPostgresTaskRepo(pool)
	router := api.NewRouter(repo, taskRepo, cfg)

	// AWP 2.0-draft micro-network gateway
	if cfg.AWPNetworkID != "" {
		gw, awpRepo, err := startAWPGateway(ctx, cfg, pool)
		if err != nil {
			log.Fatalf("awp gateway: %v", err)
		}
		api.MountAWP(router.(chi.Router), gw, awpRepo, cfg.MaxBodyBytes)
		_, nh := gw.Network()
		log.Printf("awp gateway serving %s (network %s)", cfg.AWPNetworkID, nh)
	}

	// B4: Start one watcher goroutine per configured chain
	for _, chainCfg := range cfg.SupportedChains {
		rpcURL, ok := cfg.RPCURLs[chainCfg.ChainID]
		if !ok || rpcURL == "" {
			log.Printf("no RPC URL configured for chain %d — watcher disabled", chainCfg.ChainID)
			continue
		}
		w, err := chain.NewWatcher(rpcURL, chainCfg, taskRepo)
		if err != nil {
			log.Printf("failed to create watcher for chain %d: %v — skipping", chainCfg.ChainID, err)
			continue
		}
		go w.Run(ctx)
		log.Printf("chain watcher started for chain=%d contract=%s", chainCfg.ChainID, chainCfg.SettlementContract)
	}

	// Phase 7: Auto-register to registry (if enabled)
	if cfg.RegistryEnabled {
		if cfg.RegistryToken == "" {
			log.Println("WARNING: AMN_REGISTRY_ENABLED=true but AMN_REGISTRY_TOKEN is not set — skipping registration")
		} else {
			regClient := registry.NewClient(cfg.RegistryURL, cfg.RegistryToken)

			// Retry registration with exponential backoff
			maxRetries := 3
			for attempt := 0; attempt < maxRetries; attempt++ {
				resp, err := regClient.Register(cfg)
				if err != nil {
					log.Printf("registry registration attempt %d/%d failed: %v", attempt+1, maxRetries, err)
					if attempt < maxRetries-1 {
						time.Sleep(time.Duration(1<<attempt) * 2 * time.Second) // 2s, 4s, 8s
					}
					continue
				}
				log.Printf("✅ registered to registry: id=%s url=%s status=%s", resp.ID, resp.URL, resp.Status)

				// TODO: Start periodic health reporting goroutine here
				// go startHealthReporter(regClient, resp.ID, cfg)
				break
			}
		}
	}

	srv := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           router,
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20, // 1MB
	}

	go func() {
		log.Printf("indexer listening on %s", cfg.HTTPAddr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("listen: %v", err)
		}
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit
	log.Println("shutting down...")

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Fatalf("shutdown: %v", err)
	}
	log.Println("server stopped")
}
