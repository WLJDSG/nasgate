package main

import (
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"nasgate/internal/caddy"
	"nasgate/internal/client"
	"nasgate/internal/config"
	"nasgate/internal/frp"
	"nasgate/internal/quota"
	"nasgate/internal/server"
	"nasgate/internal/sshtunnel"
	"nasgate/internal/tcpguard"
)

func main() {
	mode := strings.ToLower(strings.TrimSpace(os.Getenv("MODE")))
	if mode == "" {
		mode = "server"
	}
	dataDir := strings.TrimSpace(os.Getenv("DATA_DIR"))
	if dataDir == "" {
		dataDir = "/data"
	}

	switch mode {
	case "server":
		runServer(dataDir)
	case "client":
		runClient(dataDir)
	default:
		log.Fatalf("unknown MODE %q (expected 'server' or 'client')", mode)
	}
}

func runServer(dataDir string) {
	store, err := config.LoadOrInit(dataDir)
	if err != nil {
		log.Fatalf("init config: %v", err)
	}

	// Ensure Ed25519 client keypair exists for every tenant
	for _, t := range store.Snapshot().Tenants {
		pubKey, err := sshtunnel.EnsureTenantKeypair(dataDir, t.ID, false)
		if err != nil {
			log.Fatalf("init ssh keypair for tenant %s: %v", t.ID, err)
		}
		if t.SSHTunnelPublicKey == "" {
			tid := t.ID
			_, _ = store.Update(func(c *config.Config) error {
				if ten, _ := c.FindTenantByID(tid); ten != nil {
					ten.SSHTunnelPublicKey = pubKey
				}
				return nil
			})
		}
	}

	cfg := store.Snapshot()
	if cfg.BaseDomain == "" {
		log.Fatalf("BASE_DOMAIN is required in MODE=server")
	}

	adminPort := 18090
	meterPort := 18091

	// 1. Start per-tenant monthly traffic quota tracker
	tracker := quota.New(store)
	tracker.Start()

	// 2. Initialize Caddy manager, TCP guard, and HTTP app
	caddyEnabled := !strings.EqualFold(strings.TrimSpace(os.Getenv("CADDY_ENABLED")), "false")
	caddyMgr := caddy.New(store, adminPort, meterPort, caddyEnabled)
	guardMgr := tcpguard.New(store, tracker, "0.0.0.0")
	app := server.New(store, tracker, caddyMgr, guardMgr)

	// 3. Start control-plane HTTP server & metering proxy BEFORE frps/caddy
	httpSrv := &http.Server{
		Addr:              fmt.Sprintf("127.0.0.1:%d", adminPort),
		Handler:           app.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	meterSrv := &http.Server{
		Addr:              fmt.Sprintf("127.0.0.1:%d", meterPort),
		Handler:           app.MeteringProxyHandler(cfg.FRPVhostHTTPPort),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		log.Printf("[server] NasGate control plane listening on http://127.0.0.1:%d (domain: https://%s.%s)", adminPort, cfg.AdminSubdomain, cfg.BaseDomain)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("http server error: %v", err)
		}
	}()
	go func() {
		log.Printf("[server] NasGate metering proxy listening on http://127.0.0.1:%d -> 127.0.0.1:%d", meterPort, cfg.FRPVhostHTTPPort)
		if err := meterSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("metering proxy error: %v", err)
		}
	}()
	time.Sleep(150 * time.Millisecond)

	// 4. Start frps (proxyBindAddr strictly 127.0.0.1, HTTP plugin enforcing tenant isolation)
	frpsMgr := &frp.ServerManager{}
	if err := frpsMgr.Start(cfg, adminPort); err != nil {
		log.Fatalf("start frps: %v", err)
	}

	// 5. Start multi-tenant zero-shell SSH tunnel gateway for Navicat/DataGrip
	sshSrv, err := sshtunnel.New(store, tracker, fmt.Sprintf(":%d", cfg.SSHTunnelPort))
	if err != nil {
		log.Fatalf("init ssh tunnel: %v", err)
	}
	if _, err := sshSrv.Start(); err != nil {
		log.Fatalf("start ssh tunnel: %v", err)
	}

	// 6. Start IP-allowlisted direct TCP guard
	guardMgr.Start()

	// 7. Start embedded Caddy
	if err := caddyMgr.Start(); err != nil {
		log.Fatalf("start caddy: %v", err)
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	log.Printf("[server] shutting down...")
	caddyMgr.Stop()
	guardMgr.Stop()
	_ = sshSrv.Close()
	frpsMgr.Stop()
	_ = meterSrv.Close()
	_ = httpSrv.Close()
	tracker.Stop()
}

func runClient(dataDir string) {
	serverURL := strings.TrimSpace(os.Getenv("SERVER_URL"))
	token := strings.TrimSpace(os.Getenv("TUNNEL_TOKEN"))
	overrideFRP := strings.TrimSpace(os.Getenv("FRPC_SERVER_ADDR"))
	if serverURL == "" || token == "" {
		log.Fatalf("SERVER_URL and TUNNEL_TOKEN are required in MODE=client")
	}

	stopCh := make(chan struct{})
	runner := client.New(serverURL, token, overrideFRP, dataDir)
	go runner.Run(stopCh)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	log.Printf("[client] shutting down...")
	close(stopCh)
	time.Sleep(300 * time.Millisecond)
}
