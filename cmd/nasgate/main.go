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

	// Ensure Ed25519 client keypair exists for Navicat SSH tunnel
	pubKey, err := sshtunnel.EnsureClientKeypair(dataDir, false)
	if err != nil {
		log.Fatalf("init navicat ssh keypair: %v", err)
	}
	if store.Snapshot().SSHTunnelPublicKey == "" {
		_, _ = store.Update(func(c *config.Config) error {
			c.SSHTunnelPublicKey = pubKey
			return nil
		})
	}

	cfg := store.Snapshot()
	if cfg.BaseDomain == "" {
		log.Fatalf("BASE_DOMAIN is required in MODE=server")
	}

	// 1. Start frps (proxyBindAddr strictly 127.0.0.1)
	frpsMgr := &frp.ServerManager{}
	if err := frpsMgr.Start(cfg); err != nil {
		log.Fatalf("start frps: %v", err)
	}

	// 2. Start zero-shell SSH tunnel gateway for Navicat/DataGrip
	sshSrv, err := sshtunnel.New(store, fmt.Sprintf(":%d", cfg.SSHTunnelPort))
	if err != nil {
		log.Fatalf("init ssh tunnel: %v", err)
	}
	if _, err := sshSrv.Start(); err != nil {
		log.Fatalf("start ssh tunnel: %v", err)
	}

	// 3. Start IP-allowlisted direct TCP guard
	guardMgr := tcpguard.New(store, "0.0.0.0")
	guardMgr.Start()

	// 4. Start embedded Caddy
	caddyEnabled := !strings.EqualFold(strings.TrimSpace(os.Getenv("CADDY_ENABLED")), "false")
	adminPort := 18090
	caddyMgr := caddy.New(store, adminPort, caddyEnabled)
	if err := caddyMgr.Start(); err != nil {
		log.Fatalf("start caddy: %v", err)
	}

	// 5. Start Admin Portal & Client Sync API on loopback 127.0.0.1:18090
	app := server.New(store, caddyMgr, guardMgr)
	httpSrv := &http.Server{
		Addr:              fmt.Sprintf("127.0.0.1:%d", adminPort),
		Handler:           app.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		log.Printf("[server] NasGate portal listening on http://127.0.0.1:%d (domain: https://%s.%s)", adminPort, cfg.AdminSubdomain, cfg.BaseDomain)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("http server error: %v", err)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	log.Printf("[server] shutting down...")
	_ = httpSrv.Close()
	caddyMgr.Stop()
	guardMgr.Stop()
	_ = sshSrv.Close()
	frpsMgr.Stop()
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
