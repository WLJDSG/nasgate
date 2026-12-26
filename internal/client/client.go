package client

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"nasgate/internal/caddy"
	"nasgate/internal/config"
	"nasgate/internal/frp"
	"nasgate/internal/server"
	"nasgate/internal/sshtunnel"
)

// Runner polls the NasGate server for tenant config updates and manages either:
//   - Standard mode: local helper reverse proxies + frpc
//   - E2EE zero-trust mode: NAS-local Caddy (19443), local portal (19090),
//     local zero-shell SSH server (19222), and frpc forwarding ONLY encrypted TCP streams.
type Runner struct {
	serverURL         string
	tunnelToken       string
	overrideFRP       string
	dataDir           string
	httpClient        *http.Client
	frpc              *frp.ClientManager
	lastVersion       int64
	lastQuotaExceeded bool
	lastETag          string
	mu                sync.Mutex
	helperServers     []*http.Server
	helperListener    []net.Listener

	e2eeStarted bool
	localCaddy  *caddy.Manager
	localSSH    *sshtunnel.Server
	localHTTP   *http.Server
}

// New creates a new client runner.
func New(serverURL, tunnelToken, overrideFRP, dataDir string) *Runner {
	return &Runner{
		serverURL:   strings.TrimRight(strings.TrimSpace(serverURL), "/"),
		tunnelToken: strings.TrimSpace(tunnelToken),
		overrideFRP: strings.TrimSpace(overrideFRP),
		dataDir:     dataDir,
		httpClient:  &http.Client{Timeout: 10 * time.Second},
		frpc:        &frp.ClientManager{},
	}
}

// Run blocks until stopCh is closed, polling config every 5 seconds.
func (r *Runner) Run(stopCh <-chan struct{}) {
	_ = os.MkdirAll(r.dataDir, 0o700)
	if cfg, err := r.loadCache(); err == nil && cfg.Version > 0 {
		log.Printf("[client] loaded cached config version=%d tenant=%s e2ee=%v", cfg.Version, cfg.TenantID, cfg.E2EE)
		r.applyConfig(cfg)
	}

	r.syncOnce()
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-stopCh:
			r.frpc.Stop()
			r.stopHelpers()
			r.stopE2EE()
			return
		case <-ticker.C:
			r.syncOnce()
		}
	}
}

func (r *Runner) syncOnce() {
	req, err := http.NewRequest(http.MethodGet, r.serverURL+"/api/client/config", nil)
	if err != nil {
		return
	}
	req.Header.Set("Authorization", "Bearer "+r.tunnelToken)
	if r.lastETag != "" && (r.lastQuotaExceeded || r.frpc.IsRunning()) {
		req.Header.Set("If-None-Match", r.lastETag)
	}
	resp, err := r.httpClient.Do(req)
	if err != nil {
		log.Printf("[client] config sync error: %v", err)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified {
		return
	}
	if resp.StatusCode != http.StatusOK {
		log.Printf("[client] config sync returned HTTP %d", resp.StatusCode)
		return
	}
	var cfg config.ClientConfig
	if err := json.NewDecoder(resp.Body).Decode(&cfg); err != nil {
		log.Printf("[client] decode config error: %v", err)
		return
	}
	etag := strings.TrimSpace(resp.Header.Get("ETag"))
	if cfg.Version == r.lastVersion && cfg.QuotaExceeded == r.lastQuotaExceeded && r.lastVersion > 0 && (cfg.QuotaExceeded || r.frpc.IsRunning()) {
		if etag != "" {
			r.lastETag = etag
		}
		return
	}
	log.Printf("[client] applying config version=%d tenant=%s e2ee=%v quota_exceeded=%v (web=%d, tcp=%d)",
		cfg.Version, cfg.TenantID, cfg.E2EE, cfg.QuotaExceeded, len(cfg.WebServices), len(cfg.TCPServices))
	_ = r.saveCache(cfg)
	r.applyConfig(cfg)
	if etag != "" {
		r.lastETag = etag
	}
}

func (r *Runner) applyConfig(cfg config.ClientConfig) {
	r.stopHelpers()
	webTargets := make(map[string]frp.ClientProxyTarget)

	if cfg.E2EE {
		r.ensureLocalE2EE(cfg)
	} else if !cfg.QuotaExceeded {
		for _, svc := range cfg.WebServices {
			if !svc.Enabled {
				continue
			}
			scheme := strings.ToLower(strings.TrimSpace(svc.TargetScheme))
			if scheme == "" {
				scheme = "http"
			}
			if scheme == "http" && strings.TrimSpace(svc.HostHeader) == "" {
				webTargets[svc.ID] = frp.ClientProxyTarget{
					LocalIP:   svc.TargetHost,
					LocalPort: svc.TargetPort,
				}
				continue
			}
			port, err := r.startHelperProxy(svc, scheme, cfg.SubdomainPrefix, cfg.BaseDomain)
			if err != nil {
				log.Printf("[client] failed to start helper proxy for %s: %v", svc.ID, err)
				continue
			}
			webTargets[svc.ID] = frp.ClientProxyTarget{
				LocalIP:   "127.0.0.1",
				LocalPort: port,
			}
		}
	}

	serverAddr := cfg.FRPServerAddr
	if r.overrideFRP != "" {
		serverAddr = r.overrideFRP
	}
	if err := r.frpc.Apply(serverAddr, cfg.FRPServerPort, r.tunnelToken, cfg, webTargets); err != nil {
		log.Printf("[client] failed to apply frpc config: %v", err)
		return
	}
	r.lastVersion = cfg.Version
	r.lastQuotaExceeded = cfg.QuotaExceeded
}

func (r *Runner) ensureLocalE2EE(cfg config.ClientConfig) {
	r.mu.Lock()
	if r.e2eeStarted {
		r.mu.Unlock()
		return
	}
	r.e2eeStarted = true
	r.mu.Unlock()

	localStore, genPass, err := config.LoadOrInitLocalE2EE(
		r.dataDir,
		cfg.BaseDomain,
		cfg.SubdomainPrefix,
		cfg.FRPServerAddr,
		cfg.E2EESSHPublicPort,
	)
	if err != nil {
		log.Printf("[e2ee] failed to init local E2EE store: %v", err)
		return
	}
	if genPass != "" {
		log.Printf("[e2ee] initialized local admin account (username=%s, password=%s) — set LOCAL_ADMIN_PASS to customize",
			localStore.Snapshot().Tenants[0].Username, genPass)
	}
	pubKey, err := sshtunnel.EnsureTenantKeypair(r.dataDir, config.OwnerTenantID, false)
	if err != nil {
		log.Printf("[e2ee] failed to init local SSH keypair: %v", err)
		return
	}
	if localStore.Snapshot().Tenants[0].SSHTunnelPublicKey == "" {
		_, _ = localStore.Update(func(c *config.Config) error {
			c.Tenants[0].SSHTunnelPublicKey = pubKey
			return nil
		})
	}

	localCaddy := caddy.NewLocalE2EE(localStore, 19090, 19443)
	if err := localCaddy.Start(); err != nil {
		log.Printf("[e2ee] failed to start local Caddy: %v", err)
		return
	}
	localSSH, err := sshtunnel.New(localStore, nil, "127.0.0.1:19222")
	if err != nil {
		log.Printf("[e2ee] failed to init local SSH server: %v", err)
		localCaddy.Stop()
		return
	}
	localSSH.SetLocalE2EEMode(true)
	if _, err := localSSH.Start(); err != nil {
		log.Printf("[e2ee] failed to start local SSH server: %v", err)
		localCaddy.Stop()
		return
	}

	localApp := server.New(localStore, nil, localCaddy, nil, nil)
	localApp.SetLocalE2EEMode(true)
	httpSrv := &http.Server{
		Addr:              "127.0.0.1:19090",
		Handler:           localApp.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		log.Printf("[e2ee] private NAS portal running at https://%s (ZERO visibility on relay VPS)",
			config.AdminHost(localStore.Snapshot().AdminSubdomain, cfg.BaseDomain))
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Printf("[e2ee] local portal error: %v", err)
		}
	}()

	r.mu.Lock()
	r.localCaddy = localCaddy
	r.localSSH = localSSH
	r.localHTTP = httpSrv
	r.mu.Unlock()
}

func (r *Runner) stopE2EE() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.localHTTP != nil {
		_ = r.localHTTP.Close()
		r.localHTTP = nil
	}
	if r.localSSH != nil {
		_ = r.localSSH.Close()
		r.localSSH = nil
	}
	if r.localCaddy != nil {
		r.localCaddy.Stop()
		r.localCaddy = nil
	}
}

func (r *Runner) startHelperProxy(svc config.WebService, scheme, subdomainPrefix, baseDomain string) (int, error) {
	targetURL := &url.URL{
		Scheme: scheme,
		Host:   fmt.Sprintf("%s:%d", svc.TargetHost, svc.TargetPort),
	}
	proxy := httputil.NewSingleHostReverseProxy(targetURL)
	proxy.Transport = &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	origDirector := proxy.Director
	fullSub := strings.ToLower(strings.TrimSpace(subdomainPrefix) + strings.TrimSpace(svc.Subdomain))
	externalHost := fmt.Sprintf("%s.%s", fullSub, strings.ToLower(baseDomain))
	hostHeader := strings.TrimSpace(svc.HostHeader)
	proxy.Director = func(req *http.Request) {
		origDirector(req)
		if hostHeader != "" {
			req.Host = hostHeader
		}
		req.Header.Set("X-Forwarded-Proto", "https")
	}
	if hostHeader != "" && baseDomain != "" {
		proxy.ModifyResponse = func(resp *http.Response) error {
			loc := resp.Header.Get("Location")
			if loc == "" {
				return nil
			}
			u, err := url.Parse(loc)
			if err != nil {
				return nil
			}
			if strings.EqualFold(u.Hostname(), hostHeader) {
				u.Scheme = "https"
				u.Host = externalHost
				resp.Header.Set("Location", u.String())
			}
			return nil
		}
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	srv := &http.Server{Handler: proxy}
	r.mu.Lock()
	r.helperListener = append(r.helperListener, ln)
	r.helperServers = append(r.helperServers, srv)
	r.mu.Unlock()
	go func() {
		_ = srv.Serve(ln)
	}()
	return ln.Addr().(*net.TCPAddr).Port, nil
}

func (r *Runner) stopHelpers() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, srv := range r.helperServers {
		_ = srv.Close()
	}
	for _, ln := range r.helperListener {
		_ = ln.Close()
	}
	r.helperServers = nil
	r.helperListener = nil
}

func (r *Runner) cachePath() string {
	return filepath.Join(r.dataDir, "last_config.json")
}

func (r *Runner) saveCache(cfg config.ClientConfig) error {
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(r.cachePath(), raw, 0o600)
}

func (r *Runner) loadCache() (config.ClientConfig, error) {
	var cfg config.ClientConfig
	raw, err := os.ReadFile(r.cachePath())
	if err != nil {
		return cfg, err
	}
	err = json.Unmarshal(raw, &cfg)
	return cfg, err
}
