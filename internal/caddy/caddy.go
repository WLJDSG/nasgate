package caddy

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"

	"nasgate/internal/config"
)

// Manager supervises Caddy and hot-reloads its configuration whenever Store changes.
type Manager struct {
	store      *config.Store
	adminPort  int
	meterPort  int
	httpsPort  int
	localE2EE  bool
	enabled    bool
	configPath string

	mu  sync.Mutex
	cmd *exec.Cmd
}

// New creates a server-mode Caddy manager (https_port=18443 behind sniproxy :443).
func New(store *config.Store, adminPort, meterPort int, enabled bool) *Manager {
	return &Manager{
		store:      store,
		adminPort:  adminPort,
		meterPort:  meterPort,
		httpsPort:  18443,
		enabled:    enabled,
		configPath: "/tmp/nasgate.Caddyfile",
	}
}

// NewLocalE2EE creates a client-side Caddy manager running INSIDE an E2EE tenant's NAS.
// It terminates TLS locally with certs stored only on the NAS (tls-alpn-01).
func NewLocalE2EE(store *config.Store, adminPort, httpsPort int) *Manager {
	return &Manager{
		store:      store,
		adminPort:  adminPort,
		httpsPort:  httpsPort,
		localE2EE:  true,
		enabled:    true,
		configPath: "/tmp/nasgate.local.Caddyfile",
	}
}

// Render builds the Caddyfile content from current config.
func (m *Manager) Render(c config.Config) string {
	if m.localE2EE {
		return m.renderLocalE2EE(c)
	}
	var b strings.Builder
	b.WriteString("{\n")
	b.WriteString("    admin 127.0.0.1:2019\n")
	b.WriteString(fmt.Sprintf("    https_port %d\n", m.httpsPort))
	b.WriteString(fmt.Sprintf("    servers :%d {\n", m.httpsPort))
	b.WriteString("        listener_wrappers {\n")
	b.WriteString("            proxy_protocol {\n")
	b.WriteString("                allow 127.0.0.1/32\n")
	b.WriteString("            }\n")
	b.WriteString("            tls\n")
	b.WriteString("        }\n")
	b.WriteString("    }\n")
	b.WriteString("}\n\n")

	// Catch-all HTTP->HTTPS redirect so plain http:// visits to E2EE subdomains redirect cleanly
	b.WriteString("http:// {\n")
	b.WriteString("    redir https://{host}{uri} 308\n")
	b.WriteString("}\n\n")

	// Admin / Portal site
	if c.BaseDomain != "" {
		b.WriteString(fmt.Sprintf("%s {\n", config.AdminHost(c.AdminSubdomain, c.BaseDomain)))
		b.WriteString(fmt.Sprintf("    reverse_proxy 127.0.0.1:%d {\n", m.adminPort))
		b.WriteString("        header_up X-Forwarded-Proto {scheme}\n")
		b.WriteString("        header_up X-Forwarded-Host {host}\n")
		b.WriteString("    }\n")
		b.WriteString("}\n\n")
	}

	// Enabled Web services across all enabled NON-E2EE tenants
	for _, t := range c.Tenants {
		if !t.Enabled || t.E2EE || c.BaseDomain == "" {
			continue
		}
		for _, svc := range t.WebServices {
			if !svc.Enabled || svc.Subdomain == "" {
				continue
			}
			fullSub := config.TenantFullSubdomain(t, svc)
			fqdn := fmt.Sprintf("%s.%s", fullSub, strings.ToLower(c.BaseDomain))
			b.WriteString(fmt.Sprintf("%s {\n", fqdn))
			if svc.RequireAuth {
				b.WriteString(fmt.Sprintf("    forward_auth 127.0.0.1:%d {\n", m.adminPort))
				b.WriteString(fmt.Sprintf("        uri /_nasgate/auth?tenant=%s\n", t.ID))
				b.WriteString("        header_up X-Forwarded-Proto {scheme}\n")
				b.WriteString("        header_up X-Forwarded-Host {host}\n")
				b.WriteString("        header_up X-Forwarded-Uri {uri}\n")
				b.WriteString("    }\n")
			}
			b.WriteString(fmt.Sprintf("    reverse_proxy 127.0.0.1:%d {\n", m.meterPort))
			b.WriteString("        header_up Host {host}\n")
			b.WriteString(fmt.Sprintf("        header_up X-NasGate-Tenant %s\n", t.ID))
			b.WriteString("        header_up X-Forwarded-Proto {scheme}\n")
			b.WriteString("        header_up X-Forwarded-For {remote_host}\n")
			b.WriteString("    }\n")
			b.WriteString("}\n\n")
		}
	}

	// Optional extra site rules (e.g. OneBoard signaling proxy on the same VPS)
	extraPath := filepath.Join(m.store.DataDir(), "extra.caddy")
	if raw, err := os.ReadFile(extraPath); err == nil && len(strings.TrimSpace(string(raw))) > 0 {
		b.WriteString("# --- extra.caddy ---\n")
		b.WriteString(strings.TrimSpace(string(raw)))
		b.WriteString("\n")
	}

	return b.String()
}

func (m *Manager) renderLocalE2EE(c config.Config) string {
	var b strings.Builder
	b.WriteString("{\n")
	b.WriteString("    admin 127.0.0.1:2020\n")
	b.WriteString("    http_port 19080\n")
	b.WriteString(fmt.Sprintf("    https_port %d\n", m.httpsPort))
	b.WriteString("    auto_https disable_redirects\n")
	b.WriteString("}\n\n")

	if c.BaseDomain != "" {
		b.WriteString(fmt.Sprintf("%s {\n", config.AdminHost(c.AdminSubdomain, c.BaseDomain)))
		b.WriteString("    bind 127.0.0.1\n")
		b.WriteString("    tls {\n        issuer acme {\n            disable_http_challenge\n        }\n    }\n")
		b.WriteString(fmt.Sprintf("    reverse_proxy 127.0.0.1:%d {\n", m.adminPort))
		b.WriteString("        header_up X-Forwarded-Proto https\n")
		b.WriteString("        header_up X-Forwarded-Host {host}\n")
		b.WriteString("    }\n")
		b.WriteString("}\n\n")
	}

	if len(c.Tenants) > 0 && c.BaseDomain != "" {
		t := c.Tenants[0]
		for _, svc := range t.WebServices {
			if !svc.Enabled || svc.Subdomain == "" {
				continue
			}
			fullSub := config.TenantFullSubdomain(t, svc)
			fqdn := fmt.Sprintf("%s.%s", fullSub, strings.ToLower(c.BaseDomain))
			scheme := strings.ToLower(strings.TrimSpace(svc.TargetScheme))
			if scheme == "" {
				scheme = "http"
			}
			b.WriteString(fmt.Sprintf("%s {\n", fqdn))
			b.WriteString("    bind 127.0.0.1\n")
			b.WriteString("    tls {\n        issuer acme {\n            disable_http_challenge\n        }\n    }\n")
			if svc.RequireAuth {
				b.WriteString(fmt.Sprintf("    forward_auth 127.0.0.1:%d {\n", m.adminPort))
				b.WriteString("        uri /_nasgate/auth?tenant=owner\n")
				b.WriteString("        header_up X-Forwarded-Proto https\n")
				b.WriteString("        header_up X-Forwarded-Host {host}\n")
				b.WriteString("        header_up X-Forwarded-Uri {uri}\n")
				b.WriteString("    }\n")
			}
			b.WriteString(fmt.Sprintf("    reverse_proxy %s://%s:%d {\n", scheme, svc.TargetHost, svc.TargetPort))
			if strings.TrimSpace(svc.HostHeader) != "" {
				b.WriteString(fmt.Sprintf("        header_up Host %s\n", strings.TrimSpace(svc.HostHeader)))
			}
			b.WriteString("        header_up X-Forwarded-Proto https\n")
			if scheme == "https" {
				b.WriteString("        transport http {\n            tls_insecure_skip_verify\n        }\n")
			}
			b.WriteString("    }\n")
			b.WriteString("}\n\n")
		}
	}

	return b.String()
}

// Start writes the Caddyfile and launches the caddy process.
func (m *Manager) Start() error {
	if !m.enabled {
		log.Printf("[caddy] CADDY_ENABLED=false, skipping embedded Caddy")
		return nil
	}
	if err := m.writeCaddyfile(); err != nil {
		return err
	}
	dataHome := filepath.Join(m.store.DataDir(), "caddy")
	cfgHome := filepath.Join(m.store.DataDir(), "caddy-config")
	_ = os.MkdirAll(dataHome, 0o700)
	_ = os.MkdirAll(cfgHome, 0o700)

	cmd := exec.Command("caddy", "run", "--config", m.configPath, "--adapter", "caddyfile")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = append(os.Environ(),
		"XDG_DATA_HOME="+dataHome,
		"XDG_CONFIG_HOME="+cfgHome,
	)
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start caddy: %w", err)
	}
	m.mu.Lock()
	m.cmd = cmd
	m.mu.Unlock()
	log.Printf("[caddy] started embedded Caddy (pid=%d, localE2EE=%v, httpsPort=%d)", cmd.Process.Pid, m.localE2EE, m.httpsPort)

	go func() {
		if err := cmd.Wait(); err != nil {
			log.Printf("[caddy] exited: %v", err)
		}
	}()
	return nil
}

// Reload re-renders the Caddyfile and triggers zero-downtime caddy reload.
func (m *Manager) Reload() error {
	if !m.enabled {
		return nil
	}
	if err := m.writeCaddyfile(); err != nil {
		return err
	}
	out, err := exec.Command("caddy", "reload", "--config", m.configPath, "--adapter", "caddyfile").CombinedOutput()
	if err != nil {
		return fmt.Errorf("caddy reload failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	log.Printf("[caddy] reloaded Caddyfile cleanly (localE2EE=%v)", m.localE2EE)
	return nil
}

// Stop terminates the Caddy child process.
func (m *Manager) Stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cmd != nil && m.cmd.Process != nil {
		_ = m.cmd.Process.Signal(os.Interrupt)
		m.cmd = nil
	}
}

func (m *Manager) writeCaddyfile() error {
	content := m.Render(m.store.Snapshot())
	tmp := m.configPath + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, m.configPath)
}
