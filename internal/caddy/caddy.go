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

const caddyfilePath = "/tmp/nasgate.Caddyfile"

// Manager supervises Caddy and hot-reloads its configuration whenever Store changes.
type Manager struct {
	store     *config.Store
	adminPort int
	meterPort int
	enabled   bool

	mu  sync.Mutex
	cmd *exec.Cmd
}

// New creates a new Caddy manager.
// adminPort is the control-plane/login HTTP server (18090).
// meterPort is the tenant-aware metering reverse proxy (18091) sitting in front of frps vhostHTTPPort.
func New(store *config.Store, adminPort, meterPort int, enabled bool) *Manager {
	return &Manager{
		store:     store,
		adminPort: adminPort,
		meterPort: meterPort,
		enabled:   enabled,
	}
}

// Render builds the Caddyfile content from current multi-tenant config and optional /data/extra.caddy.
func (m *Manager) Render(c config.Config) string {
	var b strings.Builder
	b.WriteString("{\n")
	b.WriteString("    admin 127.0.0.1:2019\n")
	b.WriteString("}\n\n")

	// Admin / Portal site
	if c.BaseDomain != "" && c.AdminSubdomain != "" {
		b.WriteString(fmt.Sprintf("%s.%s {\n", c.AdminSubdomain, c.BaseDomain))
		b.WriteString(fmt.Sprintf("    reverse_proxy 127.0.0.1:%d {\n", m.adminPort))
		b.WriteString("        header_up X-Forwarded-Proto {scheme}\n")
		b.WriteString("        header_up X-Forwarded-Host {host}\n")
		b.WriteString("    }\n")
		b.WriteString("}\n\n")
	}

	// Enabled Web services across all enabled tenants
	for _, t := range c.Tenants {
		if !t.Enabled || c.BaseDomain == "" {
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

	cmd := exec.Command("caddy", "run", "--config", caddyfilePath, "--adapter", "caddyfile")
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
	log.Printf("[caddy] started embedded Caddy (pid=%d)", cmd.Process.Pid)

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
	out, err := exec.Command("caddy", "reload", "--config", caddyfilePath, "--adapter", "caddyfile").CombinedOutput()
	if err != nil {
		return fmt.Errorf("caddy reload failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	log.Printf("[caddy] reloaded Caddyfile cleanly")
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
	tmp := caddyfilePath + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, caddyfilePath)
}
