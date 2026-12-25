package frp

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"strings"
	"sync"

	"nasgate/internal/config"
)

const frpsConfigPath = "/tmp/frps.toml"
const frpcConfigPath = "/tmp/frpc.toml"

// ServerManager supervises frps with proxyBindAddr strictly locked to 127.0.0.1
// and an HTTP plugin enforcing per-tenant authentication and domain/port ownership.
type ServerManager struct {
	mu  sync.Mutex
	cmd *exec.Cmd
}

// RenderFRPS generates frps.toml. CRITICAL: proxyBindAddr is always 127.0.0.1 so
// forwarded database TCP ports are NEVER exposed directly on public interfaces.
func RenderFRPS(c config.Config, pluginPort int) string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("bindPort = %d\n", c.FRPBindPort))
	b.WriteString("proxyBindAddr = \"127.0.0.1\"\n")
	b.WriteString(fmt.Sprintf("vhostHTTPPort = %d\n", c.FRPVhostHTTPPort))
	b.WriteString("auth.method = \"token\"\n")
	b.WriteString(fmt.Sprintf("auth.token = %q\n", c.FRPAuthToken))
	b.WriteString("transport.tls.force = true\n")
	b.WriteString("allowPorts = [\n  { start = 10000, end = 29999 }\n]\n")
	b.WriteString("log.level = \"info\"\n\n")
	if pluginPort > 0 {
		b.WriteString("[[httpPlugins]]\n")
		b.WriteString("name = \"nasgate-tenant-auth\"\n")
		b.WriteString(fmt.Sprintf("addr = \"127.0.0.1:%d\"\n", pluginPort))
		b.WriteString("path = \"/_nasgate/frp-plugin\"\n")
		b.WriteString("ops = [\"Login\", \"NewProxy\"]\n")
	}
	return b.String()
}

// Start writes frps.toml and launches frps.
func (s *ServerManager) Start(c config.Config, pluginPort int) error {
	if err := os.WriteFile(frpsConfigPath, []byte(RenderFRPS(c, pluginPort)), 0o600); err != nil {
		return err
	}
	cmd := exec.Command("frps", "-c", frpsConfigPath)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start frps: %w", err)
	}
	s.mu.Lock()
	s.cmd = cmd
	s.mu.Unlock()
	log.Printf("[frps] started (pid=%d, bindPort=%d, proxyBindAddr=127.0.0.1)", cmd.Process.Pid, c.FRPBindPort)
	go func() {
		if err := cmd.Wait(); err != nil {
			log.Printf("[frps] exited: %v", err)
		}
	}()
	return nil
}

// Stop terminates frps.
func (s *ServerManager) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cmd != nil && s.cmd.Process != nil {
		_ = s.cmd.Process.Kill()
		_, _ = s.cmd.Process.Wait()
		s.cmd = nil
	}
}

// ClientProxyTarget maps a WebService ID to a local target address (either direct or helper proxy).
type ClientProxyTarget struct {
	LocalIP   string
	LocalPort int
}

// ClientManager supervises frpc on the NAS client side.
type ClientManager struct {
	mu      sync.Mutex
	cmd     *exec.Cmd
	running bool
}

// IsRunning reports whether the supervised frpc process is currently alive.
func (m *ClientManager) IsRunning() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.running
}

// RenderFRPC builds frpc.toml from the tenant-scoped ClientConfig.
func RenderFRPC(serverAddr string, serverPort int, tenantToken string, cfg config.ClientConfig, webTargets map[string]ClientProxyTarget) string {
	var b strings.Builder
	authToken := cfg.FRPAuthToken
	if authToken == "" {
		authToken = tenantToken
	}
	b.WriteString(fmt.Sprintf("serverAddr = %q\n", serverAddr))
	b.WriteString(fmt.Sprintf("serverPort = %d\n", serverPort))
	if cfg.TenantID != "" {
		b.WriteString(fmt.Sprintf("user = %q\n", cfg.TenantID))
	}
	b.WriteString("auth.method = \"token\"\n")
	b.WriteString(fmt.Sprintf("auth.token = %q\n", authToken))
	b.WriteString("transport.tls.enable = true\n")
	if cfg.TenantID != "" {
		b.WriteString(fmt.Sprintf("metadatas.tenant_token = %q\n", tenantToken))
	}
	b.WriteString("log.level = \"info\"\n\n")

	if cfg.E2EE {
		if cfg.E2EEHTTPSPort > 0 {
			b.WriteString("[[proxies]]\n")
			b.WriteString("name = \"e2ee-https\"\n")
			b.WriteString("type = \"tcp\"\n")
			b.WriteString("localIP = \"127.0.0.1\"\n")
			b.WriteString("localPort = 19443\n")
			b.WriteString(fmt.Sprintf("remotePort = %d\n\n", cfg.E2EEHTTPSPort))
		}
		if cfg.E2EESSHLocalPort > 0 {
			b.WriteString("[[proxies]]\n")
			b.WriteString("name = \"e2ee-ssh\"\n")
			b.WriteString("type = \"tcp\"\n")
			b.WriteString("localIP = \"127.0.0.1\"\n")
			b.WriteString("localPort = 19222\n")
			b.WriteString(fmt.Sprintf("remotePort = %d\n\n", cfg.E2EESSHLocalPort))
		}
		return b.String()
	}

	for _, svc := range cfg.WebServices {
		if !svc.Enabled || svc.Subdomain == "" || cfg.BaseDomain == "" {
			continue
		}
		target, ok := webTargets[svc.ID]
		if !ok {
			target = ClientProxyTarget{LocalIP: svc.TargetHost, LocalPort: svc.TargetPort}
		}
		fullSub := strings.ToLower(strings.TrimSpace(cfg.SubdomainPrefix) + strings.TrimSpace(svc.Subdomain))
		fqdn := fmt.Sprintf("%s.%s", fullSub, strings.ToLower(cfg.BaseDomain))
		b.WriteString("[[proxies]]\n")
		b.WriteString(fmt.Sprintf("name = %q\n", "web-"+fullSub))
		b.WriteString("type = \"http\"\n")
		b.WriteString(fmt.Sprintf("localIP = %q\n", target.LocalIP))
		b.WriteString(fmt.Sprintf("localPort = %d\n", target.LocalPort))
		b.WriteString(fmt.Sprintf("customDomains = [%q]\n\n", fqdn))
	}

	for _, svc := range cfg.TCPServices {
		if !svc.Enabled || svc.VPSLocalPort <= 0 {
			continue
		}
		b.WriteString("[[proxies]]\n")
		b.WriteString(fmt.Sprintf("name = %q\n", "tcp-"+svc.ID))
		b.WriteString("type = \"tcp\"\n")
		b.WriteString(fmt.Sprintf("localIP = %q\n", svc.TargetHost))
		b.WriteString(fmt.Sprintf("localPort = %d\n", svc.TargetPort))
		b.WriteString(fmt.Sprintf("remotePort = %d\n\n", svc.VPSLocalPort))
	}

	return b.String()
}

// Apply writes frpc.toml and restarts frpc cleanly.
func (m *ClientManager) Apply(serverAddr string, serverPort int, tenantToken string, cfg config.ClientConfig, webTargets map[string]ClientProxyTarget) error {
	m.Stop()
	if cfg.QuotaExceeded {
		log.Printf("[frpc] tenant %q monthly quota exceeded; keeping frpc stopped", cfg.TenantID)
		return nil
	}
	content := RenderFRPC(serverAddr, serverPort, tenantToken, cfg, webTargets)
	if err := os.WriteFile(frpcConfigPath, []byte(content), 0o600); err != nil {
		return err
	}
	cmd := exec.Command("frpc", "-c", frpcConfigPath)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start frpc: %w", err)
	}
	m.mu.Lock()
	m.cmd = cmd
	m.running = true
	m.mu.Unlock()
	log.Printf("[frpc] started (pid=%d, server=%s:%d, tenant=%s, version=%d)", cmd.Process.Pid, serverAddr, serverPort, cfg.TenantID, cfg.Version)
	go func() {
		err := cmd.Wait()
		m.mu.Lock()
		if m.cmd == cmd {
			m.running = false
			m.cmd = nil
		}
		m.mu.Unlock()
		if err != nil {
			log.Printf("[frpc] exited: %v", err)
		}
	}()
	return nil
}

// Stop terminates the running frpc process.
func (m *ClientManager) Stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.running = false
	if m.cmd != nil && m.cmd.Process != nil {
		_ = m.cmd.Process.Kill()
		_, _ = m.cmd.Process.Wait()
		m.cmd = nil
	}
}
