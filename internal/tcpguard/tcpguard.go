package tcpguard

import (
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	"nasgate/internal/config"
)

type listenerEntry struct {
	publicPort   int
	vpsLocalPort int
	ln           net.Listener
}

// Manager maintains public TCP listeners that allow connections ONLY from non-expired
// IP addresses in config.IPAllowlist, forwarding them to 127.0.0.1:<vps_local_port>.
type Manager struct {
	store    *config.Store
	bindHost string

	mu        sync.Mutex
	listeners map[int]*listenerEntry
	stopCh    chan struct{}
}

// New creates a new tcpguard Manager. bindHost is typically "0.0.0.0" (or "127.0.0.1" in tests).
func New(store *config.Store, bindHost string) *Manager {
	if bindHost == "" {
		bindHost = "0.0.0.0"
	}
	return &Manager{
		store:     store,
		bindHost:  bindHost,
		listeners: make(map[int]*listenerEntry),
		stopCh:    make(chan struct{}),
	}
}

// Start runs initial reconciliation and periodic allowlist cleanup.
func (m *Manager) Start() {
	m.Reconcile()
	go func() {
		t := time.NewTicker(1 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-m.stopCh:
				return
			case <-t.C:
				m.cleanupExpired()
			}
		}
	}()
}

// Stop closes all active listeners.
func (m *Manager) Stop() {
	close(m.stopCh)
	m.mu.Lock()
	defer m.mu.Unlock()
	for port, entry := range m.listeners {
		_ = entry.ln.Close()
		delete(m.listeners, port)
	}
}

// Reconcile synchronizes listeners with current Store TCP services.
func (m *Manager) Reconcile() {
	c := m.store.Snapshot()
	want := make(map[int]int) // publicPort -> vpsLocalPort
	for _, svc := range c.TCPServices {
		if svc.Enabled && svc.AllowDirectIP && svc.PublicPort > 0 && svc.VPSLocalPort > 0 {
			want[svc.PublicPort] = svc.VPSLocalPort
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	for port, entry := range m.listeners {
		targetPort, ok := want[port]
		if !ok || targetPort != entry.vpsLocalPort {
			_ = entry.ln.Close()
			delete(m.listeners, port)
		}
	}

	for pubPort, vpsPort := range want {
		if _, exists := m.listeners[pubPort]; exists {
			continue
		}
		addr := fmt.Sprintf("%s:%d", m.bindHost, pubPort)
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			log.Printf("[tcpguard] failed to listen on %s: %v", addr, err)
			continue
		}
		entry := &listenerEntry{
			publicPort:   pubPort,
			vpsLocalPort: vpsPort,
			ln:           ln,
		}
		m.listeners[pubPort] = entry
		go m.serve(entry)
		log.Printf("[tcpguard] IP-guarded listener %s -> 127.0.0.1:%d", addr, vpsPort)
	}
}

func (m *Manager) serve(entry *listenerEntry) {
	for {
		conn, err := entry.ln.Accept()
		if err != nil {
			return
		}
		remoteIP, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
		if !m.IsIPAllowed(remoteIP, time.Now()) {
			_ = conn.Close()
			continue
		}
		go m.proxy(conn, entry.vpsLocalPort)
	}
}

func (m *Manager) proxy(client net.Conn, vpsLocalPort int) {
	defer client.Close()
	dest, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", vpsLocalPort), 10*time.Second)
	if err != nil {
		return
	}
	defer dest.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(dest, client)
		if tc, ok := dest.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(client, dest)
		if tc, ok := client.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

// IsIPAllowed checks whether ip matches a non-expired entry in config.IPAllowlist.
func (m *Manager) IsIPAllowed(ip string, now time.Time) bool {
	ip = normalizeIP(ip)
	if ip == "" {
		return false
	}
	c := m.store.Snapshot()
	for _, entry := range c.IPAllowlist {
		if normalizeIP(entry.IP) != ip {
			continue
		}
		if entry.ExpiresAt == "" {
			return true
		}
		exp, err := time.Parse(time.RFC3339, entry.ExpiresAt)
		if err == nil && now.Before(exp) {
			return true
		}
	}
	return false
}

func (m *Manager) cleanupExpired() {
	now := time.Now()
	c := m.store.Snapshot()
	hasExpired := false
	for _, entry := range c.IPAllowlist {
		if entry.ExpiresAt != "" {
			if exp, err := time.Parse(time.RFC3339, entry.ExpiresAt); err == nil && !now.Before(exp) {
				hasExpired = true
				break
			}
		}
	}
	if !hasExpired {
		return
	}
	_, _ = m.store.Update(func(cfg *config.Config) error {
		kept := make([]config.IPAllowEntry, 0, len(cfg.IPAllowlist))
		for _, entry := range cfg.IPAllowlist {
			if entry.ExpiresAt == "" {
				kept = append(kept, entry)
				continue
			}
			exp, err := time.Parse(time.RFC3339, entry.ExpiresAt)
			if err == nil && now.Before(exp) {
				kept = append(kept, entry)
			}
		}
		cfg.IPAllowlist = kept
		return nil
	})
}

func normalizeIP(raw string) string {
	s := strings.TrimSpace(raw)
	if parsed := net.ParseIP(s); parsed != nil {
		return parsed.String()
	}
	return s
}
