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
	"nasgate/internal/quota"
)

type targetSpec struct {
	tenantID     string
	vpsLocalPort int
}

type listenerEntry struct {
	publicPort int
	spec       targetSpec
	ln         net.Listener
}

// Manager maintains public TCP listeners that allow connections ONLY from non-expired
// IP addresses in the owning tenant's IPAllowlist, forwarding them to 127.0.0.1:<vps_local_port>.
type Manager struct {
	store    *config.Store
	tracker  *quota.Tracker
	bindHost string

	mu        sync.Mutex
	listeners map[int]*listenerEntry
	stopCh    chan struct{}
}

// New creates a new multi-tenant tcpguard Manager.
func New(store *config.Store, tracker *quota.Tracker, bindHost string) *Manager {
	if bindHost == "" {
		bindHost = "0.0.0.0"
	}
	return &Manager{
		store:     store,
		tracker:   tracker,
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

// Reconcile synchronizes listeners with all enabled tenants' TCP services.
func (m *Manager) Reconcile() {
	c := m.store.Snapshot()
	want := make(map[int]targetSpec)
	for _, ten := range c.Tenants {
		if !ten.Enabled {
			continue
		}
		for _, svc := range ten.TCPServices {
			if svc.Enabled && svc.AllowDirectIP && svc.PublicPort > 0 && svc.VPSLocalPort > 0 {
				want[svc.PublicPort] = targetSpec{tenantID: ten.ID, vpsLocalPort: svc.VPSLocalPort}
			}
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	for port, entry := range m.listeners {
		spec, ok := want[port]
		if !ok || spec != entry.spec {
			_ = entry.ln.Close()
			delete(m.listeners, port)
		}
	}

	for pubPort, spec := range want {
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
			publicPort: pubPort,
			spec:       spec,
			ln:         ln,
		}
		m.listeners[pubPort] = entry
		go m.serve(entry)
		log.Printf("[tcpguard] IP-guarded listener %s -> tenant=%s 127.0.0.1:%d", addr, spec.tenantID, spec.vpsLocalPort)
	}
}

func (m *Manager) serve(entry *listenerEntry) {
	for {
		conn, err := entry.ln.Accept()
		if err != nil {
			return
		}
		remoteIP, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
		if !m.IsIPAllowed(entry.spec.tenantID, remoteIP, time.Now()) {
			_ = conn.Close()
			continue
		}
		go m.proxy(conn, entry.spec.tenantID, entry.spec.vpsLocalPort)
	}
}

func (m *Manager) proxy(client net.Conn, tenantID string, vpsLocalPort int) {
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
		m.copyMetered(client, dest, tenantID)
		if tc, ok := client.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

func (m *Manager) copyMetered(dst io.Writer, src io.Reader, tenantID string) {
	buf := make([]byte, 32*1024)
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			if m.tracker != nil {
				m.tracker.Add(tenantID, int64(n))
				if m.tracker.IsExceeded(tenantID) {
					return
				}
			}
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
		}
		if rerr != nil {
			return
		}
	}
}

// IsIPAllowed checks whether ip matches a non-expired entry in the given tenant's allowlist
// and verifies the tenant is enabled and within monthly quota.
func (m *Manager) IsIPAllowed(tenantID, ip string, now time.Time) bool {
	ip = normalizeIP(ip)
	if ip == "" {
		return false
	}
	if m.tracker != nil && m.tracker.IsExceeded(tenantID) {
		return false
	}
	c := m.store.Snapshot()
	ten, _ := c.FindTenantByID(tenantID)
	if ten == nil || !ten.Enabled {
		return false
	}
	for _, entry := range ten.IPAllowlist {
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
	for _, ten := range c.Tenants {
		for _, entry := range ten.IPAllowlist {
			if entry.ExpiresAt != "" {
				if exp, err := time.Parse(time.RFC3339, entry.ExpiresAt); err == nil && !now.Before(exp) {
					hasExpired = true
					break
				}
			}
		}
		if hasExpired {
			break
		}
	}
	if !hasExpired {
		return
	}
	_, _ = m.store.Update(func(cfg *config.Config) error {
		for i := range cfg.Tenants {
			ten := &cfg.Tenants[i]
			kept := make([]config.IPAllowEntry, 0, len(ten.IPAllowlist))
			for _, entry := range ten.IPAllowlist {
				if entry.ExpiresAt == "" {
					kept = append(kept, entry)
					continue
				}
				exp, err := time.Parse(time.RFC3339, entry.ExpiresAt)
				if err == nil && now.Before(exp) {
					kept = append(kept, entry)
				}
			}
			ten.IPAllowlist = kept
		}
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
