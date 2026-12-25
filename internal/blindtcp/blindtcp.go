package blindtcp

import (
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"time"

	"nasgate/internal/config"
	"nasgate/internal/quota"
)

type relaySpec struct {
	tenantID     string
	vpsLocalPort int
}

type listenerEntry struct {
	publicPort int
	spec       relaySpec
	ln         net.Listener
}

// Manager forwards raw encrypted TCP streams (e.g. end-to-end SSH) from public ports
// to 127.0.0.1:<e2ee_ssh_local_port> for enabled E2EE tenants, metering outbound bytes
// without ever decrypting the stream.
type Manager struct {
	store    *config.Store
	tracker  *quota.Tracker
	bindHost string

	mu        sync.Mutex
	listeners map[int]*listenerEntry
	closed    bool
}

// New creates a new blind TCP relay manager.
func New(store *config.Store, tracker *quota.Tracker, bindHost string) *Manager {
	if bindHost == "" {
		bindHost = "0.0.0.0"
	}
	return &Manager{
		store:     store,
		tracker:   tracker,
		bindHost:  bindHost,
		listeners: make(map[int]*listenerEntry),
	}
}

// Start reconciles listeners initially.
func (m *Manager) Start() {
	m.Reconcile()
}

// Stop closes all blind relay listeners.
func (m *Manager) Stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	for port, entry := range m.listeners {
		_ = entry.ln.Close()
		delete(m.listeners, port)
	}
}

// Reconcile syncs listeners with all enabled E2EE tenants.
func (m *Manager) Reconcile() {
	cfg := m.store.Snapshot()
	want := make(map[int]relaySpec)
	for _, t := range cfg.Tenants {
		if t.Enabled && t.E2EE && t.E2EESSHPublicPort > 0 && t.E2EESSHLocalPort > 0 {
			want[t.E2EESSHPublicPort] = relaySpec{tenantID: t.ID, vpsLocalPort: t.E2EESSHLocalPort}
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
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
			log.Printf("[blindtcp] failed to listen on %s: %v", addr, err)
			continue
		}
		entry := &listenerEntry{publicPort: pubPort, spec: spec, ln: ln}
		m.listeners[pubPort] = entry
		go m.serve(entry)
		log.Printf("[blindtcp] E2EE blind SSH relay %s -> tenant=%s 127.0.0.1:%d", addr, spec.tenantID, spec.vpsLocalPort)
	}
}

func (m *Manager) serve(entry *listenerEntry) {
	for {
		conn, err := entry.ln.Accept()
		if err != nil {
			return
		}
		cfg := m.store.Snapshot()
		ten, _ := cfg.FindTenantByID(entry.spec.tenantID)
		if ten == nil || !ten.Enabled || (m.tracker != nil && m.tracker.IsExceeded(ten.ID)) {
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
		buf := make([]byte, 32*1024)
		for {
			n, rerr := dest.Read(buf)
			if n > 0 {
				if m.tracker != nil {
					m.tracker.Add(tenantID, int64(n))
					if m.tracker.IsExceeded(tenantID) {
						break
					}
				}
				if _, werr := client.Write(buf[:n]); werr != nil {
					break
				}
			}
			if rerr != nil {
				break
			}
		}
		if tc, ok := client.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}
