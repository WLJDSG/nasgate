package sshtunnel

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/ssh"

	"nasgate/internal/auth"
	"nasgate/internal/config"
	"nasgate/internal/quota"
)

type directTCPIPPayload struct {
	TargetAddr string
	TargetPort uint32
	OriginAddr string
	OriginPort uint32
}

// Server is a pure-Go, zero-shell SSH server allowing ONLY direct-tcpip forwarding
// to enabled loopback TCP services belonging to the authenticated tenant.
type Server struct {
	store     *config.Store
	tracker   *quota.Tracker
	addr      string
	hostKey   ssh.Signer
	limiter   *auth.RateLimiter
	localE2EE bool

	mu       sync.Mutex
	listener net.Listener
	closed   bool
}

// SetLocalE2EEMode configures the SSH server to run inside a tenant's NAS,
// dialing the matching TCPService's LAN target host:port directly.
func (s *Server) SetLocalE2EEMode(enabled bool) {
	s.mu.Lock()
	s.localE2EE = enabled
	s.mu.Unlock()
}

// EnsureTenantKeypair ensures an Ed25519 client keypair exists for a tenant's Navicat SSH tunnel.
// Owner preserves /data/navicat_id_ed25519 for v1.0 compatibility; others use /data/ssh_keys/<id>_ed25519.
func EnsureTenantKeypair(dataDir, tenantID string, forceRegen bool) (string, error) {
	privPath := config.TenantSSHKeyPath(dataDir, tenantID)
	pubPath := privPath + ".pub"
	if err := os.MkdirAll(filepath.Dir(privPath), 0o700); err != nil {
		return "", err
	}
	if !forceRegen {
		if pubBytes, err := os.ReadFile(pubPath); err == nil && len(strings.TrimSpace(string(pubBytes))) > 0 {
			if _, err := os.Stat(privPath); err == nil {
				return strings.TrimSpace(string(pubBytes)), nil
			}
		}
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	pemBlock, err := ssh.MarshalPrivateKey(priv, "nasgate-"+tenantID)
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(privPath, pem.EncodeToMemory(pemBlock), 0o600); err != nil {
		return "", err
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return "", err
	}
	pubStr := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	if err := os.WriteFile(pubPath, []byte(pubStr+"\n"), 0o644); err != nil {
		return "", err
	}
	return pubStr, nil
}

// EnsureHostKey loads or generates the persistent Ed25519 host key.
func EnsureHostKey(dataDir string) (ssh.Signer, error) {
	keyPath := filepath.Join(dataDir, "ssh_host_ed25519")
	if raw, err := os.ReadFile(keyPath); err == nil {
		return ssh.ParsePrivateKey(raw)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	pemBlock, err := ssh.MarshalPrivateKey(priv, "nasgate-host")
	if err != nil {
		return nil, err
	}
	raw := pem.EncodeToMemory(pemBlock)
	if err := os.WriteFile(keyPath, raw, 0o600); err != nil {
		return nil, err
	}
	return ssh.ParsePrivateKey(raw)
}

// New creates a new multi-tenant zero-shell SSH tunnel server bound to addr.
func New(store *config.Store, tracker *quota.Tracker, addr string) (*Server, error) {
	hk, err := EnsureHostKey(store.DataDir())
	if err != nil {
		return nil, fmt.Errorf("ensure ssh host key: %w", err)
	}
	return &Server{
		store:   store,
		tracker: tracker,
		addr:    addr,
		hostKey: hk,
		limiter: auth.NewRateLimiter(10, 5*time.Minute, 15*time.Minute),
	}, nil
}

// Start begins accepting SSH tunnel connections.
func (s *Server) Start() (string, error) {
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return "", fmt.Errorf("ssh tunnel listen %s: %w", s.addr, err)
	}
	s.mu.Lock()
	s.listener = ln
	s.mu.Unlock()
	go s.acceptLoop(ln)
	log.Printf("[sshtunnel] multi-tenant zero-shell SSH tunnel gateway listening on %s", ln.Addr().String())
	return ln.Addr().String(), nil
}

// Close shuts down the SSH tunnel listener.
func (s *Server) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	if s.listener != nil {
		return s.listener.Close()
	}
	return nil
}

func (s *Server) acceptLoop(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed {
				return
			}
			continue
		}
		go s.handleConn(conn)
	}
}

func (s *Server) buildSSHConfig(remoteIP string) *ssh.ServerConfig {
	cfg := &ssh.ServerConfig{
		MaxAuthTries: 3,
		PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if s.limiter.IsBlocked(remoteIP, time.Now()) {
				return nil, fmt.Errorf("too many failed attempts")
			}
			c := s.store.Snapshot()
			t, _ := c.FindTenantBySSHUser(meta.User())
			if t == nil || !t.Enabled || strings.TrimSpace(t.SSHTunnelPublicKey) == "" {
				s.limiter.RecordFailure(remoteIP, time.Now())
				return nil, fmt.Errorf("unauthorized")
			}
			if s.tracker != nil && s.tracker.IsExceeded(t.ID) {
				return nil, fmt.Errorf("monthly traffic quota exceeded")
			}
			allowed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(t.SSHTunnelPublicKey))
			if err != nil || string(allowed.Marshal()) != string(key.Marshal()) {
				s.limiter.RecordFailure(remoteIP, time.Now())
				return nil, fmt.Errorf("unauthorized key")
			}
			s.limiter.RecordSuccess(remoteIP)
			return &ssh.Permissions{Extensions: map[string]string{"tenant_id": t.ID}}, nil
		},
		PasswordCallback: func(meta ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			if s.limiter.IsBlocked(remoteIP, time.Now()) {
				return nil, fmt.Errorf("too many failed attempts")
			}
			c := s.store.Snapshot()
			t, _ := c.FindTenantBySSHUser(meta.User())
			if t == nil || !t.Enabled || strings.TrimSpace(t.SSHTunnelPassHash) == "" {
				s.limiter.RecordFailure(remoteIP, time.Now())
				return nil, fmt.Errorf("unauthorized")
			}
			if s.tracker != nil && s.tracker.IsExceeded(t.ID) {
				return nil, fmt.Errorf("monthly traffic quota exceeded")
			}
			if err := bcrypt.CompareHashAndPassword([]byte(t.SSHTunnelPassHash), password); err != nil {
				s.limiter.RecordFailure(remoteIP, time.Now())
				return nil, fmt.Errorf("invalid password")
			}
			s.limiter.RecordSuccess(remoteIP)
			return &ssh.Permissions{Extensions: map[string]string{"tenant_id": t.ID}}, nil
		},
	}
	cfg.AddHostKey(s.hostKey)
	return cfg
}

func (s *Server) handleConn(rawConn net.Conn) {
	defer rawConn.Close()
	remoteIP, _, _ := net.SplitHostPort(rawConn.RemoteAddr().String())
	if s.limiter.IsBlocked(remoteIP, time.Now()) {
		return
	}
	_ = rawConn.SetDeadline(time.Now().Add(30 * time.Second))
	sshConn, chans, reqs, err := ssh.NewServerConn(rawConn, s.buildSSHConfig(remoteIP))
	if err != nil {
		return
	}
	defer sshConn.Close()
	_ = rawConn.SetDeadline(time.Time{})

	tenantID := ""
	if sshConn.Permissions != nil {
		tenantID = sshConn.Permissions.Extensions["tenant_id"]
	}
	if tenantID == "" {
		return
	}

	go ssh.DiscardRequests(reqs)

	for newChan := range chans {
		if newChan.ChannelType() != "direct-tcpip" {
			_ = newChan.Reject(ssh.Prohibited, "shell and session channels are disabled")
			continue
		}
		var payload directTCPIPPayload
		if err := ssh.Unmarshal(newChan.ExtraData(), &payload); err != nil {
			_ = newChan.Reject(ssh.ConnectionFailed, "invalid direct-tcpip payload")
			continue
		}
		if !s.isAllowedTarget(tenantID, payload.TargetAddr, int(payload.TargetPort)) {
			_ = newChan.Reject(ssh.Prohibited, "target port is not allowlisted for this tenant")
			continue
		}
		go s.forwardChannel(newChan, tenantID, int(payload.TargetPort))
	}
}

func (s *Server) isAllowedTarget(tenantID, host string, port int) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h != "127.0.0.1" && h != "localhost" && h != "::1" {
		return false
	}
	if s.tracker != nil && s.tracker.IsExceeded(tenantID) {
		return false
	}
	c := s.store.Snapshot()
	t, _ := c.FindTenantByID(tenantID)
	if t == nil || !t.Enabled {
		return false
	}
	for _, svc := range t.TCPServices {
		if svc.Enabled && svc.VPSLocalPort == port {
			return true
		}
	}
	return false
}

func (s *Server) forwardChannel(newChan ssh.NewChannel, tenantID string, port int) {
	targetAddr := fmt.Sprintf("127.0.0.1:%d", port)
	s.mu.Lock()
	localMode := s.localE2EE
	s.mu.Unlock()
	if localMode {
		cfg := s.store.Snapshot()
		if t, _ := cfg.FindTenantByID(tenantID); t != nil {
			for _, svc := range t.TCPServices {
				if svc.Enabled && svc.VPSLocalPort == port {
					targetAddr = fmt.Sprintf("%s:%d", svc.TargetHost, svc.TargetPort)
					break
				}
			}
		}
	}
	dest, err := net.DialTimeout("tcp", targetAddr, 10*time.Second)
	if err != nil {
		_ = newChan.Reject(ssh.ConnectionFailed, "backend unreachable")
		return
	}
	ch, reqs, err := newChan.Accept()
	if err != nil {
		dest.Close()
		return
	}
	go ssh.DiscardRequests(reqs)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(dest, ch)
		if tc, ok := dest.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		s.copyMetered(ch, dest, tenantID)
		_ = ch.CloseWrite()
	}()
	wg.Wait()
	_ = ch.Close()
	_ = dest.Close()
}

func (s *Server) copyMetered(dst io.Writer, src io.Reader, tenantID string) {
	buf := make([]byte, 32*1024)
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			if s.tracker != nil {
				s.tracker.Add(tenantID, int64(n))
				if s.tracker.IsExceeded(tenantID) {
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
