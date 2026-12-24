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
)

type directTCPIPPayload struct {
	TargetAddr string
	TargetPort uint32
	OriginAddr string
	OriginPort uint32
}

// Server is a pure-Go, zero-shell SSH server allowing ONLY direct-tcpip forwarding
// to enabled loopback TCP services configured in Store.
type Server struct {
	store   *config.Store
	addr    string
	hostKey ssh.Signer
	limiter *auth.RateLimiter

	mu       sync.Mutex
	listener net.Listener
	closed   bool
}

// EnsureClientKeypair ensures an Ed25519 client keypair exists for Navicat SSH tunnel auth.
// Returns the OpenSSH authorized_keys formatted public key string.
func EnsureClientKeypair(dataDir string, forceRegen bool) (string, error) {
	privPath := filepath.Join(dataDir, "navicat_id_ed25519")
	pubPath := privPath + ".pub"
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
	pemBlock, err := ssh.MarshalPrivateKey(priv, "nasgate-navicat")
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

// New creates a new zero-shell SSH tunnel server bound to addr.
func New(store *config.Store, addr string) (*Server, error) {
	hk, err := EnsureHostKey(store.DataDir())
	if err != nil {
		return nil, fmt.Errorf("ensure ssh host key: %w", err)
	}
	return &Server{
		store:   store,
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
	log.Printf("[sshtunnel] zero-shell SSH tunnel gateway listening on %s", ln.Addr().String())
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
			if meta.User() != c.SSHTunnelUser || strings.TrimSpace(c.SSHTunnelPublicKey) == "" {
				s.limiter.RecordFailure(remoteIP, time.Now())
				return nil, fmt.Errorf("unauthorized")
			}
			allowed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(c.SSHTunnelPublicKey))
			if err != nil || string(allowed.Marshal()) != string(key.Marshal()) {
				s.limiter.RecordFailure(remoteIP, time.Now())
				return nil, fmt.Errorf("unauthorized key")
			}
			s.limiter.RecordSuccess(remoteIP)
			return &ssh.Permissions{}, nil
		},
		PasswordCallback: func(meta ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			if s.limiter.IsBlocked(remoteIP, time.Now()) {
				return nil, fmt.Errorf("too many failed attempts")
			}
			c := s.store.Snapshot()
			if meta.User() != c.SSHTunnelUser || strings.TrimSpace(c.SSHTunnelPassHash) == "" {
				s.limiter.RecordFailure(remoteIP, time.Now())
				return nil, fmt.Errorf("unauthorized")
			}
			if err := bcrypt.CompareHashAndPassword([]byte(c.SSHTunnelPassHash), password); err != nil {
				s.limiter.RecordFailure(remoteIP, time.Now())
				return nil, fmt.Errorf("invalid password")
			}
			s.limiter.RecordSuccess(remoteIP)
			return &ssh.Permissions{}, nil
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
		if !s.isAllowedTarget(payload.TargetAddr, int(payload.TargetPort)) {
			_ = newChan.Reject(ssh.Prohibited, "target port is not allowlisted")
			continue
		}
		go s.forwardChannel(newChan, int(payload.TargetPort))
	}
}

func (s *Server) isAllowedTarget(host string, port int) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h != "127.0.0.1" && h != "localhost" && h != "::1" {
		return false
	}
	c := s.store.Snapshot()
	for _, svc := range c.TCPServices {
		if svc.Enabled && svc.VPSLocalPort == port {
			return true
		}
	}
	return false
}

func (s *Server) forwardChannel(newChan ssh.NewChannel, port int) {
	dest, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 10*time.Second)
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
		_, _ = io.Copy(ch, dest)
		_ = ch.CloseWrite()
	}()
	wg.Wait()
	_ = ch.Close()
	_ = dest.Close()
}
