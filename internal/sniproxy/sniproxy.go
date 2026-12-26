package sniproxy

import (
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"nasgate/internal/config"
	"nasgate/internal/quota"
)

// Server listens on :443, peeks the unencrypted TLS ClientHello SNI & ALPN without
// decrypting traffic, and routes:
//  1. E2EE tenant subdomains -> raw encrypted TCP passthrough to 127.0.0.1:<e2ee_https_port>
//  2. Admin portal (non-ACME) -> local TLS termination preserving real client IP (when cert exists)
//  3. Everything else (OneBoard, owner services, non-E2EE tenants, ACME tls-alpn-01) -> Caddy loopback
type Server struct {
	store        *config.Store
	tracker      *quota.Tracker
	listenAddr   string
	caddyTLSAddr string
	adminHandler http.Handler

	mu       sync.Mutex
	listener net.Listener
	closed   bool

	certMu      sync.Mutex
	cachedCert  *tls.Certificate
	cachedMtime time.Time
}

// New creates a new SNI blind-relay proxy.
func New(store *config.Store, tracker *quota.Tracker, listenAddr, caddyTLSAddr string, adminHandler http.Handler) *Server {
	return &Server{
		store:        store,
		tracker:      tracker,
		listenAddr:   listenAddr,
		caddyTLSAddr: caddyTLSAddr,
		adminHandler: adminHandler,
	}
}

// Start begins listening for TLS connections.
func (s *Server) Start() (string, error) {
	ln, err := net.Listen("tcp", s.listenAddr)
	if err != nil {
		return "", fmt.Errorf("sniproxy listen %s: %w", s.listenAddr, err)
	}
	s.mu.Lock()
	s.listener = ln
	s.mu.Unlock()
	go s.acceptLoop(ln)
	log.Printf("[sniproxy] TLS SNI blind-relay listening on %s (default -> %s)", ln.Addr().String(), s.caddyTLSAddr)
	return ln.Addr().String(), nil
}

// Close stops accepting new connections.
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

func (s *Server) handleConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	sni, alpns, replay, err := PeekClientHello(conn)
	_ = conn.SetDeadline(time.Time{})
	if err != nil || len(replay) == 0 {
		// Fall back cleanly if client sent non-TLS or partial data
		if len(replay) > 0 {
			s.proxyRaw(conn, replay, s.caddyTLSAddr, "", true)
		}
		return
	}

	sni = strings.ToLower(strings.TrimSpace(sni))
	cfg := s.store.Snapshot()

	// Route 1: E2EE tenant blind TLS passthrough (ZERO decryption on VPS)
	if ten := matchE2EETenant(cfg, sni); ten != nil {
		if !ten.Enabled || (s.tracker != nil && s.tracker.IsExceeded(ten.ID)) {
			return
		}
		s.proxyRaw(conn, replay, fmt.Sprintf("127.0.0.1:%d", ten.E2EEHTTPSPort), ten.ID, false)
		return
	}

	// Route 2: Admin portal with real client IP preservation (skip ACME tls-alpn-01)
	adminFQDN := config.AdminHost(cfg.AdminSubdomain, cfg.BaseDomain)
	if cfg.BaseDomain != "" && sni == adminFQDN && !containsStr(alpns, "acme-tls/1") && s.adminHandler != nil {
		if cert := s.loadAdminCert(adminFQDN); cert != nil {
			s.serveAdminTLS(conn, replay, cert)
			return
		}
	}

	// Route 3: Default -> local Caddy (OneBoard, owner services, non-E2EE tenants, ACME tls-alpn-01)
	s.proxyRaw(conn, replay, s.caddyTLSAddr, "", true)
}

func matchE2EETenant(cfg config.Config, sni string) *config.Tenant {
	base := strings.ToLower(strings.TrimSpace(cfg.BaseDomain))
	if base == "" || !strings.HasSuffix(sni, "."+base) {
		return nil
	}
	label := strings.TrimSuffix(sni, "."+base)
	if strings.Contains(label, ".") || label == "" {
		return nil
	}
	var matched *config.Tenant
	bestLen := -1
	for i := range cfg.Tenants {
		t := &cfg.Tenants[i]
		if !t.E2EE || t.E2EEHTTPSPort <= 0 || t.SubdomainPrefix == "" {
			continue
		}
		pfx := strings.ToLower(t.SubdomainPrefix)
		if strings.HasPrefix(label, pfx) && len(pfx) > bestLen {
			matched = t
			bestLen = len(pfx)
		}
	}
	return matched
}

func formatProxyProtocolV1(src, dst net.Addr) []byte {
	srcTCP, ok1 := src.(*net.TCPAddr)
	dstTCP, ok2 := dst.(*net.TCPAddr)
	if !ok1 || !ok2 || srcTCP.IP == nil || dstTCP.IP == nil {
		return []byte("PROXY UNKNOWN\r\n")
	}
	if s4, d4 := srcTCP.IP.To4(), dstTCP.IP.To4(); s4 != nil && d4 != nil {
		return []byte(fmt.Sprintf("PROXY TCP4 %s %s %d %d\r\n", s4.String(), d4.String(), srcTCP.Port, dstTCP.Port))
	}
	return []byte(fmt.Sprintf("PROXY TCP6 %s %s %d %d\r\n", srcTCP.IP.String(), dstTCP.IP.String(), srcTCP.Port, dstTCP.Port))
}

func (s *Server) proxyRaw(client net.Conn, replay []byte, targetAddr, meterTenantID string, sendProxyProto bool) {
	backend, err := net.DialTimeout("tcp", targetAddr, 10*time.Second)
	if err != nil {
		return
	}
	defer backend.Close()

	if sendProxyProto {
		if _, err := backend.Write(formatProxyProtocolV1(client.RemoteAddr(), client.LocalAddr())); err != nil {
			return
		}
	}
	if len(replay) > 0 {
		if _, err := backend.Write(replay); err != nil {
			return
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(backend, client)
		if tc, ok := backend.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		s.copyMetered(client, backend, meterTenantID)
		if tc, ok := client.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

func (s *Server) copyMetered(dst io.Writer, src io.Reader, tenantID string) {
	buf := make([]byte, 32*1024)
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			if tenantID != "" && s.tracker != nil {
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

func (s *Server) loadAdminCert(fqdn string) *tls.Certificate {
	dir := filepath.Join(s.store.DataDir(), "caddy", "caddy", "certificates", "acme-v02.api.letsencrypt.org-directory", fqdn)
	crtPath := filepath.Join(dir, fqdn+".crt")
	keyPath := filepath.Join(dir, fqdn+".key")
	st, err := os.Stat(crtPath)
	if err != nil {
		return nil
	}
	s.certMu.Lock()
	defer s.certMu.Unlock()
	if s.cachedCert != nil && st.ModTime().Equal(s.cachedMtime) {
		return s.cachedCert
	}
	cert, err := tls.LoadX509KeyPair(crtPath, keyPath)
	if err != nil {
		return nil
	}
	s.cachedCert = &cert
	s.cachedMtime = st.ModTime()
	return s.cachedCert
}

func (s *Server) serveAdminTLS(conn net.Conn, replay []byte, cert *tls.Certificate) {
	remoteIP, _, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		remoteIP = conn.RemoteAddr().String()
	}
	rc := &replayConn{Conn: conn, buf: replay}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{*cert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"},
	}
	tlsConn := tls.Server(rc, tlsCfg)
	defer tlsConn.Close()

	ln := &singleConnListener{conn: tlsConn, ch: make(chan struct{})}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.Header.Set("X-Forwarded-For", remoteIP)
			r.Header.Set("X-Forwarded-Proto", "https")
			r.Header.Set("X-Forwarded-Host", r.Host)
			s.adminHandler.ServeHTTP(w, r)
		}),
		ReadHeaderTimeout: 10 * time.Second,
	}
	_ = srv.Serve(ln)
}

type replayConn struct {
	net.Conn
	buf []byte
}

func (r *replayConn) Read(p []byte) (int, error) {
	if len(r.buf) > 0 {
		n := copy(p, r.buf)
		r.buf = r.buf[n:]
		return n, nil
	}
	return r.Conn.Read(p)
}

type singleConnListener struct {
	conn net.Conn
	once sync.Once
	ch   chan struct{}
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	accepted := false
	l.once.Do(func() { accepted = true })
	if accepted {
		return l.conn, nil
	}
	<-l.ch
	return nil, io.EOF
}

func (l *singleConnListener) Close() error {
	select {
	case <-l.ch:
	default:
		close(l.ch)
	}
	return nil
}

func (l *singleConnListener) Addr() net.Addr {
	return l.conn.LocalAddr()
}

func containsStr(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

// PeekClientHello reads a TLS ClientHello record from conn and extracts SNI & ALPN
// without decrypting anything, returning all consumed bytes in replay.
func PeekClientHello(conn net.Conn) (sni string, alpns []string, replay []byte, err error) {
	hdr := make([]byte, 5)
	if _, err = io.ReadFull(conn, hdr); err != nil {
		return "", nil, nil, err
	}
	if hdr[0] != 0x16 { // Handshake record
		return "", nil, hdr, errors.New("not a TLS handshake record")
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen <= 0 || recLen > 16384+2048 {
		return "", nil, hdr, errors.New("invalid TLS record length")
	}
	body := make([]byte, recLen)
	if _, err = io.ReadFull(conn, body); err != nil {
		return "", nil, append(hdr, body...), err
	}
	replay = make([]byte, 0, len(hdr)+len(body))
	replay = append(replay, hdr...)
	replay = append(replay, body...)

	sni, alpns = parseClientHello(body)
	return sni, alpns, replay, nil
}

func parseClientHello(data []byte) (string, []string) {
	if len(data) < 42 || data[0] != 0x01 { // ClientHello
		return "", nil
	}
	off := 4 + 2 + 32 // handshake hdr (4) + version (2) + random (32)
	if off >= len(data) {
		return "", nil
	}
	// Session ID
	sidLen := int(data[off])
	off += 1 + sidLen
	if off+2 > len(data) {
		return "", nil
	}
	// Cipher suites
	csLen := int(binary.BigEndian.Uint16(data[off : off+2]))
	off += 2 + csLen
	if off+1 > len(data) {
		return "", nil
	}
	// Compression methods
	compLen := int(data[off])
	off += 1 + compLen
	if off+2 > len(data) {
		return "", nil
	}
	// Extensions
	extTotalLen := int(binary.BigEndian.Uint16(data[off : off+2]))
	off += 2
	end := off + extTotalLen
	if end > len(data) {
		end = len(data)
	}
	var sni string
	var alpns []string
	for off+4 <= end {
		extType := binary.BigEndian.Uint16(data[off : off+2])
		extLen := int(binary.BigEndian.Uint16(data[off+2 : off+4]))
		off += 4
		if off+extLen > end {
			break
		}
		extData := data[off : off+extLen]
		off += extLen

		switch extType {
		case 0x0000: // server_name
			if len(extData) >= 5 && extData[2] == 0x00 {
				nameLen := int(binary.BigEndian.Uint16(extData[3:5]))
				if 5+nameLen <= len(extData) {
					sni = string(extData[5 : 5+nameLen])
				}
			}
		case 0x0010: // ALPN
			if len(extData) >= 2 {
				listLen := int(binary.BigEndian.Uint16(extData[0:2]))
				p := 2
				limit := 2 + listLen
				if limit > len(extData) {
					limit = len(extData)
				}
				for p < limit {
					l := int(extData[p])
					p++
					if p+l > limit {
						break
					}
					alpns = append(alpns, string(extData[p:p+l]))
					p += l
				}
			}
		}
	}
	return sni, alpns
}
