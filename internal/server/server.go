package server

import (
	"bufio"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"nasgate/internal/auth"
	"nasgate/internal/blindtcp"
	"nasgate/internal/caddy"
	"nasgate/internal/config"
	"nasgate/internal/quota"
	"nasgate/internal/sshtunnel"
	"nasgate/internal/tcpguard"
)

//go:embed web/*
var webFS embed.FS

type clientHeartbeat struct {
	lastSeen time.Time
	ip       string
	version  int64
}

// App serves the multi-tenant NasGate admin portal, unified auth, frps HTTP plugin,
// metering reverse proxy, and client sync API.
type App struct {
	store     *config.Store
	tracker   *quota.Tracker
	caddyMgr  *caddy.Manager
	tcpGuard  *tcpguard.Manager
	blindTCP  *blindtcp.Manager
	localE2EE bool
	limiter   *auth.RateLimiter

	mu         sync.RWMutex
	heartbeats map[string]clientHeartbeat
}

// New constructs the HTTP server application.
func New(store *config.Store, tracker *quota.Tracker, caddyMgr *caddy.Manager, tcpGuard *tcpguard.Manager, blindTCP *blindtcp.Manager) *App {
	return &App{
		store:      store,
		tracker:    tracker,
		caddyMgr:   caddyMgr,
		tcpGuard:   tcpGuard,
		blindTCP:   blindTCP,
		limiter:    auth.NewRateLimiter(10, 5*time.Minute, 15*time.Minute),
		heartbeats: make(map[string]clientHeartbeat),
	}
}

// SetLocalE2EEMode marks this portal instance as running inside an E2EE tenant's NAS.
func (a *App) SetLocalE2EEMode(enabled bool) {
	a.localE2EE = enabled
}

// Handler returns the control-plane http.Handler (bound to 127.0.0.1:18090).
func (a *App) Handler() http.Handler {
	mux := http.NewServeMux()

	// Loopback callbacks for Caddy & frps
	mux.HandleFunc("/_nasgate/auth", a.handleForwardAuth)
	mux.HandleFunc("/_nasgate/frp-plugin", a.handleFRPPlugin)

	// Public login/logout & health
	mux.HandleFunc("/login", a.handleLoginPage)
	mux.HandleFunc("/api/auth/login", a.handleLogin)
	mux.HandleFunc("/api/auth/logout", a.handleLogout)
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "version": a.store.Snapshot().Version})
	})

	// Tenant client sync API (Bearer per-tenant TUNNEL_TOKEN)
	mux.HandleFunc("/api/client/config", a.handleClientConfig)

	// Tenant-scoped authenticated APIs
	mux.HandleFunc("/api/state", a.requireTenant(a.handleGetState))
	mux.HandleFunc("/api/web-services", a.requireTenant(a.handleWebServices))
	mux.HandleFunc("/api/web-services/", a.requireTenant(a.handleWebServiceByID))
	mux.HandleFunc("/api/tcp-services", a.requireTenant(a.handleTCPServices))
	mux.HandleFunc("/api/tcp-services/", a.requireTenant(a.handleTCPServiceByID))
	mux.HandleFunc("/api/allowlist", a.requireTenant(a.handleAllowlist))
	mux.HandleFunc("/api/allowlist/me", a.requireTenant(a.handleAllowMe))
	mux.HandleFunc("/api/allowlist/", a.requireTenant(a.handleAllowlistByIP))
	mux.HandleFunc("/api/ssh/key", a.requireTenant(a.handleDownloadSSHKey))
	mux.HandleFunc("/api/ssh/regen-key", a.requireTenant(a.handleRegenSSHKey))
	mux.HandleFunc("/api/ssh/password", a.requireTenant(a.handleSetSSHPassword))
	mux.HandleFunc("/api/security/password", a.requireTenant(a.handleChangePassword))
	mux.HandleFunc("/api/security/totp/setup", a.requireTenant(a.handleTOTPSetup))
	mux.HandleFunc("/api/security/totp/enable", a.requireTenant(a.handleTOTPEnable))
	mux.HandleFunc("/api/security/totp/disable", a.requireTenant(a.handleTOTPDisable))
	mux.HandleFunc("/api/security/revoke-sessions", a.requireTenant(a.handleRevokeSessions))

	// Super-admin-only multi-tenant management APIs
	mux.HandleFunc("/api/admin/tenants", a.requireSuperAdmin(a.handleAdminTenants))
	mux.HandleFunc("/api/admin/tenants/", a.requireSuperAdmin(a.handleAdminTenantByID))

	// Static files and main portal
	subFS, _ := fs.Sub(webFS, "web")
	fileServer := http.FileServer(http.FS(subFS))
	mux.Handle("/static/", http.StripPrefix("/static/", fileServer))
	mux.HandleFunc("/", a.handleIndex)

	return mux
}

// MeteringProxyHandler forwards HTTP requests from Caddy (127.0.0.1:18091) to frps vhostHTTPPort,
// enforcing tenant enabled/quota checks and counting outbound response bytes.
func (a *App) MeteringProxyHandler(frpHTTPPort int) http.Handler {
	targetURL := &url.URL{
		Scheme: "http",
		Host:   fmt.Sprintf("127.0.0.1:%d", frpHTTPPort),
	}
	rp := httputil.NewSingleHostReverseProxy(targetURL)
	rp.FlushInterval = -1
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tenantID := strings.TrimSpace(r.Header.Get("X-NasGate-Tenant"))
		if tenantID == "" {
			tenantID = config.OwnerTenantID
		}
		cfg := a.store.Snapshot()
		ten, _ := cfg.FindTenantByID(tenantID)
		if ten == nil || !ten.Enabled || (a.tracker != nil && a.tracker.IsExceeded(tenantID)) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`<!doctype html><html lang="zh-CN"><meta charset="utf-8"><title>访问已暂停</title><body style="font-family:sans-serif;background:#0f1419;color:#e6edf3;display:grid;place-items:center;min-height:100vh;margin:0"><div style="max-width:420px;padding:28px;border:1px solid #2a3744;border-radius:12px;background:#182028"><h2>服务暂不可用</h2><p style="color:#8b9bb0">该用户已停用或本月流量配额已用尽，次月 1 号将自动恢复。</p></div></body></html>`))
			return
		}
		mw := &meteringWriter{ResponseWriter: w, tracker: a.tracker, tenantID: tenantID}
		rp.ServeHTTP(mw, r)
	})
}

type meteringWriter struct {
	http.ResponseWriter
	tracker  *quota.Tracker
	tenantID string
}

func (mw *meteringWriter) Write(p []byte) (int, error) {
	n, err := mw.ResponseWriter.Write(p)
	if n > 0 && mw.tracker != nil {
		mw.tracker.Add(mw.tenantID, int64(n))
	}
	return n, err
}

func (mw *meteringWriter) Flush() {
	if f, ok := mw.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

type meteringConn struct {
	net.Conn
	tracker  *quota.Tracker
	tenantID string
}

func (mc *meteringConn) Write(p []byte) (int, error) {
	n, err := mc.Conn.Write(p)
	if n > 0 && mc.tracker != nil {
		mc.tracker.Add(mc.tenantID, int64(n))
		if mc.tracker.IsExceeded(mc.tenantID) {
			return n, fmt.Errorf("monthly traffic quota exceeded")
		}
	}
	return n, err
}

func (mw *meteringWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := mw.ResponseWriter.(http.Hijacker); ok {
		conn, rw, err := h.Hijack()
		if err != nil {
			return nil, nil, err
		}
		mc := &meteringConn{Conn: conn, tracker: mw.tracker, tenantID: mw.tenantID}
		return mc, bufio.NewReadWriter(rw.Reader, bufio.NewWriter(mc)), nil
	}
	return nil, nil, fmt.Errorf("hijacker not supported")
}

// handleFRPPlugin enforces per-tenant auth and domain/port ownership for frps.
func (a *App) handleFRPPlugin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"reject": true, "reject_reason": "method not allowed"})
		return
	}
	op := r.URL.Query().Get("op")
	var payload struct {
		Content struct {
			User struct {
				User  string            `json:"user"`
				Metas map[string]string `json:"metas"`
			} `json:"user"`
			// Login fields (top-level user/metas in frps Login op)
			LoginUser  string            `json:"user_name"`
			Metas      map[string]string `json:"metas"`
			ProxyName  string            `json:"proxy_name"`
			ProxyType  string            `json:"proxy_type"`
			CustomDom  []string          `json:"custom_domains"`
			RemotePort int               `json:"remote_port"`
		} `json:"content"`
	}
	var raw map[string]any
	if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"reject": true, "reject_reason": "invalid json"})
		return
	}
	rawBytes, _ := json.Marshal(raw)
	_ = json.Unmarshal(rawBytes, &payload)

	// Extract user & tenant_token supporting both Login and NewProxy shapes in frp v0.61+
	contentMap, _ := raw["content"].(map[string]any)
	var tenantID, tenantToken string
	if op == "Login" {
		if u, ok := contentMap["user"].(string); ok {
			tenantID = u
		}
		if metas, ok := contentMap["metas"].(map[string]any); ok {
			if tok, ok := metas["tenant_token"].(string); ok {
				tenantToken = tok
			}
		}
	} else {
		tenantID = payload.Content.User.User
		if payload.Content.User.Metas != nil {
			tenantToken = payload.Content.User.Metas["tenant_token"]
		}
	}

	cfg := a.store.Snapshot()
	ten, _ := cfg.FindTenantByToken(tenantToken)
	if ten == nil || ten.ID != tenantID || !ten.Enabled {
		writeJSON(w, http.StatusOK, map[string]any{"reject": true, "reject_reason": "invalid tenant credentials or tenant disabled"})
		return
	}
	if a.tracker != nil && a.tracker.IsExceeded(ten.ID) {
		writeJSON(w, http.StatusOK, map[string]any{"reject": true, "reject_reason": "monthly traffic quota exceeded"})
		return
	}

	if op == "NewProxy" {
		if ten.E2EE {
			if payload.Content.ProxyType != "tcp" ||
				(payload.Content.RemotePort != ten.E2EEHTTPSPort && payload.Content.RemotePort != ten.E2EESSHLocalPort) {
				writeJSON(w, http.StatusOK, map[string]any{"reject": true, "reject_reason": fmt.Sprintf("E2EE tenant %q may only register its assigned blind HTTPS/SSH ports", ten.ID)})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"reject": false, "unchange": true})
			return
		}
		switch payload.Content.ProxyType {
		case "http":
			if len(payload.Content.CustomDom) == 0 {
				writeJSON(w, http.StatusOK, map[string]any{"reject": true, "reject_reason": "missing custom_domains"})
				return
			}
			allowed := make(map[string]bool)
			for _, svc := range ten.WebServices {
				if svc.Enabled {
					fqdn := strings.ToLower(config.TenantFullSubdomain(*ten, svc) + "." + cfg.BaseDomain)
					allowed[fqdn] = true
				}
			}
			for _, dom := range payload.Content.CustomDom {
				if !allowed[strings.ToLower(dom)] {
					writeJSON(w, http.StatusOK, map[string]any{"reject": true, "reject_reason": fmt.Sprintf("domain %q not authorized for tenant %q", dom, ten.ID)})
					return
				}
			}
		case "tcp":
			okPort := false
			for _, svc := range ten.TCPServices {
				if svc.Enabled && svc.VPSLocalPort == payload.Content.RemotePort {
					okPort = true
					break
				}
			}
			if !okPort {
				writeJSON(w, http.StatusOK, map[string]any{"reject": true, "reject_reason": fmt.Sprintf("remote_port %d not authorized for tenant %q", payload.Content.RemotePort, ten.ID)})
				return
			}
		default:
			writeJSON(w, http.StatusOK, map[string]any{"reject": true, "reject_reason": "unsupported proxy type"})
			return
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{"reject": false, "unchange": true})
}

func (a *App) handleForwardAuth(w http.ResponseWriter, r *http.Request) {
	c := a.store.Snapshot()
	lookup := func(tenantID string) (string, int64, bool, bool) {
		cfg := a.store.Snapshot()
		t, _ := cfg.FindTenantByID(tenantID)
		if t == nil || !t.Enabled {
			return cfg.CookieSecret, 0, false, false
		}
		exceeded := a.tracker != nil && a.tracker.IsExceeded(t.ID)
		return cfg.CookieSecret, t.SessionGen, true, exceeded
	}
	auth.ForwardAuthHandler(lookup, c.AdminSubdomain, c.BaseDomain)(w, r)
}

func (a *App) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := a.checkSession(r); ok {
		c := a.store.Snapshot()
		rd := auth.SafeRedirect(r.URL.Query().Get("rd"), c.BaseDomain, "/")
		http.Redirect(w, r, rd, http.StatusFound)
		return
	}
	b, err := webFS.ReadFile("web/login.html")
	if err != nil {
		http.Error(w, "missing login page", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(b)
}

func (a *App) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if _, _, ok := a.checkSession(r); !ok {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	b, err := webFS.ReadFile("web/index.html")
	if err != nil {
		http.Error(w, "missing index page", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(b)
}

func (a *App) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	ip := clientIP(r)
	if a.limiter.IsBlocked(ip, time.Now()) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "登录失败次数过多，请 15 分钟后再试"})
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		TOTP     string `json:"totp"`
		Redirect string `json:"redirect"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请求格式无效"})
		return
	}
	c := a.store.Snapshot()
	t, _ := c.FindTenantByUsername(req.Username)
	if t == nil || !t.Enabled || bcrypt.CompareHashAndPassword([]byte(t.PasswordHash), []byte(req.Password)) != nil {
		a.limiter.RecordFailure(ip, time.Now())
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "用户名或密码错误"})
		return
	}
	if t.TOTPEnabled {
		if !config.VerifyTOTP(t.TOTPSecret, req.TOTP, time.Now()) {
			a.limiter.RecordFailure(ip, time.Now())
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "两步验证码错误"})
			return
		}
	}
	a.limiter.RecordSuccess(ip)
	tok := auth.SignSession(c.CookieSecret, t.ID, t.Username, t.Role, t.SessionGen, time.Now())
	auth.SetSessionCookie(w, tok, c.BaseDomain, isHTTPS(r))
	rd := auth.SafeRedirect(req.Redirect, c.BaseDomain, "/")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "redirect": rd})
}

func (a *App) handleLogout(w http.ResponseWriter, r *http.Request) {
	c := a.store.Snapshot()
	auth.ClearSessionCookie(w, c.BaseDomain, isHTTPS(r))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *App) handleClientConfig(w http.ResponseWriter, r *http.Request) {
	c := a.store.Snapshot()
	got := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	t, _ := c.FindTenantByToken(got)
	if t == nil || !t.Enabled {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid tunnel token or tenant disabled"})
		return
	}
	a.mu.Lock()
	a.heartbeats[t.ID] = clientHeartbeat{
		lastSeen: time.Now(),
		ip:       clientIP(r),
		version:  c.Version,
	}
	a.mu.Unlock()

	used := int64(0)
	exceeded := false
	if a.tracker != nil {
		used = a.tracker.UsedBytes(t.ID)
		exceeded = a.tracker.IsExceeded(t.ID)
	}

	etag := fmt.Sprintf("\"v%d-%s-%v\"", c.Version, t.ID, exceeded)
	w.Header().Set("ETag", etag)
	if strings.TrimSpace(r.Header.Get("If-None-Match")) == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}

	writeJSON(w, http.StatusOK, config.ClientConfig{
		Version:           c.Version,
		TenantID:          t.ID,
		FRPServerAddr:     c.FRPPublicAddr,
		FRPServerPort:     c.FRPBindPort,
		FRPAuthToken:      c.FRPAuthToken,
		BaseDomain:        c.BaseDomain,
		SubdomainPrefix:   t.SubdomainPrefix,
		E2EE:              t.E2EE,
		E2EEHTTPSPort:     t.E2EEHTTPSPort,
		E2EESSHLocalPort:  t.E2EESSHLocalPort,
		E2EESSHPublicPort: t.E2EESSHPublicPort,
		QuotaExceeded:     exceeded,
		QuotaGiB:          t.QuotaGiB,
		UsedBytes:         used,
		WebServices:       t.WebServices,
		TCPServices:       t.TCPServices,
	})
}

func (a *App) handleGetState(w http.ResponseWriter, r *http.Request, ten config.Tenant) {
	c := a.store.Snapshot()
	a.mu.RLock()
	hb := a.heartbeats[ten.ID]
	a.mu.RUnlock()
	online := !hb.lastSeen.IsZero() && time.Since(hb.lastSeen) < 45*time.Second
	seenStr := ""
	if !hb.lastSeen.IsZero() {
		seenStr = hb.lastSeen.Format(time.RFC3339)
	}
	used := ten.UsedBytes
	exceeded := false
	if a.tracker != nil {
		used = a.tracker.UsedBytes(ten.ID)
		exceeded = a.tracker.IsExceeded(ten.ID)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"version":          c.Version,
		"base_domain":      c.BaseDomain,
		"admin_subdomain":  c.AdminSubdomain,
		"frp_public_addr":  c.FRPPublicAddr,
		"frp_bind_port":    c.FRPBindPort,
		"ssh_tunnel_port":  c.SSHTunnelPort,
		"tenant_id":        ten.ID,
		"role":             ten.Role,
		"local_e2ee":       a.localE2EE,
		"subdomain_prefix": ten.SubdomainPrefix,
		"tunnel_token":     ten.TunnelToken,
		"ssh_tunnel_user":  ten.SSHTunnelUser,
		"ssh_has_key":      ten.SSHTunnelPublicKey != "",
		"ssh_has_pass":     ten.SSHTunnelPassHash != "",
		"totp_enabled":     ten.TOTPEnabled,
		"admin_user":       ten.Username,
		"quota_gib":        ten.QuotaGiB,
		"used_bytes":       used,
		"quota_exceeded":   exceeded,
		"your_ip":          clientIP(r),
		"client_status": map[string]any{
			"online":    online,
			"last_seen": seenStr,
			"ip":        hb.ip,
			"version":   hb.version,
		},
		"web_services": ten.WebServices,
		"tcp_services": ten.TCPServices,
		"ip_allowlist": ten.IPAllowlist,
	})
}

func (a *App) handleWebServices(w http.ResponseWriter, r *http.Request, ten config.Tenant) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var ws config.WebService
	if err := json.NewDecoder(r.Body).Decode(&ws); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请求格式无效"})
		return
	}
	ws.Subdomain = strings.ToLower(strings.TrimSpace(ws.Subdomain))
	if ws.ID == "" {
		ws.ID = ws.Subdomain
	}
	if ws.TargetScheme == "" {
		ws.TargetScheme = "http"
	}
	updated, err := a.store.Update(func(c *config.Config) error {
		t, _ := c.FindTenantByID(ten.ID)
		if t == nil {
			return fmt.Errorf("tenant not found")
		}
		if err := config.ValidateWebService(*c, *t, ws, ""); err != nil {
			return err
		}
		for _, existing := range t.WebServices {
			if existing.ID == ws.ID {
				return fmt.Errorf("服务 ID %q 已存在", ws.ID)
			}
		}
		t.WebServices = append(t.WebServices, ws)
		return nil
	})
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	a.reloadCaddyAsync()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "version": updated.Version, "service": ws})
}

func (a *App) handleWebServiceByID(w http.ResponseWriter, r *http.Request, ten config.Tenant) {
	id := strings.TrimPrefix(r.URL.Path, "/api/web-services/")
	if id == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing id"})
		return
	}
	switch r.Method {
	case http.MethodPut:
		var ws config.WebService
		if err := json.NewDecoder(r.Body).Decode(&ws); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请求格式无效"})
			return
		}
		ws.ID = id
		ws.Subdomain = strings.ToLower(strings.TrimSpace(ws.Subdomain))
		if ws.TargetScheme == "" {
			ws.TargetScheme = "http"
		}
		updated, err := a.store.Update(func(c *config.Config) error {
			t, _ := c.FindTenantByID(ten.ID)
			if t == nil {
				return fmt.Errorf("tenant not found")
			}
			if err := config.ValidateWebService(*c, *t, ws, id); err != nil {
				return err
			}
			found := false
			for i, existing := range t.WebServices {
				if existing.ID == id {
					t.WebServices[i] = ws
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("服务 %q 不存在", id)
			}
			return nil
		})
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		a.reloadCaddyAsync()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "version": updated.Version, "service": ws})
	case http.MethodDelete:
		updated, err := a.store.Update(func(c *config.Config) error {
			t, _ := c.FindTenantByID(ten.ID)
			if t == nil {
				return fmt.Errorf("tenant not found")
			}
			out := make([]config.WebService, 0, len(t.WebServices))
			found := false
			for _, existing := range t.WebServices {
				if existing.ID == id {
					found = true
					continue
				}
				out = append(out, existing)
			}
			if !found {
				return fmt.Errorf("服务 %q 不存在", id)
			}
			t.WebServices = out
			return nil
		})
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
			return
		}
		a.reloadCaddyAsync()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "version": updated.Version})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (a *App) handleTCPServices(w http.ResponseWriter, r *http.Request, ten config.Tenant) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var ts config.TCPService
	if err := json.NewDecoder(r.Body).Decode(&ts); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请求格式无效"})
		return
	}
	if ts.ID == "" {
		ts.ID = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(ts.Name), " ", "-"))
	}
	updated, err := a.store.Update(func(c *config.Config) error {
		t, _ := c.FindTenantByID(ten.ID)
		if t == nil {
			return fmt.Errorf("tenant not found")
		}
		if err := config.ValidateTCPService(*c, ten.ID, ts, ""); err != nil {
			return err
		}
		for _, existing := range t.TCPServices {
			if existing.ID == ts.ID {
				return fmt.Errorf("TCP 服务 ID %q 已存在", ts.ID)
			}
		}
		t.TCPServices = append(t.TCPServices, ts)
		return nil
	})
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if a.tcpGuard != nil {
		a.tcpGuard.Reconcile()
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "version": updated.Version, "service": ts})
}

func (a *App) handleTCPServiceByID(w http.ResponseWriter, r *http.Request, ten config.Tenant) {
	id := strings.TrimPrefix(r.URL.Path, "/api/tcp-services/")
	switch r.Method {
	case http.MethodPut:
		var ts config.TCPService
		if err := json.NewDecoder(r.Body).Decode(&ts); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请求格式无效"})
			return
		}
		ts.ID = id
		updated, err := a.store.Update(func(c *config.Config) error {
			t, _ := c.FindTenantByID(ten.ID)
			if t == nil {
				return fmt.Errorf("tenant not found")
			}
			if err := config.ValidateTCPService(*c, ten.ID, ts, id); err != nil {
				return err
			}
			found := false
			for i, existing := range t.TCPServices {
				if existing.ID == id {
					t.TCPServices[i] = ts
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("TCP 服务 %q 不存在", id)
			}
			return nil
		})
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if a.tcpGuard != nil {
			a.tcpGuard.Reconcile()
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "version": updated.Version, "service": ts})
	case http.MethodDelete:
		updated, err := a.store.Update(func(c *config.Config) error {
			t, _ := c.FindTenantByID(ten.ID)
			if t == nil {
				return fmt.Errorf("tenant not found")
			}
			out := make([]config.TCPService, 0, len(t.TCPServices))
			found := false
			for _, existing := range t.TCPServices {
				if existing.ID == id {
					found = true
					continue
				}
				out = append(out, existing)
			}
			if !found {
				return fmt.Errorf("TCP 服务 %q 不存在", id)
			}
			t.TCPServices = out
			return nil
		})
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
			return
		}
		if a.tcpGuard != nil {
			a.tcpGuard.Reconcile()
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "version": updated.Version})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (a *App) handleAllowlist(w http.ResponseWriter, r *http.Request, ten config.Tenant) {
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, ten.IPAllowlist)
		return
	}
	writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
}

func (a *App) handleAllowMe(w http.ResponseWriter, r *http.Request, ten config.Tenant) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		Hours int    `json:"hours"`
		Note  string `json:"note"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	if req.Hours <= 0 || req.Hours > 168 {
		req.Hours = 12
	}
	ip := clientIP(r)
	exp := time.Now().Add(time.Duration(req.Hours) * time.Hour).Format(time.RFC3339)
	note := strings.TrimSpace(req.Note)
	if note == "" {
		note = "网页一键放行"
	}
	var list []config.IPAllowEntry
	_, err := a.store.Update(func(c *config.Config) error {
		t, _ := c.FindTenantByID(ten.ID)
		if t == nil {
			return fmt.Errorf("tenant not found")
		}
		kept := make([]config.IPAllowEntry, 0, len(t.IPAllowlist)+1)
		for _, e := range t.IPAllowlist {
			if e.IP != ip {
				kept = append(kept, e)
			}
		}
		kept = append(kept, config.IPAllowEntry{IP: ip, Note: note, ExpiresAt: exp})
		t.IPAllowlist = kept
		list = kept
		return nil
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ip": ip, "expires_at": exp, "ip_allowlist": list})
}

func (a *App) handleAllowlistByIP(w http.ResponseWriter, r *http.Request, ten config.Tenant) {
	if r.Method != http.MethodDelete {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	targetIP := strings.TrimPrefix(r.URL.Path, "/api/allowlist/")
	var list []config.IPAllowEntry
	_, err := a.store.Update(func(c *config.Config) error {
		t, _ := c.FindTenantByID(ten.ID)
		if t == nil {
			return fmt.Errorf("tenant not found")
		}
		kept := make([]config.IPAllowEntry, 0, len(t.IPAllowlist))
		for _, e := range t.IPAllowlist {
			if e.IP != targetIP {
				kept = append(kept, e)
			}
		}
		t.IPAllowlist = kept
		list = kept
		return nil
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ip_allowlist": list})
}

func (a *App) handleDownloadSSHKey(w http.ResponseWriter, r *http.Request, ten config.Tenant) {
	privPath := config.TenantSSHKeyPath(a.store.DataDir(), ten.ID)
	b, err := os.ReadFile(privPath)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "私钥文件不存在，请先点击重置私钥"})
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="nasgate_%s_ed25519.pem"`, ten.ID))
	_, _ = w.Write(b)
}

func (a *App) handleRegenSSHKey(w http.ResponseWriter, r *http.Request, ten config.Tenant) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	pub, err := sshtunnel.EnsureTenantKeypair(a.store.DataDir(), ten.ID, true)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	_, err = a.store.Update(func(c *config.Config) error {
		t, _ := c.FindTenantByID(ten.ID)
		if t != nil {
			t.SSHTunnelPublicKey = pub
		}
		return nil
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *App) handleSetSSHPassword(w http.ResponseWriter, r *http.Request, ten config.Tenant) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请求格式无效"})
		return
	}
	var hashStr string
	if strings.TrimSpace(req.Password) != "" {
		if len(req.Password) < 8 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "SSH 密码至少 8 位"})
			return
		}
		h, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		hashStr = string(h)
	}
	_, err := a.store.Update(func(c *config.Config) error {
		t, _ := c.FindTenantByID(ten.ID)
		if t != nil {
			t.SSHTunnelPassHash = hashStr
		}
		return nil
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ssh_has_pass": hashStr != ""})
}

func (a *App) handleChangePassword(w http.ResponseWriter, r *http.Request, ten config.Tenant) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		NewPassword string `json:"new_password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.NewPassword) < 8 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "新密码至少 8 位"})
		return
	}
	h, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	var newGen int64
	updated, err := a.store.Update(func(c *config.Config) error {
		t, _ := c.FindTenantByID(ten.ID)
		if t != nil {
			t.PasswordHash = string(h)
			t.SessionGen++
			newGen = t.SessionGen
		}
		return nil
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	tok := auth.SignSession(updated.CookieSecret, ten.ID, ten.Username, ten.Role, newGen, time.Now())
	auth.SetSessionCookie(w, tok, updated.BaseDomain, isHTTPS(r))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *App) handleTOTPSetup(w http.ResponseWriter, r *http.Request, ten config.Tenant) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	secret := config.GenerateTOTPSecret()
	_, err := a.store.Update(func(c *config.Config) error {
		t, _ := c.FindTenantByID(ten.ID)
		if t != nil {
			t.TOTPSecret = secret
			t.TOTPEnabled = false
		}
		return nil
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	uri := config.OTPAuthURL("NasGate", ten.Username, secret)
	writeJSON(w, http.StatusOK, map[string]any{"secret": secret, "otpauth_url": uri})
}

func (a *App) handleTOTPEnable(w http.ResponseWriter, r *http.Request, ten config.Tenant) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	if ten.TOTPSecret == "" || !config.VerifyTOTP(ten.TOTPSecret, req.Code, time.Now()) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "验证码不正确，请核对手机时间与密钥"})
		return
	}
	_, err := a.store.Update(func(cfg *config.Config) error {
		t, _ := cfg.FindTenantByID(ten.ID)
		if t != nil {
			t.TOTPEnabled = true
		}
		return nil
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *App) handleTOTPDisable(w http.ResponseWriter, r *http.Request, ten config.Tenant) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	_, err := a.store.Update(func(cfg *config.Config) error {
		t, _ := cfg.FindTenantByID(ten.ID)
		if t != nil {
			t.TOTPEnabled = false
			t.TOTPSecret = ""
		}
		return nil
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *App) handleRevokeSessions(w http.ResponseWriter, r *http.Request, ten config.Tenant) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	updated, err := a.store.Update(func(cfg *config.Config) error {
		t, _ := cfg.FindTenantByID(ten.ID)
		if t != nil {
			t.SessionGen++
		}
		return nil
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	auth.ClearSessionCookie(w, updated.BaseDomain, isHTTPS(r))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// --- Super Admin Multi-Tenant Management ---

func (a *App) handleAdminTenants(w http.ResponseWriter, r *http.Request, _ config.Tenant) {
	switch r.Method {
	case http.MethodGet:
		c := a.store.Snapshot()
		a.mu.RLock()
		items := make([]map[string]any, 0, len(c.Tenants))
		for _, t := range c.Tenants {
			hb := a.heartbeats[t.ID]
			online := !hb.lastSeen.IsZero() && time.Since(hb.lastSeen) < 45*time.Second
			used := t.UsedBytes
			exceeded := false
			if a.tracker != nil {
				used = a.tracker.UsedBytes(t.ID)
				exceeded = a.tracker.IsExceeded(t.ID)
			}
			items = append(items, map[string]any{
				"id":                   t.ID,
				"role":                 t.Role,
				"username":             t.Username,
				"subdomain_prefix":     t.SubdomainPrefix,
				"ssh_tunnel_user":      t.SSHTunnelUser,
				"tunnel_token":         t.TunnelToken,
				"e2ee":                 t.E2EE,
				"e2ee_ssh_public_port": t.E2EESSHPublicPort,
				"e2ee_admin_url":       fmt.Sprintf("https://%sadmin.%s", t.SubdomainPrefix, c.BaseDomain),
				"quota_gib":            t.QuotaGiB,
				"used_bytes":           used,
				"quota_month":          t.QuotaMonth,
				"quota_exceeded":       exceeded,
				"enabled":              t.Enabled,
				"web_count":            len(t.WebServices),
				"tcp_count":            len(t.TCPServices),
				"online":               online,
			})
		}
		a.mu.RUnlock()
		writeJSON(w, http.StatusOK, map[string]any{"tenants": items})
	case http.MethodPost:
		var req struct {
			ID              string  `json:"id"`
			Username        string  `json:"username"`
			Password        string  `json:"password"`
			SubdomainPrefix string  `json:"subdomain_prefix"`
			QuotaGiB        float64 `json:"quota_gib"`
			E2EE            bool    `json:"e2ee"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请求格式无效"})
			return
		}
		req.ID = strings.ToLower(strings.TrimSpace(req.ID))
		if err := config.ValidateTenantID(req.ID); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		req.Username = strings.TrimSpace(req.Username)
		if req.Username == "" {
			req.Username = req.ID
		}
		if len(req.Password) < 8 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "初始密码至少 8 位"})
			return
		}
		if req.QuotaGiB < 0 {
			req.QuotaGiB = 30
		}
		prefix := strings.ToLower(strings.TrimSpace(req.SubdomainPrefix))
		if prefix == "" {
			prefix = req.ID + "-"
		}
		if !strings.HasSuffix(prefix, "-") {
			prefix += "-"
		}

		hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		pubKey, err := sshtunnel.EnsureTenantKeypair(a.store.DataDir(), req.ID, true)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		newTenant := config.Tenant{
			ID:                 req.ID,
			Role:               config.RoleUser,
			Username:           req.Username,
			PasswordHash:       string(hash),
			SessionGen:         1,
			SubdomainPrefix:    prefix,
			TunnelToken:        config.RandomHex(24),
			SSHTunnelUser:      req.ID,
			SSHTunnelPublicKey: pubKey,
			QuotaGiB:           req.QuotaGiB,
			QuotaMonth:         config.CurrentMonth(),
			Enabled:            true,
			E2EE:               req.E2EE,
			WebServices:        []config.WebService{},
			TCPServices:        []config.TCPService{},
			IPAllowlist:        []config.IPAllowEntry{},
		}
		updated, err := a.store.Update(func(c *config.Config) error {
			if t, _ := c.FindTenantByID(newTenant.ID); t != nil {
				return fmt.Errorf("用户 ID %q 已存在", newTenant.ID)
			}
			if t, _ := c.FindTenantByUsername(newTenant.Username); t != nil {
				return fmt.Errorf("登录用户名 %q 已被占用", newTenant.Username)
			}
			if t, _ := c.FindTenantBySSHUser(newTenant.SSHTunnelUser); t != nil {
				return fmt.Errorf("SSH 用户名 %q 已被占用", newTenant.SSHTunnelUser)
			}
			if newTenant.E2EE {
				hp, sp, pp, err := config.AllocateE2EEPorts(*c)
				if err != nil {
					return err
				}
				newTenant.E2EEHTTPSPort = hp
				newTenant.E2EESSHLocalPort = sp
				newTenant.E2EESSHPublicPort = pp
			}
			c.Tenants = append(c.Tenants, newTenant)
			return nil
		})
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if a.blindTCP != nil {
			a.blindTCP.Reconcile()
		}
		serverURL := "https://" + config.AdminHost(updated.AdminSubdomain, updated.BaseDomain)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":                   true,
			"id":                   newTenant.ID,
			"username":             newTenant.Username,
			"server_url":           serverURL,
			"tunnel_token":         newTenant.TunnelToken,
			"quota_gib":            newTenant.QuotaGiB,
			"prefix":               newTenant.SubdomainPrefix,
			"e2ee":                 newTenant.E2EE,
			"e2ee_ssh_public_port": newTenant.E2EESSHPublicPort,
			"e2ee_admin_url":       fmt.Sprintf("https://%sadmin.%s", newTenant.SubdomainPrefix, updated.BaseDomain),
		})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (a *App) handleAdminTenantByID(w http.ResponseWriter, r *http.Request, _ config.Tenant) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/admin/tenants/")
	if strings.HasSuffix(rest, "/reset-quota") && r.Method == http.MethodPost {
		id := strings.TrimSuffix(rest, "/reset-quota")
		if a.tracker != nil {
			a.tracker.ResetTenant(id)
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		return
	}
	id := strings.TrimSpace(rest)
	switch r.Method {
	case http.MethodPut:
		var req struct {
			Enabled    *bool    `json:"enabled"`
			QuotaGiB   *float64 `json:"quota_gib"`
			E2EE       *bool    `json:"e2ee"`
			NewPass    string   `json:"new_password"`
			RegenToken bool     `json:"regen_token"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请求格式无效"})
			return
		}
		var newToken string
		_, err := a.store.Update(func(c *config.Config) error {
			t, _ := c.FindTenantByID(id)
			if t == nil {
				return fmt.Errorf("用户 %q 不存在", id)
			}
			if req.Enabled != nil {
				if t.ID == config.OwnerTenantID && !*req.Enabled {
					return fmt.Errorf("不能停用主管理员账号")
				}
				t.Enabled = *req.Enabled
			}
			if req.QuotaGiB != nil && *req.QuotaGiB >= 0 {
				t.QuotaGiB = *req.QuotaGiB
			}
			if req.E2EE != nil {
				if t.ID == config.OwnerTenantID && *req.E2EE {
					return fmt.Errorf("主管理员账号不支持切换为 E2EE 模式")
				}
				if *req.E2EE && t.E2EEHTTPSPort == 0 {
					hp, sp, pp, err := config.AllocateE2EEPorts(*c)
					if err != nil {
						return err
					}
					t.E2EEHTTPSPort = hp
					t.E2EESSHLocalPort = sp
					t.E2EESSHPublicPort = pp
				}
				t.E2EE = *req.E2EE
			}
			if strings.TrimSpace(req.NewPass) != "" {
				if len(req.NewPass) < 8 {
					return fmt.Errorf("新密码至少 8 位")
				}
				h, err := bcrypt.GenerateFromPassword([]byte(req.NewPass), bcrypt.DefaultCost)
				if err != nil {
					return err
				}
				t.PasswordHash = string(h)
				t.SessionGen++
			}
			if req.RegenToken {
				t.TunnelToken = config.RandomHex(24)
			}
			newToken = t.TunnelToken
			return nil
		})
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		a.reloadCaddyAsync()
		if a.tcpGuard != nil {
			a.tcpGuard.Reconcile()
		}
		if a.blindTCP != nil {
			a.blindTCP.Reconcile()
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "tunnel_token": newToken})
	case http.MethodDelete:
		if id == config.OwnerTenantID {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "不能删除主管理员账号"})
			return
		}
		_, err := a.store.Update(func(c *config.Config) error {
			out := make([]config.Tenant, 0, len(c.Tenants))
			found := false
			for _, t := range c.Tenants {
				if t.ID == id {
					found = true
					continue
				}
				out = append(out, t)
			}
			if !found {
				return fmt.Errorf("用户 %q 不存在", id)
			}
			c.Tenants = out
			return nil
		})
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
			return
		}
		priv := config.TenantSSHKeyPath(a.store.DataDir(), id)
		_ = os.Remove(priv)
		_ = os.Remove(priv + ".pub")
		a.reloadCaddyAsync()
		if a.tcpGuard != nil {
			a.tcpGuard.Reconcile()
		}
		if a.blindTCP != nil {
			a.blindTCP.Reconcile()
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

type tenantHandler func(http.ResponseWriter, *http.Request, config.Tenant)

func (a *App) requireTenant(next tenantHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, ten, ok := a.checkSession(r)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		next(w, r, ten)
	}
}

func (a *App) requireSuperAdmin(next tenantHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, ten, ok := a.checkSession(r)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		if ten.Role != config.RoleAdmin {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "仅超级管理员可管理用户"})
			return
		}
		next(w, r, ten)
	}
}

func (a *App) checkSession(r *http.Request) (auth.SessionInfo, config.Tenant, bool) {
	var zeroInfo auth.SessionInfo
	var zeroTen config.Tenant
	c := a.store.Snapshot()
	ck, err := r.Cookie(auth.CookieName)
	if err != nil {
		return zeroInfo, zeroTen, false
	}
	info, ok := auth.VerifySession(c.CookieSecret, ck.Value, time.Now())
	if !ok {
		return zeroInfo, zeroTen, false
	}
	ten, _ := c.FindTenantByID(info.TenantID)
	if ten == nil || !ten.Enabled || ten.SessionGen != info.Gen {
		return zeroInfo, zeroTen, false
	}
	return info, *ten, true
}

func (a *App) reloadCaddyAsync() {
	if a.caddyMgr == nil {
		return
	}
	go func() {
		if err := a.caddyMgr.Reload(); err != nil {
			log.Printf("[server] caddy reload error: %v", err)
		}
	}()
}

func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		if ip := strings.TrimSpace(parts[0]); ip != "" {
			return ip
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return r.RemoteAddr
}

func isHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	return strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
