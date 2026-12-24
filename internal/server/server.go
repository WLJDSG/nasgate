package server

import (
	"crypto/subtle"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"nasgate/internal/auth"
	"nasgate/internal/caddy"
	"nasgate/internal/config"
	"nasgate/internal/sshtunnel"
	"nasgate/internal/tcpguard"
)

//go:embed web/*
var webFS embed.FS

// App serves the NasGate admin portal, unified auth endpoints, and client sync API.
type App struct {
	store    *config.Store
	caddyMgr *caddy.Manager
	tcpGuard *tcpguard.Manager
	limiter  *auth.RateLimiter

	mu                sync.RWMutex
	lastClientSeen    time.Time
	lastClientIP      string
	lastClientVersion int64
}

// New constructs the HTTP server application.
func New(store *config.Store, caddyMgr *caddy.Manager, tcpGuard *tcpguard.Manager) *App {
	return &App{
		store:    store,
		caddyMgr: caddyMgr,
		tcpGuard: tcpGuard,
		limiter:  auth.NewRateLimiter(10, 5*time.Minute, 15*time.Minute),
	}
}

// Handler returns the root http.Handler.
func (a *App) Handler() http.Handler {
	mux := http.NewServeMux()

	// Forward auth endpoint for Caddy
	mux.HandleFunc("/_nasgate/auth", a.handleForwardAuth)

	// Public login/logout & static assets
	mux.HandleFunc("/login", a.handleLoginPage)
	mux.HandleFunc("/api/auth/login", a.handleLogin)
	mux.HandleFunc("/api/auth/logout", a.handleLogout)
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "version": a.store.Snapshot().Version})
	})

	// Client sync API (Bearer TUNNEL_TOKEN)
	mux.HandleFunc("/api/client/config", a.handleClientConfig)

	// Authenticated admin APIs
	mux.HandleFunc("/api/state", a.requireAdmin(a.handleGetState))
	mux.HandleFunc("/api/web-services", a.requireAdmin(a.handleWebServices))
	mux.HandleFunc("/api/web-services/", a.requireAdmin(a.handleWebServiceByID))
	mux.HandleFunc("/api/tcp-services", a.requireAdmin(a.handleTCPServices))
	mux.HandleFunc("/api/tcp-services/", a.requireAdmin(a.handleTCPServiceByID))
	mux.HandleFunc("/api/allowlist", a.requireAdmin(a.handleAllowlist))
	mux.HandleFunc("/api/allowlist/me", a.requireAdmin(a.handleAllowMe))
	mux.HandleFunc("/api/allowlist/", a.requireAdmin(a.handleAllowlistByIP))
	mux.HandleFunc("/api/ssh/key", a.requireAdmin(a.handleDownloadSSHKey))
	mux.HandleFunc("/api/ssh/regen-key", a.requireAdmin(a.handleRegenSSHKey))
	mux.HandleFunc("/api/ssh/password", a.requireAdmin(a.handleSetSSHPassword))
	mux.HandleFunc("/api/security/password", a.requireAdmin(a.handleChangeAdminPassword))
	mux.HandleFunc("/api/security/totp/setup", a.requireAdmin(a.handleTOTPSetup))
	mux.HandleFunc("/api/security/totp/enable", a.requireAdmin(a.handleTOTPEnable))
	mux.HandleFunc("/api/security/totp/disable", a.requireAdmin(a.handleTOTPDisable))
	mux.HandleFunc("/api/security/revoke-sessions", a.requireAdmin(a.handleRevokeSessions))

	// Static files and main portal
	subFS, _ := fs.Sub(webFS, "web")
	fileServer := http.FileServer(http.FS(subFS))
	mux.Handle("/static/", http.StripPrefix("/static/", fileServer))
	mux.HandleFunc("/", a.handleIndex)

	return mux
}

func (a *App) handleForwardAuth(w http.ResponseWriter, r *http.Request) {
	c := a.store.Snapshot()
	auth.ForwardAuthHandler(c.CookieSecret, c.SessionGen, c.AdminSubdomain, c.BaseDomain)(w, r)
}

func (a *App) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.checkSession(r); ok {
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
	if _, ok := a.checkSession(r); !ok {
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
	userOK := subtle.ConstantTimeCompare([]byte(req.Username), []byte(c.AdminUser)) == 1
	passOK := bcrypt.CompareHashAndPassword([]byte(c.AdminPassHash), []byte(req.Password)) == nil
	if !userOK || !passOK {
		a.limiter.RecordFailure(ip, time.Now())
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "用户名或密码错误"})
		return
	}
	if c.TOTPEnabled {
		if !config.VerifyTOTP(c.TOTPSecret, req.TOTP, time.Now()) {
			a.limiter.RecordFailure(ip, time.Now())
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "两步验证码错误"})
			return
		}
	}
	a.limiter.RecordSuccess(ip)
	tok := auth.SignSession(c.CookieSecret, c.AdminUser, c.SessionGen, time.Now())
	secure := isHTTPS(r)
	auth.SetSessionCookie(w, tok, c.BaseDomain, secure)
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
	got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if subtle.ConstantTimeCompare([]byte(got), []byte(c.TunnelToken)) != 1 {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid tunnel token"})
		return
	}
	a.mu.Lock()
	a.lastClientSeen = time.Now()
	a.lastClientIP = clientIP(r)
	a.lastClientVersion = c.Version
	a.mu.Unlock()

	writeJSON(w, http.StatusOK, config.ClientConfig{
		Version:       c.Version,
		FRPServerAddr: c.FRPPublicAddr,
		FRPServerPort: c.FRPBindPort,
		BaseDomain:    c.BaseDomain,
		WebServices:   c.WebServices,
		TCPServices:   c.TCPServices,
	})
}

func (a *App) handleGetState(w http.ResponseWriter, r *http.Request) {
	c := a.store.Snapshot()
	a.mu.RLock()
	seen := a.lastClientSeen
	cip := a.lastClientIP
	cver := a.lastClientVersion
	a.mu.RUnlock()
	online := !seen.IsZero() && time.Since(seen) < 25*time.Second
	seenStr := ""
	if !seen.IsZero() {
		seenStr = seen.Format(time.RFC3339)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"version":         c.Version,
		"base_domain":     c.BaseDomain,
		"admin_subdomain": c.AdminSubdomain,
		"frp_public_addr": c.FRPPublicAddr,
		"frp_bind_port":   c.FRPBindPort,
		"ssh_tunnel_port": c.SSHTunnelPort,
		"ssh_tunnel_user": c.SSHTunnelUser,
		"ssh_has_key":     c.SSHTunnelPublicKey != "",
		"ssh_has_pass":    c.SSHTunnelPassHash != "",
		"totp_enabled":    c.TOTPEnabled,
		"admin_user":      c.AdminUser,
		"your_ip":         clientIP(r),
		"client_status": map[string]any{
			"online":    online,
			"last_seen": seenStr,
			"ip":        cip,
			"version":   cver,
		},
		"web_services": c.WebServices,
		"tcp_services": c.TCPServices,
		"ip_allowlist": c.IPAllowlist,
	})
}

func (a *App) handleWebServices(w http.ResponseWriter, r *http.Request) {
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
		if err := config.ValidateWebService(ws, c.AdminSubdomain); err != nil {
			return err
		}
		for _, existing := range c.WebServices {
			if existing.ID == ws.ID || strings.EqualFold(existing.Subdomain, ws.Subdomain) {
				return fmt.Errorf("子域名或 ID %q 已存在", ws.Subdomain)
			}
		}
		c.WebServices = append(c.WebServices, ws)
		return nil
	})
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	a.reloadCaddyAsync()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "version": updated.Version, "service": ws})
}

func (a *App) handleWebServiceByID(w http.ResponseWriter, r *http.Request) {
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
			if err := config.ValidateWebService(ws, c.AdminSubdomain); err != nil {
				return err
			}
			found := false
			for i, existing := range c.WebServices {
				if existing.ID == id {
					c.WebServices[i] = ws
					found = true
				} else if strings.EqualFold(existing.Subdomain, ws.Subdomain) {
					return fmt.Errorf("子域名 %q 已被其他服务占用", ws.Subdomain)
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
			out := make([]config.WebService, 0, len(c.WebServices))
			found := false
			for _, existing := range c.WebServices {
				if existing.ID == id {
					found = true
					continue
				}
				out = append(out, existing)
			}
			if !found {
				return fmt.Errorf("服务 %q 不存在", id)
			}
			c.WebServices = out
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

func (a *App) handleTCPServices(w http.ResponseWriter, r *http.Request) {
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
		if err := config.ValidateTCPService(ts); err != nil {
			return err
		}
		for _, existing := range c.TCPServices {
			if existing.ID == ts.ID || existing.VPSLocalPort == ts.VPSLocalPort {
				return fmt.Errorf("ID 或 VPS 内部端口 %d 已存在", ts.VPSLocalPort)
			}
			if ts.PublicPort > 0 && existing.PublicPort == ts.PublicPort {
				return fmt.Errorf("公网临时端口 %d 已存在", ts.PublicPort)
			}
		}
		c.TCPServices = append(c.TCPServices, ts)
		return nil
	})
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	a.tcpGuard.Reconcile()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "version": updated.Version, "service": ts})
}

func (a *App) handleTCPServiceByID(w http.ResponseWriter, r *http.Request) {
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
			if err := config.ValidateTCPService(ts); err != nil {
				return err
			}
			found := false
			for i, existing := range c.TCPServices {
				if existing.ID == id {
					c.TCPServices[i] = ts
					found = true
				} else if existing.VPSLocalPort == ts.VPSLocalPort {
					return fmt.Errorf("VPS 内部端口 %d 已被占用", ts.VPSLocalPort)
				} else if ts.PublicPort > 0 && existing.PublicPort == ts.PublicPort {
					return fmt.Errorf("公网临时端口 %d 已被占用", ts.PublicPort)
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
		a.tcpGuard.Reconcile()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "version": updated.Version, "service": ts})
	case http.MethodDelete:
		updated, err := a.store.Update(func(c *config.Config) error {
			out := make([]config.TCPService, 0, len(c.TCPServices))
			found := false
			for _, existing := range c.TCPServices {
				if existing.ID == id {
					found = true
					continue
				}
				out = append(out, existing)
			}
			if !found {
				return fmt.Errorf("TCP 服务 %q 不存在", id)
			}
			c.TCPServices = out
			return nil
		})
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
			return
		}
		a.tcpGuard.Reconcile()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "version": updated.Version})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (a *App) handleAllowlist(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, a.store.Snapshot().IPAllowlist)
		return
	}
	writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
}

func (a *App) handleAllowMe(w http.ResponseWriter, r *http.Request) {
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
	updated, err := a.store.Update(func(c *config.Config) error {
		kept := make([]config.IPAllowEntry, 0, len(c.IPAllowlist)+1)
		for _, e := range c.IPAllowlist {
			if e.IP != ip {
				kept = append(kept, e)
			}
		}
		kept = append(kept, config.IPAllowEntry{IP: ip, Note: note, ExpiresAt: exp})
		c.IPAllowlist = kept
		return nil
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ip": ip, "expires_at": exp, "ip_allowlist": updated.IPAllowlist})
}

func (a *App) handleAllowlistByIP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	targetIP := strings.TrimPrefix(r.URL.Path, "/api/allowlist/")
	updated, err := a.store.Update(func(c *config.Config) error {
		kept := make([]config.IPAllowEntry, 0, len(c.IPAllowlist))
		for _, e := range c.IPAllowlist {
			if e.IP != targetIP {
				kept = append(kept, e)
			}
		}
		c.IPAllowlist = kept
		return nil
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ip_allowlist": updated.IPAllowlist})
}

func (a *App) handleDownloadSSHKey(w http.ResponseWriter, r *http.Request) {
	privPath := filepath.Join(a.store.DataDir(), "navicat_id_ed25519")
	b, err := os.ReadFile(privPath)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "私钥文件不存在，请先点击重新生成"})
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", `attachment; filename="nasgate_navicat_ed25519.pem"`)
	_, _ = w.Write(b)
}

func (a *App) handleRegenSSHKey(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	pub, err := sshtunnel.EnsureClientKeypair(a.store.DataDir(), true)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	_, err = a.store.Update(func(c *config.Config) error {
		c.SSHTunnelPublicKey = pub
		return nil
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *App) handleSetSSHPassword(w http.ResponseWriter, r *http.Request) {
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
		c.SSHTunnelPassHash = hashStr
		return nil
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ssh_has_pass": hashStr != ""})
}

func (a *App) handleChangeAdminPassword(w http.ResponseWriter, r *http.Request) {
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
	updated, err := a.store.Update(func(c *config.Config) error {
		c.AdminPassHash = string(h)
		c.SessionGen++
		return nil
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	tok := auth.SignSession(updated.CookieSecret, updated.AdminUser, updated.SessionGen, time.Now())
	auth.SetSessionCookie(w, tok, updated.BaseDomain, isHTTPS(r))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *App) handleTOTPSetup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	secret := config.GenerateTOTPSecret()
	updated, err := a.store.Update(func(c *config.Config) error {
		c.TOTPSecret = secret
		c.TOTPEnabled = false
		return nil
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	uri := config.OTPAuthURL("NasGate", updated.AdminUser, secret)
	writeJSON(w, http.StatusOK, map[string]any{"secret": secret, "otpauth_url": uri})
}

func (a *App) handleTOTPEnable(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	c := a.store.Snapshot()
	if c.TOTPSecret == "" || !config.VerifyTOTP(c.TOTPSecret, req.Code, time.Now()) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "验证码不正确，请核对手机时间与密钥"})
		return
	}
	_, err := a.store.Update(func(cfg *config.Config) error {
		cfg.TOTPEnabled = true
		return nil
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *App) handleTOTPDisable(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	_, err := a.store.Update(func(cfg *config.Config) error {
		cfg.TOTPEnabled = false
		cfg.TOTPSecret = ""
		return nil
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *App) handleRevokeSessions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	updated, err := a.store.Update(func(cfg *config.Config) error {
		cfg.SessionGen++
		return nil
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	auth.ClearSessionCookie(w, updated.BaseDomain, isHTTPS(r))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *App) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := a.checkSession(r); !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		next(w, r)
	}
}

func (a *App) checkSession(r *http.Request) (string, bool) {
	c := a.store.Snapshot()
	ck, err := r.Cookie(auth.CookieName)
	if err != nil {
		return "", false
	}
	return auth.VerifySession(c.CookieSecret, ck.Value, c.SessionGen, time.Now())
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
