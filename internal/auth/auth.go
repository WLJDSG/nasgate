package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const CookieName = "nasgate_session"
const SessionTTL = 14 * 24 * time.Hour

// SessionInfo holds verified session claims.
type SessionInfo struct {
	TenantID string `json:"t"`
	User     string `json:"u"`
	Role     string `json:"r"`
	Gen      int64  `json:"g"`
	Exp      int64  `json:"e"`
}

// SignSession creates a signed session token bound to tenant, user, role, and generation.
func SignSession(secret, tenantID, user, role string, gen int64, now time.Time) string {
	p := SessionInfo{
		TenantID: tenantID,
		User:     user,
		Role:     role,
		Gen:      gen,
		Exp:      now.Add(SessionTTL).Unix(),
	}
	b, _ := json.Marshal(p)
	enc := base64.RawURLEncoding.EncodeToString(b)
	sig := computeMAC(secret, enc)
	return enc + "." + sig
}

// VerifySession validates signature and expiry, returning session claims.
// Callers must still verify claims.Gen == tenant.SessionGen and tenant access rules.
func VerifySession(secret, token string, now time.Time) (SessionInfo, bool) {
	var zero SessionInfo
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return zero, false
	}
	enc, sig := parts[0], parts[1]
	expectedSig := computeMAC(secret, enc)
	if !hmac.Equal([]byte(sig), []byte(expectedSig)) {
		return zero, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		return zero, false
	}
	var p SessionInfo
	if err := json.Unmarshal(raw, &p); err != nil {
		return zero, false
	}
	if now.Unix() > p.Exp || p.User == "" || p.TenantID == "" {
		return zero, false
	}
	return p, true
}

func computeMAC(secret, msg string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(msg))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// SafeRedirect validates rd so it can only redirect within baseDomain.
func SafeRedirect(rd, baseDomain, fallback string) string {
	rd = strings.TrimSpace(rd)
	if rd == "" {
		return fallback
	}
	if strings.HasPrefix(rd, "/") && !strings.HasPrefix(rd, "//") {
		return rd
	}
	u, err := url.Parse(rd)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return fallback
	}
	host := strings.ToLower(u.Hostname())
	base := strings.ToLower(strings.TrimSpace(baseDomain))
	if base == "" {
		return fallback
	}
	if host == base || strings.HasSuffix(host, "."+base) {
		return u.String()
	}
	return fallback
}

// SetSessionCookie writes the cross-subdomain session cookie.
func SetSessionCookie(w http.ResponseWriter, token, baseDomain string, secure bool) {
	c := &http.Cookie{
		Name:     CookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(SessionTTL.Seconds()),
	}
	if baseDomain != "" && !strings.Contains(baseDomain, ":") {
		c.Domain = "." + strings.ToLower(baseDomain)
	}
	http.SetCookie(w, c)
}

// ClearSessionCookie deletes the cross-subdomain session cookie.
func ClearSessionCookie(w http.ResponseWriter, baseDomain string, secure bool) {
	c := &http.Cookie{
		Name:     CookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	}
	if baseDomain != "" && !strings.Contains(baseDomain, ":") {
		c.Domain = "." + strings.ToLower(baseDomain)
	}
	http.SetCookie(w, c)
}

// TenantAuthLookup returns cookie secret, session generation, active status, and quota exceeded status for a tenant.
type TenantAuthLookup func(tenantID string) (secret string, gen int64, active bool, quotaExceeded bool)

// ForwardAuthHandler handles Caddy forward_auth requests at /_nasgate/auth?tenant=<id>.
func ForwardAuthHandler(lookup TenantAuthLookup, adminSub, baseDomain string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tenantID := strings.TrimSpace(r.URL.Query().Get("tenant"))
		if tenantID == "" {
			tenantID = "owner"
		}
		secret, gen, active, quotaExceeded := lookup(tenantID)
		if !active || quotaExceeded {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`<!doctype html><html lang="zh-CN"><meta charset="utf-8"><title>访问已暂停</title><body style="font-family:sans-serif;background:#0f1419;color:#e6edf3;display:grid;place-items:center;min-height:100vh;margin:0"><div style="max-width:420px;padding:28px;border:1px solid #2a3744;border-radius:12px;background:#182028"><h2>服务暂不可用</h2><p style="color:#8b9bb0">该用户已停用或本月流量配额已用尽，次月 1 号将自动恢复。</p></div></body></html>`))
			return
		}
		if c, err := r.Cookie(CookieName); err == nil {
			if info, ok := VerifySession(secret, c.Value, time.Now()); ok && info.TenantID == tenantID && info.Gen == gen {
				w.WriteHeader(http.StatusOK)
				return
			}
		}
		origProto := r.Header.Get("X-Forwarded-Proto")
		if origProto == "" {
			origProto = "https"
		}
		origHost := r.Header.Get("X-Forwarded-Host")
		if origHost == "" {
			origHost = r.Host
		}
		origURI := r.Header.Get("X-Forwarded-Uri")
		if origURI == "" {
			origURI = "/"
		}
		origURL := origProto + "://" + origHost + origURI
		adminHost := strings.ToLower(strings.TrimSpace(baseDomain))
		if sub := strings.ToLower(strings.TrimSpace(adminSub)); sub != "" && sub != "@" && sub != "-" {
			adminHost = sub + "." + adminHost
		}
		loginURL := "https://" + adminHost + "/login?rd=" + url.QueryEscape(origURL)
		http.Redirect(w, r, loginURL, http.StatusFound)
	}
}

// RateLimiter tracks failed login attempts per IP.
type RateLimiter struct {
	mu       sync.Mutex
	maxFails int
	window   time.Duration
	lockout  time.Duration
	entries  map[string]*failRecord
}

type failRecord struct {
	fails     int
	firstAt   time.Time
	lockedTil time.Time
}

// NewRateLimiter creates a per-IP brute-force limiter.
func NewRateLimiter(maxFails int, window, lockout time.Duration) *RateLimiter {
	return &RateLimiter{
		maxFails: maxFails,
		window:   window,
		lockout:  lockout,
		entries:  make(map[string]*failRecord),
	}
}

// IsBlocked returns true if the IP is currently locked out.
func (rl *RateLimiter) IsBlocked(ip string, now time.Time) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rec, ok := rl.entries[ip]
	if !ok {
		return false
	}
	if !rec.lockedTil.IsZero() && now.Before(rec.lockedTil) {
		return true
	}
	if now.Sub(rec.firstAt) > rl.window && now.After(rec.lockedTil) {
		delete(rl.entries, ip)
	}
	return false
}

// RecordFailure increments the failure count and locks out if threshold is reached.
func (rl *RateLimiter) RecordFailure(ip string, now time.Time) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rec, ok := rl.entries[ip]
	if !ok || (now.Sub(rec.firstAt) > rl.window && now.After(rec.lockedTil)) {
		rec = &failRecord{firstAt: now}
		rl.entries[ip] = rec
	}
	rec.fails++
	if rec.fails >= rl.maxFails {
		rec.lockedTil = now.Add(rl.lockout)
	}
}

// RecordSuccess clears any failure tracking for the IP.
func (rl *RateLimiter) RecordSuccess(ip string) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	delete(rl.entries, ip)
}
