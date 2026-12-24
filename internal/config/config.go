package config

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

var subdomainRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// WebService defines a reverse-proxied HTTP/HTTPS service on the NAS.
type WebService struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Category     string `json:"category"`
	Subdomain    string `json:"subdomain"`
	TargetHost   string `json:"target_host"`
	TargetPort   int    `json:"target_port"`
	TargetScheme string `json:"target_scheme"` // "http" or "https"
	HostHeader   string `json:"host_header,omitempty"`
	Path         string `json:"path,omitempty"`
	RequireAuth  bool   `json:"require_auth"`
	Enabled      bool   `json:"enabled"`
	Description  string `json:"description,omitempty"`
}

// TCPService defines a TCP service (e.g. MySQL, Redis) forwarded strictly to VPS loopback,
// then accessed via the built-in zero-shell SSH tunnel or optional IP-allowlisted direct port.
type TCPService struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	TargetHost    string `json:"target_host"`
	TargetPort    int    `json:"target_port"`
	VPSLocalPort  int    `json:"vps_local_port"`
	PublicPort    int    `json:"public_port,omitempty"`
	AllowDirectIP bool   `json:"allow_direct_ip"`
	Enabled       bool   `json:"enabled"`
	Description   string `json:"description,omitempty"`
}

// IPAllowEntry represents a temporary or persistent IP allowlist rule for direct TCP access.
type IPAllowEntry struct {
	IP        string `json:"ip"`
	Note      string `json:"note,omitempty"`
	ExpiresAt string `json:"expires_at"` // RFC3339
}

// Config is the persistent server state stored at /data/config.json.
type Config struct {
	Version int64 `json:"version"`

	BaseDomain       string `json:"base_domain"`
	AdminSubdomain   string `json:"admin_subdomain"`
	FRPPublicAddr    string `json:"frp_public_addr"`
	FRPBindPort      int    `json:"frp_bind_port"`
	FRPVhostHTTPPort int    `json:"frp_vhost_http_port"`
	SSHTunnelPort    int    `json:"ssh_tunnel_port"`
	TunnelToken      string `json:"tunnel_token"`
	CookieSecret     string `json:"cookie_secret"`
	SessionGen       int64  `json:"session_gen"`

	AdminUser     string `json:"admin_user"`
	AdminPassHash string `json:"admin_pass_hash"`
	TOTPSecret    string `json:"totp_secret,omitempty"`
	TOTPEnabled   bool   `json:"totp_enabled"`

	SSHTunnelUser      string `json:"ssh_tunnel_user"`
	SSHTunnelPassHash  string `json:"ssh_tunnel_pass_hash,omitempty"`
	SSHTunnelPublicKey string `json:"ssh_tunnel_public_key,omitempty"`

	WebServices []WebService   `json:"web_services"`
	TCPServices []TCPService   `json:"tcp_services"`
	IPAllowlist []IPAllowEntry `json:"ip_allowlist"`
}

// ClientConfig is the subset synced to MODE=client containers.
type ClientConfig struct {
	Version       int64        `json:"version"`
	FRPServerAddr string       `json:"frp_server_addr"`
	FRPServerPort int          `json:"frp_server_port"`
	BaseDomain    string       `json:"base_domain"`
	WebServices   []WebService `json:"web_services"`
	TCPServices   []TCPService `json:"tcp_services"`
}

// SeedFile allows initial population from /data/seed.json on first boot.
type SeedFile struct {
	WebServices []WebService `json:"web_services"`
	TCPServices []TCPService `json:"tcp_services"`
}

// Store wraps Config with thread-safe access and atomic persistence.
type Store struct {
	mu      sync.RWMutex
	path    string
	dataDir string
	cfg     Config
}

// LoadOrInit loads config.json or initializes it from seed.json + env vars.
func LoadOrInit(dataDir string) (*Store, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("mkdir data dir: %w", err)
	}
	cfgPath := filepath.Join(dataDir, "config.json")
	s := &Store{
		path:    cfgPath,
		dataDir: dataDir,
	}

	if raw, err := os.ReadFile(cfgPath); err == nil {
		var c Config
		if err := json.Unmarshal(raw, &c); err != nil {
			return nil, fmt.Errorf("parse config.json: %w", err)
		}
		applyDefaults(&c)
		applyEnvOverrides(&c)
		s.cfg = c
		return s, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read config.json: %w", err)
	}

	// First boot initialization
	c := Config{
		Version:          1,
		AdminSubdomain:   "admin",
		FRPBindPort:      7000,
		FRPVhostHTTPPort: 18080,
		SSHTunnelPort:    2222,
		SessionGen:       1,
		AdminUser:        "admin",
		SSHTunnelUser:    "tunnel",
		WebServices:      []WebService{},
		TCPServices:      []TCPService{},
		IPAllowlist:      []IPAllowEntry{},
	}

	seedPath := filepath.Join(dataDir, "seed.json")
	if raw, err := os.ReadFile(seedPath); err == nil {
		var seed SeedFile
		if err := json.Unmarshal(raw, &seed); err == nil {
			c.WebServices = seed.WebServices
			c.TCPServices = seed.TCPServices
		}
	}

	applyEnvOverrides(&c)
	applyDefaults(&c)

	if c.TunnelToken == "" {
		c.TunnelToken = RandomHex(24)
	}
	if c.CookieSecret == "" {
		c.CookieSecret = RandomHex(32)
	}
	if c.AdminPassHash == "" {
		pass := envStr("ADMIN_PASS", "")
		if pass == "" {
			pass = RandomHex(12)
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(pass), bcrypt.DefaultCost)
		if err != nil {
			return nil, fmt.Errorf("hash admin pass: %w", err)
		}
		c.AdminPassHash = string(hash)
	}

	s.cfg = c
	if err := s.saveLocked(); err != nil {
		return nil, err
	}
	return s, nil
}

func applyDefaults(c *Config) {
	if c.AdminSubdomain == "" {
		c.AdminSubdomain = "admin"
	}
	if c.FRPBindPort <= 0 {
		c.FRPBindPort = 7000
	}
	if c.FRPVhostHTTPPort <= 0 {
		c.FRPVhostHTTPPort = 18080
	}
	if c.SSHTunnelPort <= 0 {
		c.SSHTunnelPort = 2222
	}
	if c.SessionGen <= 0 {
		c.SessionGen = 1
	}
	if c.AdminUser == "" {
		c.AdminUser = "admin"
	}
	if c.SSHTunnelUser == "" {
		c.SSHTunnelUser = "tunnel"
	}
	if c.FRPPublicAddr == "" && c.BaseDomain != "" {
		c.FRPPublicAddr = c.BaseDomain
	}
	if c.WebServices == nil {
		c.WebServices = []WebService{}
	}
	if c.TCPServices == nil {
		c.TCPServices = []TCPService{}
	}
	if c.IPAllowlist == nil {
		c.IPAllowlist = []IPAllowEntry{}
	}
}

func applyEnvOverrides(c *Config) {
	if v := envStr("BASE_DOMAIN", ""); v != "" {
		c.BaseDomain = strings.ToLower(strings.TrimSpace(v))
	}
	if v := envStr("ADMIN_SUBDOMAIN", ""); v != "" {
		c.AdminSubdomain = strings.ToLower(strings.TrimSpace(v))
	}
	if v := envStr("FRP_PUBLIC_ADDR", ""); v != "" {
		c.FRPPublicAddr = strings.TrimSpace(v)
	}
	if v := envInt("FRP_BIND_PORT", 0); v > 0 {
		c.FRPBindPort = v
	}
	if v := envInt("FRP_VHOST_HTTP_PORT", 0); v > 0 {
		c.FRPVhostHTTPPort = v
	}
	if v := envInt("SSH_TUNNEL_PORT", 0); v > 0 {
		c.SSHTunnelPort = v
	}
	if v := envStr("TUNNEL_TOKEN", ""); v != "" {
		c.TunnelToken = strings.TrimSpace(v)
	}
	if v := envStr("ADMIN_USER", ""); v != "" {
		c.AdminUser = strings.TrimSpace(v)
	}
	if v := envStr("ADMIN_PASS", ""); v != "" && c.AdminPassHash == "" {
		if hash, err := bcrypt.GenerateFromPassword([]byte(v), bcrypt.DefaultCost); err == nil {
			c.AdminPassHash = string(hash)
		}
	}
}

func envStr(key, def string) string {
	if v, ok := os.LookupEnv(key); ok {
		return strings.TrimSpace(v)
	}
	return def
}

func envInt(key string, def int) int {
	v := envStr(key, "")
	if v == "" {
		return def
	}
	var n int
	if _, err := fmt.Sscanf(v, "%d", &n); err == nil {
		return n
	}
	return def
}

// DataDir returns the store data directory.
func (s *Store) DataDir() string {
	return s.dataDir
}

// Snapshot returns a deep copy of the current config.
func (s *Store) Snapshot() Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneConfig(s.cfg)
}

// Update mutates the config atomically, bumps Version, and writes config.json.
func (s *Store) Update(fn func(c *Config) error) (Config, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := cloneConfig(s.cfg)
	if err := fn(&next); err != nil {
		return s.cfg, err
	}
	next.Version++
	s.cfg = next
	if err := s.saveLocked(); err != nil {
		return s.cfg, err
	}
	return cloneConfig(s.cfg), nil
}

func (s *Store) saveLocked() error {
	raw, err := json.MarshalIndent(s.cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return fmt.Errorf("write temp config: %w", err)
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return fmt.Errorf("rename temp config: %w", err)
	}
	return nil
}

func cloneConfig(c Config) Config {
	out := c
	if c.WebServices != nil {
		out.WebServices = make([]WebService, len(c.WebServices))
		copy(out.WebServices, c.WebServices)
	}
	if c.TCPServices != nil {
		out.TCPServices = make([]TCPService, len(c.TCPServices))
		copy(out.TCPServices, c.TCPServices)
	}
	if c.IPAllowlist != nil {
		out.IPAllowlist = make([]IPAllowEntry, len(c.IPAllowlist))
		copy(out.IPAllowlist, c.IPAllowlist)
	}
	return out
}

// ValidateSubdomain validates a DNS label for a service subdomain.
func ValidateSubdomain(sub string) error {
	sub = strings.ToLower(strings.TrimSpace(sub))
	if !subdomainRe.MatchString(sub) {
		return fmt.Errorf("子域名格式无效: %q（仅允许小写字母、数字和连字符）", sub)
	}
	return nil
}

// ValidateWebService validates a WebService entry.
func ValidateWebService(ws WebService, adminSub string) error {
	if strings.TrimSpace(ws.Name) == "" {
		return errors.New("服务名称不能为空")
	}
	if err := ValidateSubdomain(ws.Subdomain); err != nil {
		return err
	}
	if strings.EqualFold(ws.Subdomain, adminSub) {
		return fmt.Errorf("子域名 %q 与管理台保留子域冲突", ws.Subdomain)
	}
	if strings.TrimSpace(ws.TargetHost) == "" {
		return errors.New("内网目标地址不能为空")
	}
	if ws.TargetPort <= 0 || ws.TargetPort > 65535 {
		return errors.New("内网端口必须在 1-65535 之间")
	}
	if ws.TargetScheme != "" && ws.TargetScheme != "http" && ws.TargetScheme != "https" {
		return errors.New("协议仅支持 http 或 https")
	}
	return nil
}

// ValidateTCPService validates a TCPService entry.
func ValidateTCPService(ts TCPService) error {
	if strings.TrimSpace(ts.Name) == "" {
		return errors.New("服务名称不能为空")
	}
	if strings.TrimSpace(ts.TargetHost) == "" {
		return errors.New("内网目标地址不能为空")
	}
	if ts.TargetPort <= 0 || ts.TargetPort > 65535 {
		return errors.New("内网端口必须在 1-65535 之间")
	}
	if ts.VPSLocalPort < 10000 || ts.VPSLocalPort > 29999 {
		return errors.New("VPS 内部映射端口必须在 10000-29999 之间")
	}
	if ts.PublicPort != 0 && (ts.PublicPort < 20000 || ts.PublicPort > 20999) {
		return errors.New("公网临时直连端口必须在 20000-20999 之间（或留空为 0）")
	}
	return nil
}

// RandomHex returns n cryptographically random bytes hex-encoded.
func RandomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// GenerateTOTPSecret generates a base32-encoded 20-byte RFC 6238 secret.
func GenerateTOTPSecret() string {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return strings.TrimRight(base32.StdEncoding.EncodeToString(b), "=")
}

// OTPAuthURL constructs the otpauth:// URI for authenticator apps.
func OTPAuthURL(issuer, account, secret string) string {
	v := url.Values{}
	v.Set("secret", secret)
	v.Set("issuer", issuer)
	v.Set("algorithm", "SHA1")
	v.Set("digits", "6")
	v.Set("period", "30")
	return fmt.Sprintf("otpauth://totp/%s:%s?%s", url.PathEscape(issuer), url.PathEscape(account), v.Encode())
}

// ComputeTOTP calculates the 6-digit RFC 6238 code for a given secret and unix timestamp.
func ComputeTOTP(secret string, t time.Time) (string, error) {
	sec := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secret), " ", ""))
	if rem := len(sec) % 8; rem != 0 {
		sec += strings.Repeat("=", 8-rem)
	}
	key, err := base32.StdEncoding.DecodeString(sec)
	if err != nil {
		return "", err
	}
	counter := uint64(t.Unix() / 30)
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(buf[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	code := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])
	return fmt.Sprintf("%06d", code%1000000), nil
}

// VerifyTOTP validates a 6-digit TOTP code allowing ±1 time step (30s skew).
func VerifyTOTP(secret, code string, now time.Time) bool {
	code = strings.TrimSpace(code)
	if len(code) != 6 {
		return false
	}
	for _, delta := range []int{-1, 0, 1} {
		expected, err := ComputeTOTP(secret, now.Add(time.Duration(delta*30)*time.Second))
		if err == nil && hmac.Equal([]byte(expected), []byte(code)) {
			return true
		}
	}
	return false
}
