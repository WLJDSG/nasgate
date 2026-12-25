package config

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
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

var (
	subdomainRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	tenantIDRe  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,20}[a-z0-9])?$`)
)

const (
	OwnerTenantID = "owner"
	RoleAdmin     = "admin"
	RoleUser      = "user"
)

// WebService defines a reverse-proxied HTTP/HTTPS service on a tenant's NAS.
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

// Tenant represents an isolated user account sharing the NasGate server.
type Tenant struct {
	ID                 string         `json:"id"`
	Role               string         `json:"role"` // "admin" or "user"
	Username           string         `json:"username"`
	PasswordHash       string         `json:"password_hash"`
	TOTPSecret         string         `json:"totp_secret,omitempty"`
	TOTPEnabled        bool           `json:"totp_enabled"`
	SessionGen         int64          `json:"session_gen"`
	SubdomainPrefix    string         `json:"subdomain_prefix"`
	TunnelToken        string         `json:"tunnel_token"`
	SSHTunnelUser      string         `json:"ssh_tunnel_user"`
	SSHTunnelPassHash  string         `json:"ssh_tunnel_pass_hash,omitempty"`
	SSHTunnelPublicKey string         `json:"ssh_tunnel_public_key,omitempty"`
	QuotaGiB           float64        `json:"quota_gib"` // 0 = unlimited
	UsedBytes          int64          `json:"used_bytes"`
	QuotaMonth         string         `json:"quota_month"` // YYYY-MM
	Enabled            bool           `json:"enabled"`
	E2EE               bool           `json:"e2ee,omitempty"`
	E2EEHTTPSPort      int            `json:"e2ee_https_port,omitempty"`
	E2EESSHLocalPort   int            `json:"e2ee_ssh_local_port,omitempty"`
	E2EESSHPublicPort  int            `json:"e2ee_ssh_public_port,omitempty"`
	WebServices        []WebService   `json:"web_services"`
	TCPServices        []TCPService   `json:"tcp_services"`
	IPAllowlist        []IPAllowEntry `json:"ip_allowlist"`
}

// Config is the persistent server state stored at /data/config.json.
type Config struct {
	Version int64 `json:"version"`

	BaseDomain       string   `json:"base_domain"`
	AdminSubdomain   string   `json:"admin_subdomain"`
	FRPPublicAddr    string   `json:"frp_public_addr"`
	FRPBindPort      int      `json:"frp_bind_port"`
	FRPVhostHTTPPort int      `json:"frp_vhost_http_port"`
	FRPAuthToken     string   `json:"frp_auth_token"`
	SSHTunnelPort    int      `json:"ssh_tunnel_port"`
	CookieSecret     string   `json:"cookie_secret"`
	Tenants          []Tenant `json:"tenants"`

	// Legacy v1.0 fields kept solely for automatic one-time migration.
	TunnelToken        string         `json:"tunnel_token,omitempty"`
	SessionGen         int64          `json:"session_gen,omitempty"`
	AdminUser          string         `json:"admin_user,omitempty"`
	AdminPassHash      string         `json:"admin_pass_hash,omitempty"`
	TOTPSecret         string         `json:"totp_secret,omitempty"`
	TOTPEnabled        bool           `json:"totp_enabled,omitempty"`
	SSHTunnelUser      string         `json:"ssh_tunnel_user,omitempty"`
	SSHTunnelPassHash  string         `json:"ssh_tunnel_pass_hash,omitempty"`
	SSHTunnelPublicKey string         `json:"ssh_tunnel_public_key,omitempty"`
	WebServices        []WebService   `json:"web_services,omitempty"`
	TCPServices        []TCPService   `json:"tcp_services,omitempty"`
	IPAllowlist        []IPAllowEntry `json:"ip_allowlist,omitempty"`
}

// ClientConfig is the tenant-scoped config synced to MODE=client containers.
type ClientConfig struct {
	Version           int64        `json:"version"`
	TenantID          string       `json:"tenant_id"`
	FRPServerAddr     string       `json:"frp_server_addr"`
	FRPServerPort     int          `json:"frp_server_port"`
	FRPAuthToken      string       `json:"frp_auth_token"`
	BaseDomain        string       `json:"base_domain"`
	SubdomainPrefix   string       `json:"subdomain_prefix"`
	E2EE              bool         `json:"e2ee,omitempty"`
	E2EEHTTPSPort     int          `json:"e2ee_https_port,omitempty"`
	E2EESSHLocalPort  int          `json:"e2ee_ssh_local_port,omitempty"`
	E2EESSHPublicPort int          `json:"e2ee_ssh_public_port,omitempty"`
	QuotaExceeded     bool         `json:"quota_exceeded"`
	QuotaGiB          float64      `json:"quota_gib"`
	UsedBytes         int64        `json:"used_bytes"`
	WebServices       []WebService `json:"web_services"`
	TCPServices       []TCPService `json:"tcp_services"`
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

// LoadOrInit loads config.json (auto-migrating v1.0 single-tenant configs) or initializes a fresh config.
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
		migrated := migrateLegacyIfNeeded(&c)
		applyDefaults(&c)
		applyEnvOverrides(&c)
		s.cfg = c
		if migrated {
			if err := s.saveLocked(); err != nil {
				return nil, err
			}
		}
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
		FRPAuthToken:     RandomHex(24),
		CookieSecret:     RandomHex(32),
		Tenants:          []Tenant{},
	}

	owner := Tenant{
		ID:              OwnerTenantID,
		Role:            RoleAdmin,
		Username:        envStr("ADMIN_USER", "admin"),
		SessionGen:      1,
		SubdomainPrefix: "",
		TunnelToken:     envStr("TUNNEL_TOKEN", RandomHex(24)),
		SSHTunnelUser:   "tunnel",
		QuotaGiB:        0,
		QuotaMonth:      CurrentMonth(),
		Enabled:         true,
		WebServices:     []WebService{},
		TCPServices:     []TCPService{},
		IPAllowlist:     []IPAllowEntry{},
	}

	seedPath := filepath.Join(dataDir, "seed.json")
	if raw, err := os.ReadFile(seedPath); err == nil {
		var seed SeedFile
		if err := json.Unmarshal(raw, &seed); err == nil {
			owner.WebServices = seed.WebServices
			owner.TCPServices = seed.TCPServices
		}
	}

	pass := envStr("ADMIN_PASS", "")
	if pass == "" {
		pass = RandomHex(12)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(pass), bcrypt.DefaultCost)
	if err != nil {
		return nil, fmt.Errorf("hash admin pass: %w", err)
	}
	owner.PasswordHash = string(hash)

	c.Tenants = []Tenant{owner}
	applyEnvOverrides(&c)
	applyDefaults(&c)

	s.cfg = c
	if err := s.saveLocked(); err != nil {
		return nil, err
	}
	return s, nil
}

// migrateLegacyIfNeeded converts a v1.0 single-tenant config into the v1.1 multi-tenant schema.
func migrateLegacyIfNeeded(c *Config) bool {
	if len(c.Tenants) > 0 {
		if c.FRPAuthToken == "" {
			c.FRPAuthToken = RandomHex(24)
			return true
		}
		return false
	}
	owner := Tenant{
		ID:                 OwnerTenantID,
		Role:               RoleAdmin,
		Username:           c.AdminUser,
		PasswordHash:       c.AdminPassHash,
		TOTPSecret:         c.TOTPSecret,
		TOTPEnabled:        c.TOTPEnabled,
		SessionGen:         c.SessionGen,
		SubdomainPrefix:    "",
		TunnelToken:        c.TunnelToken,
		SSHTunnelUser:      c.SSHTunnelUser,
		SSHTunnelPassHash:  c.SSHTunnelPassHash,
		SSHTunnelPublicKey: c.SSHTunnelPublicKey,
		QuotaGiB:           0,
		UsedBytes:          0,
		QuotaMonth:         CurrentMonth(),
		Enabled:            true,
		WebServices:        c.WebServices,
		TCPServices:        c.TCPServices,
		IPAllowlist:        c.IPAllowlist,
	}
	if owner.Username == "" {
		owner.Username = envStr("ADMIN_USER", "admin")
	}
	if owner.PasswordHash == "" {
		if p := envStr("ADMIN_PASS", ""); p != "" {
			if h, err := bcrypt.GenerateFromPassword([]byte(p), bcrypt.DefaultCost); err == nil {
				owner.PasswordHash = string(h)
			}
		}
	}
	if owner.TunnelToken == "" {
		owner.TunnelToken = envStr("TUNNEL_TOKEN", RandomHex(24))
	}
	if owner.SSHTunnelUser == "" {
		owner.SSHTunnelUser = "tunnel"
	}
	if owner.SessionGen <= 0 {
		owner.SessionGen = 1
	}
	c.Tenants = []Tenant{owner}
	if c.FRPAuthToken == "" {
		c.FRPAuthToken = RandomHex(24)
	}
	if c.CookieSecret == "" {
		c.CookieSecret = RandomHex(32)
	}
	// Clear legacy top-level fields so future saves stay clean.
	c.TunnelToken = ""
	c.SessionGen = 0
	c.AdminUser = ""
	c.AdminPassHash = ""
	c.TOTPSecret = ""
	c.TOTPEnabled = false
	c.SSHTunnelUser = ""
	c.SSHTunnelPassHash = ""
	c.SSHTunnelPublicKey = ""
	c.WebServices = nil
	c.TCPServices = nil
	c.IPAllowlist = nil
	return true
}

// AdminHost returns the portal hostname for the given admin subdomain and base domain.
// When adminSub is empty, "@" or "-", the root baseDomain itself is used.
func AdminHost(adminSub, baseDomain string) string {
	base := strings.ToLower(strings.TrimSpace(baseDomain))
	sub := strings.ToLower(strings.TrimSpace(adminSub))
	if sub == "" || sub == "@" || sub == "-" {
		return base
	}
	if base == "" {
		return sub
	}
	return sub + "." + base
}

func applyDefaults(c *Config) {
	if c.FRPBindPort <= 0 {
		c.FRPBindPort = 7000
	}
	if c.FRPVhostHTTPPort <= 0 {
		c.FRPVhostHTTPPort = 18080
	}
	if c.SSHTunnelPort <= 0 {
		c.SSHTunnelPort = 2222
	}
	if c.FRPAuthToken == "" {
		c.FRPAuthToken = RandomHex(24)
	}
	if c.CookieSecret == "" {
		c.CookieSecret = RandomHex(32)
	}
	if c.FRPPublicAddr == "" && c.BaseDomain != "" {
		c.FRPPublicAddr = c.BaseDomain
	}
	if c.Tenants == nil {
		c.Tenants = []Tenant{}
	}
	curMonth := CurrentMonth()
	for i := range c.Tenants {
		t := &c.Tenants[i]
		if t.Role == "" {
			if t.ID == OwnerTenantID {
				t.Role = RoleAdmin
			} else {
				t.Role = RoleUser
			}
		}
		if t.SessionGen <= 0 {
			t.SessionGen = 1
		}
		if t.SSHTunnelUser == "" {
			if t.ID == OwnerTenantID {
				t.SSHTunnelUser = "tunnel"
			} else {
				t.SSHTunnelUser = t.ID
			}
		}
		if t.QuotaMonth == "" {
			t.QuotaMonth = curMonth
		}
		if t.WebServices == nil {
			t.WebServices = []WebService{}
		}
		if t.TCPServices == nil {
			t.TCPServices = []TCPService{}
		}
		if t.IPAllowlist == nil {
			t.IPAllowlist = []IPAllowEntry{}
		}
	}
}

func applyEnvOverrides(c *Config) {
	if v := envStr("BASE_DOMAIN", ""); v != "" {
		c.BaseDomain = strings.ToLower(strings.TrimSpace(v))
	}
	if v, ok := os.LookupEnv("ADMIN_SUBDOMAIN"); ok {
		sub := strings.ToLower(strings.TrimSpace(v))
		if sub == "@" || sub == "-" {
			sub = ""
		}
		c.AdminSubdomain = sub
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
	// Apply ADMIN_PASS / TUNNEL_TOKEN env overrides to owner tenant only if empty.
	for i := range c.Tenants {
		if c.Tenants[i].ID == OwnerTenantID {
			if c.Tenants[i].PasswordHash == "" {
				if p := envStr("ADMIN_PASS", ""); p != "" {
					if h, err := bcrypt.GenerateFromPassword([]byte(p), bcrypt.DefaultCost); err == nil {
						c.Tenants[i].PasswordHash = string(h)
					}
				}
			}
			if c.Tenants[i].TunnelToken == "" {
				if tok := envStr("TUNNEL_TOKEN", ""); tok != "" {
					c.Tenants[i].TunnelToken = tok
				}
			}
		}
	}
}

// CurrentMonth returns the current UTC year-month key (YYYY-MM).
func CurrentMonth() string {
	return time.Now().Format("2006-01")
}

// TenantFullSubdomain returns the DNS label under BaseDomain for a tenant's WebService.
func TenantFullSubdomain(t Tenant, ws WebService) string {
	return strings.ToLower(strings.TrimSpace(t.SubdomainPrefix) + strings.TrimSpace(ws.Subdomain))
}

// TenantSSHKeyPath returns the private key path for a tenant's Navicat SSH key.
// Owner keeps /data/navicat_id_ed25519 for backwards compatibility with v1.0.
func TenantSSHKeyPath(dataDir, tenantID string) string {
	if tenantID == OwnerTenantID {
		return filepath.Join(dataDir, "navicat_id_ed25519")
	}
	return filepath.Join(dataDir, "ssh_keys", tenantID+"_ed25519")
}

// FindTenantByID finds a tenant by ID inside a Config snapshot.
func (c Config) FindTenantByID(id string) (*Tenant, int) {
	for i := range c.Tenants {
		if c.Tenants[i].ID == id {
			return &c.Tenants[i], i
		}
	}
	return nil, -1
}

// FindTenantByUsername finds a tenant by username (constant-time comparison).
func (c Config) FindTenantByUsername(username string) (*Tenant, int) {
	for i := range c.Tenants {
		if subtle.ConstantTimeCompare([]byte(c.Tenants[i].Username), []byte(username)) == 1 {
			return &c.Tenants[i], i
		}
	}
	return nil, -1
}

// FindTenantByToken finds a tenant by TunnelToken (constant-time comparison).
func (c Config) FindTenantByToken(token string) (*Tenant, int) {
	if token == "" {
		return nil, -1
	}
	for i := range c.Tenants {
		if c.Tenants[i].TunnelToken != "" && subtle.ConstantTimeCompare([]byte(c.Tenants[i].TunnelToken), []byte(token)) == 1 {
			return &c.Tenants[i], i
		}
	}
	return nil, -1
}

// FindTenantBySSHUser finds a tenant by SSH tunnel username.
func (c Config) FindTenantBySSHUser(sshUser string) (*Tenant, int) {
	for i := range c.Tenants {
		if c.Tenants[i].SSHTunnelUser == sshUser {
			return &c.Tenants[i], i
		}
	}
	return nil, -1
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

// AllocateE2EEPorts picks unused loopback HTTPS/SSH ports and a public blind SSH port
// within the firewall range (20200-20299) without colliding with any existing tenant ports.
func AllocateE2EEPorts(c Config) (httpsPort, sshLocalPort, sshPublicPort int, err error) {
	usedLoopback := make(map[int]bool)
	usedPublic := make(map[int]bool)
	for _, t := range c.Tenants {
		if t.E2EEHTTPSPort > 0 {
			usedLoopback[t.E2EEHTTPSPort] = true
		}
		if t.E2EESSHLocalPort > 0 {
			usedLoopback[t.E2EESSHLocalPort] = true
		}
		if t.E2EESSHPublicPort > 0 {
			usedPublic[t.E2EESSHPublicPort] = true
		}
		for _, svc := range t.TCPServices {
			if svc.VPSLocalPort > 0 {
				usedLoopback[svc.VPSLocalPort] = true
			}
			if svc.PublicPort > 0 {
				usedPublic[svc.PublicPort] = true
			}
		}
	}
	for p := 19001; p <= 19099; p++ {
		if !usedLoopback[p] {
			httpsPort = p
			usedLoopback[p] = true
			break
		}
	}
	for p := 19101; p <= 19199; p++ {
		if !usedLoopback[p] {
			sshLocalPort = p
			usedLoopback[p] = true
			break
		}
	}
	for p := 20200; p <= 20299; p++ {
		if !usedPublic[p] {
			sshPublicPort = p
			usedPublic[p] = true
			break
		}
	}
	if httpsPort == 0 || sshLocalPort == 0 || sshPublicPort == 0 {
		return 0, 0, 0, errors.New("没有可用的 E2EE 端口配额")
	}
	return httpsPort, sshLocalPort, sshPublicPort, nil
}

// LoadOrInitLocalE2EE initializes or loads an isolated local Store on an E2EE tenant's NAS
// (/data/e2ee_config.json). Credentials and service lists NEVER leave the NAS.
func LoadOrInitLocalE2EE(dataDir, baseDomain, subdomainPrefix, frpPublicAddr string, sshPublicPort int) (*Store, string, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, "", fmt.Errorf("mkdir data dir: %w", err)
	}
	cfgPath := filepath.Join(dataDir, "e2ee_config.json")
	s := &Store{
		path:    cfgPath,
		dataDir: dataDir,
	}
	adminSub := strings.ToLower(strings.TrimSpace(subdomainPrefix) + "admin")
	if raw, err := os.ReadFile(cfgPath); err == nil {
		var c Config
		if err := json.Unmarshal(raw, &c); err != nil {
			return nil, "", fmt.Errorf("parse e2ee_config.json: %w", err)
		}
		c.BaseDomain = strings.ToLower(strings.TrimSpace(baseDomain))
		c.AdminSubdomain = adminSub
		c.FRPPublicAddr = strings.TrimSpace(frpPublicAddr)
		if sshPublicPort > 0 {
			c.SSHTunnelPort = sshPublicPort
		}
		applyDefaults(&c)
		if len(c.Tenants) > 0 {
			c.Tenants[0].SubdomainPrefix = strings.ToLower(strings.TrimSpace(subdomainPrefix))
			c.Tenants[0].Enabled = true
			c.Tenants[0].Role = RoleAdmin
		}
		s.cfg = c
		_ = s.saveLocked()
		return s, "", nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, "", fmt.Errorf("read e2ee_config.json: %w", err)
	}

	user := envStr("LOCAL_ADMIN_USER", "admin")
	pass := envStr("LOCAL_ADMIN_PASS", "")
	generatedPass := ""
	if pass == "" {
		pass = RandomHex(10)
		generatedPass = pass
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(pass), bcrypt.DefaultCost)
	if err != nil {
		return nil, "", fmt.Errorf("hash local admin pass: %w", err)
	}
	c := Config{
		Version:          1,
		BaseDomain:       strings.ToLower(strings.TrimSpace(baseDomain)),
		AdminSubdomain:   adminSub,
		FRPPublicAddr:    strings.TrimSpace(frpPublicAddr),
		FRPBindPort:      7000,
		FRPVhostHTTPPort: 18080,
		SSHTunnelPort:    sshPublicPort,
		FRPAuthToken:     RandomHex(24),
		CookieSecret:     RandomHex(32),
		Tenants: []Tenant{
			{
				ID:              OwnerTenantID,
				Role:            RoleAdmin,
				Username:        user,
				PasswordHash:    string(hash),
				SessionGen:      1,
				SubdomainPrefix: strings.ToLower(strings.TrimSpace(subdomainPrefix)),
				TunnelToken:     RandomHex(24),
				SSHTunnelUser:   "tunnel",
				QuotaGiB:        0,
				QuotaMonth:      CurrentMonth(),
				Enabled:         true,
				WebServices:     []WebService{},
				TCPServices:     []TCPService{},
				IPAllowlist:     []IPAllowEntry{},
			},
		},
	}
	applyDefaults(&c)
	s.cfg = c
	if err := s.saveLocked(); err != nil {
		return nil, "", err
	}
	return s, generatedPass, nil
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

// SaveQuotaUsage persists tenant monthly byte counters without bumping config.Version.
func (s *Store) SaveQuotaUsage(usage map[string]int64, month string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := false
	for i := range s.cfg.Tenants {
		t := &s.cfg.Tenants[i]
		if t.QuotaMonth != month {
			t.QuotaMonth = month
			changed = true
		}
		if b, ok := usage[t.ID]; ok && b != t.UsedBytes {
			t.UsedBytes = b
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return s.saveLocked()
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
	if c.Tenants != nil {
		out.Tenants = make([]Tenant, len(c.Tenants))
		for i, t := range c.Tenants {
			tc := t
			if t.WebServices != nil {
				tc.WebServices = make([]WebService, len(t.WebServices))
				copy(tc.WebServices, t.WebServices)
			}
			if t.TCPServices != nil {
				tc.TCPServices = make([]TCPService, len(t.TCPServices))
				copy(tc.TCPServices, t.TCPServices)
			}
			if t.IPAllowlist != nil {
				tc.IPAllowlist = make([]IPAllowEntry, len(t.IPAllowlist))
				copy(tc.IPAllowlist, t.IPAllowlist)
			}
			out.Tenants[i] = tc
		}
	}
	return out
}

// ValidateTenantID validates a new tenant ID.
func ValidateTenantID(id string) error {
	id = strings.ToLower(strings.TrimSpace(id))
	if !tenantIDRe.MatchString(id) {
		return fmt.Errorf("用户 ID 格式无效: %q（仅允许 2-22 位小写字母、数字和连字符）", id)
	}
	if id == OwnerTenantID || id == "admin" || id == "tunnel" || id == "root" {
		return fmt.Errorf("用户 ID %q 为系统保留名", id)
	}
	return nil
}

// ValidateSubdomain validates a DNS label for a service subdomain.
func ValidateSubdomain(sub string) error {
	sub = strings.ToLower(strings.TrimSpace(sub))
	if !subdomainRe.MatchString(sub) {
		return fmt.Errorf("子域名格式无效: %q（仅允许小写字母、数字和连字符）", sub)
	}
	return nil
}

// ValidateWebService validates a WebService entry across all tenants.
func ValidateWebService(c Config, t Tenant, ws WebService, excludeID string) error {
	if strings.TrimSpace(ws.Name) == "" {
		return errors.New("服务名称不能为空")
	}
	if err := ValidateSubdomain(ws.Subdomain); err != nil {
		return err
	}
	fullSub := TenantFullSubdomain(t, ws)
	if err := ValidateSubdomain(fullSub); err != nil {
		return fmt.Errorf("完整子域名 %q 无效", fullSub)
	}
	if c.AdminSubdomain != "" && strings.EqualFold(fullSub, c.AdminSubdomain) {
		return fmt.Errorf("子域名 %q 与管理台保留子域冲突", fullSub)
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
	for _, other := range c.Tenants {
		for _, existing := range other.WebServices {
			if other.ID == t.ID && existing.ID == excludeID {
				continue
			}
			if strings.EqualFold(TenantFullSubdomain(other, existing), fullSub) {
				return fmt.Errorf("外网子域名 %q 已被占用", fullSub)
			}
		}
	}
	return nil
}

// ValidateTCPService validates a TCPService entry across all tenants.
func ValidateTCPService(c Config, tenantID string, ts TCPService, excludeID string) error {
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
	for _, other := range c.Tenants {
		for _, existing := range other.TCPServices {
			if other.ID == tenantID && existing.ID == excludeID {
				continue
			}
			if existing.VPSLocalPort == ts.VPSLocalPort {
				return fmt.Errorf("VPS 内部映射端口 %d 已被占用", ts.VPSLocalPort)
			}
			if ts.PublicPort > 0 && existing.PublicPort == ts.PublicPort {
				return fmt.Errorf("公网临时端口 %d 已被占用", ts.PublicPort)
			}
		}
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
