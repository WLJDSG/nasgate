package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestTOTPRoundtrip(t *testing.T) {
	sec := GenerateTOTPSecret()
	now := time.Unix(1700000000, 0)
	code, err := ComputeTOTP(sec, now)
	if err != nil {
		t.Fatalf("ComputeTOTP failed: %v", err)
	}
	if len(code) != 6 {
		t.Fatalf("expected 6 digit code, got %q", code)
	}
	if !VerifyTOTP(sec, code, now) {
		t.Fatalf("expected code %q to verify", code)
	}
	if !VerifyTOTP(sec, code, now.Add(25*time.Second)) {
		t.Fatalf("expected ±1 step skew to verify")
	}
	if VerifyTOTP(sec, "000000", now) && code != "000000" {
		t.Fatalf("unexpected verification of invalid code")
	}
}

func TestLegacyV1Migration(t *testing.T) {
	dir := t.TempDir()
	legacy := `{
  "version": 4,
  "base_domain": "example.com",
  "admin_subdomain": "admin",
  "tunnel_token": "tok-v1",
  "session_gen": 2,
  "admin_user": "HHDKS",
  "admin_pass_hash": "$2a$10$dummyhashdummyhashdummyhashdummyhashdummyhashdummyha",
  "ssh_tunnel_user": "tunnel",
  "web_services": [{"id":"seerr","name":"Seerr","subdomain":"seerr","target_host":"192.168.1.2","target_port":5055,"target_scheme":"http","require_auth":true,"enabled":true}],
  "tcp_services": [{"id":"mysql","name":"MySQL","target_host":"192.168.1.2","target_port":3306,"vps_local_port":13306,"public_port":20306,"allow_direct_ip":true,"enabled":true}]
}`
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := LoadOrInit(dir)
	if err != nil {
		t.Fatalf("LoadOrInit migration failed: %v", err)
	}
	snap := s.Snapshot()
	if len(snap.Tenants) != 1 {
		t.Fatalf("expected 1 migrated tenant, got %d", len(snap.Tenants))
	}
	owner := snap.Tenants[0]
	if owner.ID != OwnerTenantID || owner.Role != RoleAdmin || owner.Username != "HHDKS" || owner.TunnelToken != "tok-v1" {
		t.Fatalf("unexpected migrated owner: %+v", owner)
	}
	if len(owner.WebServices) != 1 || len(owner.TCPServices) != 1 {
		t.Fatalf("services lost during migration")
	}
	if snap.FRPAuthToken == "" {
		t.Fatalf("expected FRPAuthToken to be generated during migration")
	}
}

func TestMultiTenantUniqueness(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BASE_DOMAIN", "example.com")
	t.Setenv("ADMIN_PASS", "StrongPass123!")

	s, err := LoadOrInit(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.Update(func(c *Config) error {
		c.Tenants[0].WebServices = []WebService{
			{ID: "nas", Name: "Owner NAS", Subdomain: "nas", TargetHost: "127.0.0.1", TargetPort: 5000, TargetScheme: "http", Enabled: true},
		}
		c.Tenants[0].TCPServices = []TCPService{
			{ID: "mysql", Name: "Owner MySQL", TargetHost: "127.0.0.1", TargetPort: 3306, VPSLocalPort: 13306, PublicPort: 20306, Enabled: true},
		}
		c.Tenants = append(c.Tenants, Tenant{
			ID: "alice", Role: RoleUser, Username: "alice", SubdomainPrefix: "alice-", Enabled: true,
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg := s.Snapshot()
	alice, _ := cfg.FindTenantByID("alice")
	// Alice's "nas" becomes "alice-nas" -> allowed!
	if err := ValidateWebService(cfg, *alice, WebService{Name: "Alice NAS", Subdomain: "nas", TargetHost: "127.0.0.1", TargetPort: 5000}, ""); err != nil {
		t.Fatalf("expected alice-nas to be allowed, got %v", err)
	}
	// Alice trying to reuse owner's VPSLocalPort -> rejected!
	if err := ValidateTCPService(cfg, "alice", TCPService{Name: "Bad DB", TargetHost: "127.0.0.1", TargetPort: 3306, VPSLocalPort: 13306}, ""); err == nil {
		t.Fatalf("expected duplicate VPSLocalPort across tenants to be rejected")
	}
}

func TestRootAdminHost(t *testing.T) {
	if got := AdminHost("", "hhdks.top"); got != "hhdks.top" {
		t.Fatalf("expected hhdks.top, got %q", got)
	}
	if got := AdminHost("@", "hhdks.top"); got != "hhdks.top" {
		t.Fatalf("expected hhdks.top for @, got %q", got)
	}
	if got := AdminHost("admin", "hhdks.top"); got != "admin.hhdks.top" {
		t.Fatalf("expected admin.hhdks.top, got %q", got)
	}
	dir := t.TempDir()
	t.Setenv("BASE_DOMAIN", "hhdks.top")
	t.Setenv("ADMIN_SUBDOMAIN", "")
	t.Setenv("ADMIN_PASS", "StrongPass123!")
	s, err := LoadOrInit(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := s.Snapshot().AdminSubdomain; got != "" {
		t.Fatalf("expected empty AdminSubdomain to be preserved, got %q", got)
	}
}
