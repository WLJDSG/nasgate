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

func TestSeedLoadAndSave(t *testing.T) {
	dir := t.TempDir()
	seed := `{"web_services":[{"id":"test","name":"Test","subdomain":"test","target_host":"127.0.0.1","target_port":8080,"target_scheme":"http","require_auth":true,"enabled":true}],"tcp_services":[{"id":"mysql","name":"MySQL","target_host":"127.0.0.1","target_port":3306,"vps_local_port":13306,"public_port":20306,"allow_direct_ip":true,"enabled":true}]}`
	if err := os.WriteFile(filepath.Join(dir, "seed.json"), []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BASE_DOMAIN", "example.com")
	t.Setenv("ADMIN_PASS", "StrongPass123!")

	s, err := LoadOrInit(dir)
	if err != nil {
		t.Fatalf("LoadOrInit: %v", err)
	}
	snap := s.Snapshot()
	if snap.BaseDomain != "example.com" {
		t.Fatalf("expected example.com, got %q", snap.BaseDomain)
	}
	if len(snap.WebServices) != 1 || len(snap.TCPServices) != 1 {
		t.Fatalf("seed did not populate services: web=%d tcp=%d", len(snap.WebServices), len(snap.TCPServices))
	}
	updated, err := s.Update(func(c *Config) error {
		c.WebServices[0].Enabled = false
		return nil
	})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if updated.Version != 2 {
		t.Fatalf("expected version 2, got %d", updated.Version)
	}
	// Reload from disk
	s2, err := LoadOrInit(dir)
	if err != nil {
		t.Fatalf("reload LoadOrInit: %v", err)
	}
	if s2.Snapshot().WebServices[0].Enabled {
		t.Fatalf("expected persisted Enabled=false")
	}
}
