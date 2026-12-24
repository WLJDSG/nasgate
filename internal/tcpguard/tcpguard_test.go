package tcpguard

import (
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"nasgate/internal/config"
	"nasgate/internal/quota"
)

func TestMultiTenantIPAllowlistGuard(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BASE_DOMAIN", "example.com")
	t.Setenv("ADMIN_PASS", "StrongPass123!")

	store, err := config.LoadOrInit(dir)
	if err != nil {
		t.Fatal(err)
	}

	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backendLn.Close()
	backendPort := backendLn.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := backendLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	tmpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pubPort := tmpLn.Addr().(*net.TCPAddr).Port
	tmpLn.Close()

	_, err = store.Update(func(c *config.Config) error {
		c.Tenants[0].IPAllowlist = []config.IPAllowEntry{
			{IP: "127.0.0.1", ExpiresAt: time.Now().Add(1 * time.Hour).Format(time.RFC3339)},
		}
		c.Tenants = append(c.Tenants, config.Tenant{
			ID: "alice", Role: config.RoleUser, Username: "alice", QuotaGiB: 1, QuotaMonth: config.CurrentMonth(), Enabled: true,
			TCPServices: []config.TCPService{
				{ID: "db", Name: "DB", TargetHost: "127.0.0.1", TargetPort: backendPort, VPSLocalPort: backendPort, PublicPort: pubPort, AllowDirectIP: true, Enabled: true},
			},
			IPAllowlist: []config.IPAllowEntry{},
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	tr := quota.New(store)
	mgr := New(store, tr, "127.0.0.1")
	mgr.Start()
	defer mgr.Stop()

	addr := fmt.Sprintf("127.0.0.1:%d", pubPort)

	// Owner's allowlist MUST NOT grant access to Alice's port
	if mgr.IsIPAllowed("alice", "127.0.0.1", time.Now()) {
		t.Fatalf("expected owner allowlist NOT to apply to alice")
	}

	// Add 127.0.0.1 to Alice's allowlist -> works & meters bytes
	_, _ = store.Update(func(c *config.Config) error {
		t, _ := c.FindTenantByID("alice")
		t.IPAllowlist = []config.IPAllowEntry{
			{IP: "127.0.0.1", ExpiresAt: time.Now().Add(1 * time.Hour).Format(time.RFC3339)},
		}
		return nil
	})
	c2, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("expected allowlisted dial to succeed: %v", err)
	}
	defer c2.Close()
	if _, err := c2.Write([]byte("pong")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c2, buf); err != nil {
		t.Fatalf("expected echoed bytes: %v", err)
	}
	if string(buf) != "pong" {
		t.Fatalf("got %q want pong", string(buf))
	}
}
