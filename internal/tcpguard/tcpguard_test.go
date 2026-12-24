package tcpguard

import (
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"nasgate/internal/config"
)

func TestIPAllowlistGuard(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BASE_DOMAIN", "example.com")
	t.Setenv("ADMIN_PASS", "StrongPass123!")

	store, err := config.LoadOrInit(dir)
	if err != nil {
		t.Fatal(err)
	}

	// Pick a free loopback backend port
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

	// Pick a free public port
	tmpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pubPort := tmpLn.Addr().(*net.TCPAddr).Port
	tmpLn.Close()

	_, err = store.Update(func(c *config.Config) error {
		c.TCPServices = []config.TCPService{
			{
				ID:            "db",
				Name:          "DB",
				TargetHost:    "127.0.0.1",
				TargetPort:    backendPort,
				VPSLocalPort:  backendPort,
				PublicPort:    pubPort,
				AllowDirectIP: true,
				Enabled:       true,
			},
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	mgr := New(store, "127.0.0.1")
	mgr.Start()
	defer mgr.Stop()

	addr := fmt.Sprintf("127.0.0.1:%d", pubPort)

	// 1. Not allowlisted -> closed immediately with EOF
	c1, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err == nil {
		_ = c1.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		_, _ = c1.Write([]byte("ping"))
		buf := make([]byte, 4)
		n, rerr := c1.Read(buf)
		c1.Close()
		if n > 0 && rerr == nil {
			t.Fatalf("expected unauthorized IP to receive no data, got %q", string(buf[:n]))
		}
	}

	// 2. Allowlisted expired -> still blocked
	_, _ = store.Update(func(c *config.Config) error {
		c.IPAllowlist = []config.IPAllowEntry{
			{IP: "127.0.0.1", ExpiresAt: time.Now().Add(-1 * time.Minute).Format(time.RFC3339)},
		}
		return nil
	})
	if mgr.IsIPAllowed("127.0.0.1", time.Now()) {
		t.Fatalf("expected expired allowlist entry to be rejected")
	}

	// 3. Allowlisted valid -> forwards cleanly
	_, _ = store.Update(func(c *config.Config) error {
		c.IPAllowlist = []config.IPAllowEntry{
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
