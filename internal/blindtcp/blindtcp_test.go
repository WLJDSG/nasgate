package blindtcp

import (
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"nasgate/internal/config"
	"nasgate/internal/quota"
)

func TestBlindTCPForwardAndQuota(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BASE_DOMAIN", "example.com")
	t.Setenv("ADMIN_PASS", "StrongPass123!")

	store, err := config.LoadOrInit(dir)
	if err != nil {
		t.Fatal(err)
	}

	backLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backLn.Close()
	backPort := backLn.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := backLn.Accept()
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
		c.Tenants = append(c.Tenants, config.Tenant{
			ID: "bob", Role: config.RoleUser, Username: "bob",
			E2EE: true, E2EESSHLocalPort: backPort, E2EESSHPublicPort: pubPort,
			QuotaGiB: 1, QuotaMonth: config.CurrentMonth(), Enabled: true,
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

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", pubPort), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	msg := "SSH-2.0-Encrypted"
	if _, err := conn.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != msg {
		t.Fatalf("got %q want %q", string(buf), msg)
	}
	if tr.UsedBytes("bob") < int64(len(msg)) {
		t.Fatalf("expected metered bytes for bob, got %d", tr.UsedBytes("bob"))
	}
}
