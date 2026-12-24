package sshtunnel

import (
	"fmt"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"nasgate/internal/config"
	"nasgate/internal/quota"
)

func startEchoServer(t *testing.T) (int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, func() { _ = ln.Close() }
}

func TestMultiTenantZeroShellSSHTunnel(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BASE_DOMAIN", "example.com")
	t.Setenv("ADMIN_PASS", "StrongPass123!")

	store, err := config.LoadOrInit(dir)
	if err != nil {
		t.Fatal(err)
	}
	ownerPub, err := EnsureTenantKeypair(dir, "owner", false)
	if err != nil {
		t.Fatal(err)
	}
	alicePub, err := EnsureTenantKeypair(dir, "alice", false)
	if err != nil {
		t.Fatal(err)
	}

	ownerPort, stopOwner := startEchoServer(t)
	defer stopOwner()
	alicePort, stopAlice := startEchoServer(t)
	defer stopAlice()

	_, err = store.Update(func(c *config.Config) error {
		c.Tenants[0].SSHTunnelPublicKey = ownerPub
		c.Tenants[0].TCPServices = []config.TCPService{
			{ID: "owner-db", Name: "Owner DB", TargetHost: "127.0.0.1", TargetPort: ownerPort, VPSLocalPort: ownerPort, Enabled: true},
		}
		c.Tenants = append(c.Tenants, config.Tenant{
			ID: "alice", Role: config.RoleUser, Username: "alice",
			SSHTunnelUser: "alice", SSHTunnelPublicKey: alicePub,
			QuotaGiB: 1, QuotaMonth: config.CurrentMonth(), Enabled: true,
			TCPServices: []config.TCPService{
				{ID: "alice-db", Name: "Alice DB", TargetHost: "127.0.0.1", TargetPort: alicePort, VPSLocalPort: alicePort, Enabled: true},
			},
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	tr := quota.New(store)
	srv, err := New(store, tr, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr, err := srv.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// Connect as alice
	alicePriv, err := loadKey(config.TenantSSHKeyPath(dir, "alice"))
	if err != nil {
		t.Fatal(err)
	}
	client, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User:            "alice",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(alicePriv)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatalf("alice ssh dial failed: %v", err)
	}
	defer client.Close()

	// 1. Shell rejected
	if _, err := client.NewSession(); err == nil {
		t.Fatalf("expected shell session to be prohibited")
	}
	// 2. Alice attempting to access owner's DB port -> REJECTED!
	if conn, err := client.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", ownerPort)); err == nil {
		conn.Close()
		t.Fatalf("expected cross-tenant forward to owner port to be rejected")
	}
	// 3. Alice accessing her own DB port -> ALLOWED & METERED!
	conn, err := client.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", alicePort))
	if err != nil {
		t.Fatalf("expected alice forward to succeed: %v", err)
	}
	msg := "hello-alice"
	if _, err := conn.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if string(buf) != msg {
		t.Fatalf("echo mismatch: got %q want %q", string(buf), msg)
	}
	if tr.UsedBytes("alice") < int64(len(msg)) {
		t.Fatalf("expected alice traffic to be metered, got %d", tr.UsedBytes("alice"))
	}
}

func loadKey(path string) (ssh.Signer, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ssh.ParsePrivateKey(b)
}
