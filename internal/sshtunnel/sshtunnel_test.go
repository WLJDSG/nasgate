package sshtunnel

import (
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"nasgate/internal/config"
)

func TestZeroShellSSHTunnel(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BASE_DOMAIN", "example.com")
	t.Setenv("ADMIN_PASS", "StrongPass123!")

	store, err := config.LoadOrInit(dir)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := EnsureClientKeypair(dir, false)
	if err != nil {
		t.Fatal(err)
	}

	// Start a loopback TCP echo server
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	echoPort := echoLn.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	_, err = store.Update(func(c *config.Config) error {
		c.SSHTunnelPublicKey = pub
		c.TCPServices = []config.TCPService{
			{
				ID:           "echo",
				Name:         "Echo",
				TargetHost:   "127.0.0.1",
				TargetPort:   echoPort,
				VPSLocalPort: echoPort,
				Enabled:      true,
			},
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	srv, err := New(store, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr, err := srv.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	privBytes, err := os.ReadFile(filepath.Join(dir, "navicat_id_ed25519"))
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.ParsePrivateKey(privBytes)
	if err != nil {
		t.Fatal(err)
	}

	client, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User:            "tunnel",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatalf("ssh dial failed: %v", err)
	}
	defer client.Close()

	// 1. Shell/session must be rejected
	if _, err := client.NewSession(); err == nil {
		t.Fatalf("expected shell session to be prohibited")
	}

	// 2. Non-allowlisted port must be rejected
	if conn, err := client.Dial("tcp", "127.0.0.1:22"); err == nil {
		conn.Close()
		t.Fatalf("expected non-allowlisted target to be rejected")
	}

	// 3. Non-loopback host must be rejected
	if conn, err := client.Dial("tcp", "10.0.0.1:3306"); err == nil {
		conn.Close()
		t.Fatalf("expected non-loopback target to be rejected")
	}

	// 4. Allowlisted loopback port must forward cleanly
	conn, err := client.Dial("tcp", net.JoinHostPort("127.0.0.1", itoa(echoPort)))
	if err != nil {
		t.Fatalf("expected allowlisted forward to succeed, got: %v", err)
	}
	defer conn.Close()
	msg := "hello-navicat"
	if _, err := conn.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != msg {
		t.Fatalf("echo mismatch: got %q want %q", string(buf), msg)
	}
}

func itoa(n int) string {
	return net.JoinHostPort("", string(rune(0)))[:0] + intToStr(n)
}

func intToStr(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
