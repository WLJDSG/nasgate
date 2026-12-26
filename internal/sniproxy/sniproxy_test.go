package sniproxy

import (
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"

	"nasgate/internal/config"
	"nasgate/internal/quota"
)

func TestPeekClientHelloAndBlindRouting(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	go func() {
		tc := tls.Client(c1, &tls.Config{
			ServerName:         "alice-nas.example.com",
			NextProtos:         []string{"acme-tls/1", "h2"},
			InsecureSkipVerify: true,
		})
		_ = tc.SetDeadline(time.Now().Add(2 * time.Second))
		_ = tc.Handshake()
	}()

	sni, alpns, replay, err := PeekClientHello(c2)
	if err != nil {
		t.Fatalf("PeekClientHello failed: %v", err)
	}
	if sni != "alice-nas.example.com" {
		t.Fatalf("expected SNI alice-nas.example.com, got %q", sni)
	}
	if len(alpns) < 1 || alpns[0] != "acme-tls/1" {
		t.Fatalf("expected acme-tls/1 ALPN, got %v", alpns)
	}
	if len(replay) < 40 {
		t.Fatalf("expected replay bytes, got %d", len(replay))
	}
}

func TestE2EEBlindPassthroughAndQuota(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BASE_DOMAIN", "example.com")
	t.Setenv("ADMIN_PASS", "StrongPass123!")

	store, err := config.LoadOrInit(dir)
	if err != nil {
		t.Fatal(err)
	}

	e2eeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer e2eeLn.Close()
	e2eePort := e2eeLn.Addr().(*net.TCPAddr).Port

	gotE2EE := make(chan int, 1)
	go func() {
		c, err := e2eeLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 4096)
		n, _ := c.Read(buf)
		_, _ = c.Write([]byte("ENCRYPTED-REPLY"))
		gotE2EE <- n
	}()

	defLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer defLn.Close()

	_, err = store.Update(func(c *config.Config) error {
		c.Tenants = append(c.Tenants, config.Tenant{
			ID: "alice", Role: config.RoleUser, Username: "alice",
			SubdomainPrefix: "alice-", E2EE: true, E2EEHTTPSPort: e2eePort,
			QuotaGiB: 1, QuotaMonth: config.CurrentMonth(), Enabled: true,
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	tr := quota.New(store)
	srv := New(store, tr, "127.0.0.1:0", defLn.Addr().String(), nil)
	addr, err := srv.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	tc := tls.Client(conn, &tls.Config{ServerName: "alice-app.example.com", InsecureSkipVerify: true})
	_ = tc.SetDeadline(time.Now().Add(2 * time.Second))
	_ = tc.Handshake() // expected to fail because mock backend sends raw bytes

	select {
	case n := <-gotE2EE:
		if n < 40 {
			t.Fatalf("expected full ClientHello forwarded to E2EE backend, got %d bytes", n)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for E2EE blind passthrough")
	}

	time.Sleep(50 * time.Millisecond)
	if tr.UsedBytes("alice") <= 0 {
		t.Fatalf("expected encrypted outbound bytes to be metered for alice, got %d", tr.UsedBytes("alice"))
	}

	// Exceed quota -> future connections dropped immediately
	tr.Add("alice", 2*quota.GiB)
	conn2, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err == nil {
		_ = conn2.SetDeadline(time.Now().Add(500 * time.Millisecond))
		tc2 := tls.Client(conn2, &tls.Config{ServerName: "alice-app.example.com", InsecureSkipVerify: true})
		_ = tc2.Handshake()
		buf := make([]byte, 8)
		n, rerr := conn2.Read(buf)
		conn2.Close()
		if n > 0 && rerr == nil {
			t.Fatalf("expected quota-exceeded E2EE connection to receive no data")
		}
	}
	_ = io.EOF
}

func TestDefaultRouteSendsProxyProtocolV1(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BASE_DOMAIN", "example.com")
	t.Setenv("ADMIN_PASS", "StrongPass123!")

	store, err := config.LoadOrInit(dir)
	if err != nil {
		t.Fatal(err)
	}

	defLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer defLn.Close()

	gotCh := make(chan []byte, 1)
	go func() {
		c, err := defLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 4096)
		n, _ := c.Read(buf)
		out := make([]byte, n)
		copy(out, buf[:n])
		gotCh <- out
	}()

	srv := New(store, quota.New(store), "127.0.0.1:0", defLn.Addr().String(), nil)
	addr, err := srv.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	tc := tls.Client(conn, &tls.Config{ServerName: "jellyfin.example.com", InsecureSkipVerify: true})
	_ = tc.SetDeadline(time.Now().Add(2 * time.Second))
	_ = tc.Handshake()

	select {
	case data := <-gotCh:
		s := string(data)
		const prefix = "PROXY TCP4 127.0.0.1 127.0.0.1 "
		if len(s) < len(prefix)+10 || s[:len(prefix)] != prefix {
			t.Fatalf("expected PROXY v1 TCP4 header, got %q", s)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for default route backend data")
	}
}
