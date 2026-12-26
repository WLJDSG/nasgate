package server

import (
	"bufio"
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"nasgate/internal/config"
	"nasgate/internal/quota"
)

func TestFRPPluginTenantIsolation(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BASE_DOMAIN", "example.com")
	t.Setenv("ADMIN_PASS", "StrongPass123!")

	store, err := config.LoadOrInit(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.Update(func(c *config.Config) error {
		c.Tenants[0].TunnelToken = "owner-tok"
		c.Tenants[0].WebServices = []config.WebService{
			{ID: "seerr", Subdomain: "seerr", TargetHost: "127.0.0.1", TargetPort: 5055, Enabled: true},
		}
		c.Tenants[0].TCPServices = []config.TCPService{
			{ID: "mysql", TargetHost: "127.0.0.1", TargetPort: 3306, VPSLocalPort: 13306, Enabled: true},
		}
		c.Tenants = append(c.Tenants, config.Tenant{
			ID: "alice", Role: config.RoleUser, Username: "alice", SubdomainPrefix: "alice-",
			TunnelToken: "alice-tok", QuotaGiB: 10, QuotaMonth: config.CurrentMonth(), Enabled: true,
			WebServices: []config.WebService{
				{ID: "nas", Subdomain: "nas", TargetHost: "127.0.0.1", TargetPort: 5000, Enabled: true},
			},
			TCPServices: []config.TCPService{
				{ID: "db", TargetHost: "127.0.0.1", TargetPort: 3306, VPSLocalPort: 14306, Enabled: true},
			},
		})
		c.Tenants = append(c.Tenants, config.Tenant{
			ID: "e2eeuser", Role: config.RoleUser, Username: "e2eeuser", SubdomainPrefix: "e2eeuser-",
			TunnelToken: "e2ee-tok", QuotaGiB: 10, QuotaMonth: config.CurrentMonth(), Enabled: true,
			E2EE: true, E2EEHTTPSPort: 19001, E2EESSHLocalPort: 19101, E2EESSHPublicPort: 20200,
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	app := New(store, quota.New(store), nil, nil, nil)
	h := app.Handler()

	call := func(op string, body map[string]any) bool {
		b, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, "/_nasgate/frp-plugin?op="+op, bytes.NewReader(b))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		var resp struct {
			Reject bool `json:"reject"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatalf("bad plugin response: %s", w.Body.String())
		}
		return resp.Reject
	}

	// Valid Login
	if call("Login", map[string]any{"content": map[string]any{"user": "alice", "metas": map[string]string{"tenant_token": "alice-tok"}}}) {
		t.Fatalf("expected valid alice login to be accepted")
	}
	// Wrong token Login
	if !call("Login", map[string]any{"content": map[string]any{"user": "alice", "metas": map[string]string{"tenant_token": "owner-tok"}}}) {
		t.Fatalf("expected mismatched token to be rejected")
	}
	// Alice registering her own domain -> accepted
	if call("NewProxy", map[string]any{"content": map[string]any{
		"user": map[string]any{"user": "alice", "metas": map[string]string{"tenant_token": "alice-tok"}},
		"proxy_type": "http", "custom_domains": []string{"alice-nas.example.com"},
	}}) {
		t.Fatalf("expected alice's own domain to be accepted")
	}
	// Alice trying to hijack owner's domain -> rejected
	if !call("NewProxy", map[string]any{"content": map[string]any{
		"user": map[string]any{"user": "alice", "metas": map[string]string{"tenant_token": "alice-tok"}},
		"proxy_type": "http", "custom_domains": []string{"seerr.example.com"},
	}}) {
		t.Fatalf("expected alice hijacking owner domain to be rejected")
	}
	// Alice trying to hijack owner's TCP port -> rejected
	if !call("NewProxy", map[string]any{"content": map[string]any{
		"user": map[string]any{"user": "alice", "metas": map[string]string{"tenant_token": "alice-tok"}},
		"proxy_type": "tcp", "remote_port": 13306,
	}}) {
		t.Fatalf("expected alice hijacking owner TCP port to be rejected")
	}
	// E2EE tenant registering assigned blind HTTPS & SSH ports -> accepted
	if call("NewProxy", map[string]any{"content": map[string]any{
		"user": map[string]any{"user": "e2eeuser", "metas": map[string]string{"tenant_token": "e2ee-tok"}},
		"proxy_type": "tcp", "remote_port": 19001,
	}}) {
		t.Fatalf("expected e2eeuser HTTPS blind port to be accepted")
	}
	if call("NewProxy", map[string]any{"content": map[string]any{
		"user": map[string]any{"user": "e2eeuser", "metas": map[string]string{"tenant_token": "e2ee-tok"}},
		"proxy_type": "tcp", "remote_port": 19101,
	}}) {
		t.Fatalf("expected e2eeuser SSH blind port to be accepted")
	}
	// E2EE tenant trying to register HTTP or arbitrary TCP port -> rejected
	if !call("NewProxy", map[string]any{"content": map[string]any{
		"user": map[string]any{"user": "e2eeuser", "metas": map[string]string{"tenant_token": "e2ee-tok"}},
		"proxy_type": "http", "custom_domains": []string{"e2eeuser-nas.example.com"},
	}}) {
		t.Fatalf("expected e2eeuser non-blind http proxy to be rejected")
	}
	if !call("NewProxy", map[string]any{"content": map[string]any{
		"user": map[string]any{"user": "e2eeuser", "metas": map[string]string{"tenant_token": "e2ee-tok"}},
		"proxy_type": "tcp", "remote_port": 13306,
	}}) {
		t.Fatalf("expected e2eeuser hijacking owner TCP port to be rejected")
	}
}

func TestClientConfigETag304(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BASE_DOMAIN", "example.com")
	t.Setenv("ADMIN_PASS", "StrongPass123!")

	store, err := config.LoadOrInit(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.Update(func(c *config.Config) error {
		c.Tenants[0].TunnelToken = "owner-tok"
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	app := New(store, quota.New(store), nil, nil, nil)
	h := app.Handler()

	// 1. Initial GET returns 200 and ETag
	req1 := httptest.NewRequest(http.MethodGet, "/api/client/config", nil)
	req1.Header.Set("Authorization", "Bearer owner-tok")
	w1 := httptest.NewRecorder()
	h.ServeHTTP(w1, req1)
	if w1.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w1.Code)
	}
	etag := w1.Header().Get("ETag")
	if etag == "" {
		t.Fatalf("expected non-empty ETag")
	}

	// 2. Conditional GET with matching ETag returns 304
	req2 := httptest.NewRequest(http.MethodGet, "/api/client/config", nil)
	req2.Header.Set("Authorization", "Bearer owner-tok")
	req2.Header.Set("If-None-Match", etag)
	w2 := httptest.NewRecorder()
	h.ServeHTTP(w2, req2)
	if w2.Code != http.StatusNotModified {
		t.Fatalf("expected 304, got %d", w2.Code)
	}

	// 3. Config update bumps version -> returns 200 with new ETag
	_, err = store.Update(func(c *config.Config) error {
		c.Tenants[0].WebServices = append(c.Tenants[0].WebServices, config.WebService{
			ID: "svc1", Subdomain: "svc1", TargetHost: "127.0.0.1", TargetPort: 8080, Enabled: true,
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	req3 := httptest.NewRequest(http.MethodGet, "/api/client/config", nil)
	req3.Header.Set("Authorization", "Bearer owner-tok")
	req3.Header.Set("If-None-Match", etag)
	w3 := httptest.NewRecorder()
	h.ServeHTTP(w3, req3)
	if w3.Code != http.StatusOK {
		t.Fatalf("expected 200 after version bump, got %d", w3.Code)
	}
	if w3.Header().Get("ETag") == etag {
		t.Fatalf("expected new ETag after version bump")
	}
}

type hijackableRecorder struct {
	*httptest.ResponseRecorder
	conn net.Conn
}

func (hr *hijackableRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return hr.conn, bufio.NewReadWriter(bufio.NewReader(hr.conn), bufio.NewWriter(hr.conn)), nil
}

func TestMeteringWriterHijack(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BASE_DOMAIN", "example.com")
	t.Setenv("ADMIN_PASS", "StrongPass123!")

	store, err := config.LoadOrInit(dir)
	if err != nil {
		t.Fatal(err)
	}
	tr := quota.New(store)
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	go func() {
		buf := make([]byte, 1024)
		_, _ = c2.Read(buf)
	}()

	mw := &meteringWriter{
		ResponseWriter: &hijackableRecorder{ResponseRecorder: httptest.NewRecorder(), conn: c1},
		tracker:        tr,
		tenantID:       config.OwnerTenantID,
	}
	conn, rw, err := mw.Hijack()
	if err != nil {
		t.Fatalf("Hijack failed: %v", err)
	}
	payload := []byte("websocket-frame-bytes")
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	if got := tr.UsedBytes(config.OwnerTenantID); got != int64(len(payload)) {
		t.Fatalf("expected %d metered bytes, got %d", len(payload), got)
	}
	_ = rw
}
