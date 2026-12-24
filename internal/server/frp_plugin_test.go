package server

import (
	"bytes"
	"encoding/json"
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
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	app := New(store, quota.New(store), nil, nil)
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
}
