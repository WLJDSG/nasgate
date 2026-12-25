package frp

import (
	"strings"
	"testing"

	"nasgate/internal/config"
)

func TestRenderFRPSAndFRPC(t *testing.T) {
	srvCfg := config.Config{
		FRPBindPort:      7000,
		FRPVhostHTTPPort: 18080,
		FRPAuthToken:     "srv-tok",
	}
	frps := RenderFRPS(srvCfg, 18090)
	if !strings.Contains(frps, `proxyBindAddr = "127.0.0.1"`) {
		t.Fatalf("frps must bind proxies to 127.0.0.1")
	}
	if !strings.Contains(frps, "transport.tls.force = true") {
		t.Fatalf("frps must enforce transport.tls.force = true")
	}

	// Standard client config
	stdCfg := config.ClientConfig{
		Version:         1,
		TenantID:        "owner",
		FRPAuthToken:    "srv-tok",
		BaseDomain:      "example.com",
		SubdomainPrefix: "",
		WebServices: []config.WebService{
			{ID: "jellyfin", Subdomain: "jellyfin", TargetHost: "127.0.0.1", TargetPort: 8096, Enabled: true},
		},
	}
	frpcStd := RenderFRPC("1.2.3.4", 7000, "ten-tok", stdCfg, nil)
	if !strings.Contains(frpcStd, "transport.tls.enable = true") {
		t.Fatalf("frpc must use transport.tls.enable = true, got:\n%s", frpcStd)
	}
	if strings.Contains(frpcStd, "transport.tls.force") {
		t.Fatalf("frpc must NOT contain server-only transport.tls.force")
	}

	// E2EE client config
	e2eeCfg := config.ClientConfig{
		Version:          2,
		TenantID:         "alice",
		FRPAuthToken:     "srv-tok",
		BaseDomain:       "example.com",
		SubdomainPrefix:  "alice-",
		E2EE:             true,
		E2EEHTTPSPort:    19001,
		E2EESSHLocalPort: 19101,
	}
	frpcE2EE := RenderFRPC("1.2.3.4", 7000, "alice-tok", e2eeCfg, nil)
	if !strings.Contains(frpcE2EE, "localPort = 19443") || !strings.Contains(frpcE2EE, "remotePort = 19001") {
		t.Fatalf("E2EE frpc missing HTTPS blind proxy:\n%s", frpcE2EE)
	}
	if !strings.Contains(frpcE2EE, "localPort = 19222") || !strings.Contains(frpcE2EE, "remotePort = 19101") {
		t.Fatalf("E2EE frpc missing SSH blind proxy:\n%s", frpcE2EE)
	}
}
