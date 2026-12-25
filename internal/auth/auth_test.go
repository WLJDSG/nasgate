package auth

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSessionSignVerify(t *testing.T) {
	now := time.Now()
	tok := SignSession("secret-1", "alice", "alice", "user", 3, now)
	info, ok := VerifySession("secret-1", tok, now.Add(time.Hour))
	if !ok || info.TenantID != "alice" || info.User != "alice" || info.Role != "user" || info.Gen != 3 {
		t.Fatalf("unexpected session info: %+v ok=%v", info, ok)
	}
	if _, ok := VerifySession("wrong", tok, now); ok {
		t.Fatalf("expected wrong secret to fail")
	}
	if _, ok := VerifySession("secret-1", tok, now.Add(SessionTTL+time.Second)); ok {
		t.Fatalf("expected expired session to fail")
	}
}

func TestSafeRedirect(t *testing.T) {
	cases := []struct {
		rd   string
		want string
	}{
		{"https://seerr.example.com/movies", "https://seerr.example.com/movies"},
		{"https://example.com/", "https://example.com/"},
		{"/relative", "/relative"},
		{"https://evil.com/phish", "/"},
		{"https://example.com.evil.com/", "/"},
		{"//evil.com/x", "/"},
	}
	for _, tc := range cases {
		got := SafeRedirect(tc.rd, "example.com", "/")
		if got != tc.want {
			t.Errorf("SafeRedirect(%q) = %q, want %q", tc.rd, got, tc.want)
		}
	}
}

func TestForwardAuthCrossTenantIsolationAndQuota(t *testing.T) {
	lookup := func(tenantID string) (string, int64, bool, bool) {
		switch tenantID {
		case "owner":
			return "sec", 1, true, false
		case "bob":
			return "sec", 1, true, true // quota exceeded
		default:
			return "sec", 0, false, false
		}
	}
	h := ForwardAuthHandler(lookup, "admin", "example.com")

	// Alice cookie attempting to access owner's service -> 302 login
	aliceTok := SignSession("sec", "alice", "alice", "user", 1, time.Now())
	req := httptest.NewRequest(http.MethodGet, "/_nasgate/auth?tenant=owner", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Host", "seerr.example.com")
	req.Header.Set("X-Forwarded-Uri", "/tv")
	req.AddCookie(&http.Cookie{Name: CookieName, Value: aliceTok})
	w := httptest.NewRecorder()
	h(w, req)
	if w.Code != http.StatusFound || !strings.HasPrefix(w.Header().Get("Location"), "https://admin.example.com/login?rd=") {
		t.Fatalf("expected cross-tenant redirect 302, got %d loc=%q", w.Code, w.Header().Get("Location"))
	}

	// Owner cookie accessing owner's service -> 200 OK
	ownerTok := SignSession("sec", "owner", "HHDKS", "admin", 1, time.Now())
	req2 := httptest.NewRequest(http.MethodGet, "/_nasgate/auth?tenant=owner", nil)
	req2.AddCookie(&http.Cookie{Name: CookieName, Value: ownerTok})
	w2 := httptest.NewRecorder()
	h(w2, req2)
	if w2.Code != http.StatusOK {
		t.Fatalf("expected 200 for owner, got %d", w2.Code)
	}

	// Quota exceeded tenant -> 403 Forbidden
	req3 := httptest.NewRequest(http.MethodGet, "/_nasgate/auth?tenant=bob", nil)
	w3 := httptest.NewRecorder()
	h(w3, req3)
	if w3.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for quota-exceeded tenant, got %d", w3.Code)
	}

	// Root domain portal (empty adminSub) redirects to https://example.com/login
	hRoot := ForwardAuthHandler(lookup, "", "example.com")
	req4 := httptest.NewRequest(http.MethodGet, "/_nasgate/auth?tenant=owner", nil)
	req4.Header.Set("X-Forwarded-Proto", "https")
	req4.Header.Set("X-Forwarded-Host", "jellyseerr.example.com")
	req4.Header.Set("X-Forwarded-Uri", "/")
	w4 := httptest.NewRecorder()
	hRoot(w4, req4)
	if w4.Code != http.StatusFound || !strings.HasPrefix(w4.Header().Get("Location"), "https://example.com/login?rd=") {
		t.Fatalf("expected root-domain redirect 302, got %d loc=%q", w4.Code, w4.Header().Get("Location"))
	}
}
