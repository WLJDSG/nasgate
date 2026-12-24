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
	tok := SignSession("secret-1", "admin", 3, now)
	if user, ok := VerifySession("secret-1", tok, 3, now.Add(time.Hour)); !ok || user != "admin" {
		t.Fatalf("expected valid session, got user=%q ok=%v", user, ok)
	}
	if _, ok := VerifySession("wrong", tok, 3, now); ok {
		t.Fatalf("expected wrong secret to fail")
	}
	if _, ok := VerifySession("secret-1", tok, 4, now); ok {
		t.Fatalf("expected mismatched session generation to fail")
	}
	if _, ok := VerifySession("secret-1", tok, 3, now.Add(SessionTTL+time.Second)); ok {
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

func TestForwardAuthHandler(t *testing.T) {
	h := ForwardAuthHandler("sec", 1, "admin", "example.com")

	// Unauthenticated -> 302 to login
	req := httptest.NewRequest(http.MethodGet, "/_nasgate/auth", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Host", "seerr.example.com")
	req.Header.Set("X-Forwarded-Uri", "/tv")
	w := httptest.NewRecorder()
	h(w, req)
	if w.Code != http.StatusFound {
		t.Fatalf("expected 302, got %d", w.Code)
	}
	loc := w.Header().Get("Location")
	if !strings.HasPrefix(loc, "https://admin.example.com/login?rd=") {
		t.Fatalf("unexpected redirect location: %q", loc)
	}

	// Authenticated -> 200 OK
	tok := SignSession("sec", "admin", 1, time.Now())
	req2 := httptest.NewRequest(http.MethodGet, "/_nasgate/auth", nil)
	req2.AddCookie(&http.Cookie{Name: CookieName, Value: tok})
	w2 := httptest.NewRecorder()
	h(w2, req2)
	if w2.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w2.Code)
	}
}
