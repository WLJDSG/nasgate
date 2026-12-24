package quota

import (
	"testing"
	"time"

	"nasgate/internal/config"
)

func TestQuotaAccumulationAndRollover(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BASE_DOMAIN", "example.com")
	t.Setenv("ADMIN_PASS", "StrongPass123!")

	store, err := config.LoadOrInit(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.Update(func(c *config.Config) error {
		c.Tenants = append(c.Tenants, config.Tenant{
			ID: "alice", Role: config.RoleUser, Username: "alice", QuotaGiB: 1, QuotaMonth: "2026-12", Enabled: true,
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	cur := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	tr := New(store)
	tr.nowFn = func() time.Time { return cur }
	tr.month = "2026-12"

	tr.Add("alice", 512*1024*1024)
	if tr.IsExceeded("alice") {
		t.Fatalf("expected 0.5 GiB < 1 GiB")
	}
	tr.Add("alice", 600*1024*1024)
	if !tr.IsExceeded("alice") {
		t.Fatalf("expected 1.08 GiB >= 1 GiB to exceed quota")
	}
	// Owner has QuotaGiB=0 (unlimited)
	tr.Add("owner", 10*GiB)
	if tr.IsExceeded("owner") {
		t.Fatalf("expected owner quota=0 to remain unlimited")
	}

	// Next month rollover resets usage
	cur = time.Date(2027, 1, 1, 0, 5, 0, 0, time.UTC)
	if tr.IsExceeded("alice") {
		t.Fatalf("expected month rollover to reset alice quota")
	}
	if got := tr.UsedBytes("alice"); got != 0 {
		t.Fatalf("expected 0 bytes after rollover, got %d", got)
	}
}
