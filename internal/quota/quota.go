package quota

import (
	"sync"
	"time"

	"nasgate/internal/config"
)

const GiB = int64(1024 * 1024 * 1024)

// Tracker maintains per-tenant monthly outbound traffic counters with automatic month rollover.
type Tracker struct {
	store *config.Store
	nowFn func() time.Time

	mu     sync.RWMutex
	month  string
	usage  map[string]int64
	stopCh chan struct{}
}

// New initializes a Tracker seeded from Store's persisted monthly usage.
func New(store *config.Store) *Tracker {
	t := &Tracker{
		store:  store,
		nowFn:  time.Now,
		usage:  make(map[string]int64),
		stopCh: make(chan struct{}),
	}
	cur := t.nowFn().Format("2006-01")
	t.month = cur
	cfg := store.Snapshot()
	for _, ten := range cfg.Tenants {
		if ten.QuotaMonth == cur {
			t.usage[ten.ID] = ten.UsedBytes
		} else {
			t.usage[ten.ID] = 0
		}
	}
	return t
}

// Start begins periodic persistence of usage counters every 30 seconds.
func (t *Tracker) Start() {
	go func() {
		tk := time.NewTicker(30 * time.Second)
		defer tk.Stop()
		for {
			select {
			case <-t.stopCh:
				return
			case <-tk.C:
				t.Flush()
			}
		}
	}()
}

// Stop stops the background flusher and persists final counts.
func (t *Tracker) Stop() {
	close(t.stopCh)
	t.Flush()
}

// Add records outbound bytes for a tenant, rolling over cleanly on a new month.
func (t *Tracker) Add(tenantID string, n int64) {
	if tenantID == "" || n <= 0 {
		return
	}
	cur := t.nowFn().Format("2006-01")
	t.mu.Lock()
	if cur != t.month {
		t.month = cur
		t.usage = make(map[string]int64)
	}
	t.usage[tenantID] += n
	t.mu.Unlock()
}

// UsedBytes returns the current month's recorded outbound bytes for tenantID.
func (t *Tracker) UsedBytes(tenantID string) int64 {
	cur := t.nowFn().Format("2006-01")
	t.mu.Lock()
	defer t.mu.Unlock()
	if cur != t.month {
		t.month = cur
		t.usage = make(map[string]int64)
	}
	return t.usage[tenantID]
}

// ResetTenant resets a tenant's recorded monthly traffic to zero and persists immediately.
func (t *Tracker) ResetTenant(tenantID string) {
	cur := t.nowFn().Format("2006-01")
	t.mu.Lock()
	if cur != t.month {
		t.month = cur
		t.usage = make(map[string]int64)
	}
	t.usage[tenantID] = 0
	t.mu.Unlock()
	t.Flush()
}

// IsExceeded reports whether tenantID has reached or exceeded its monthly QuotaGiB.
// A QuotaGiB of 0 (or negative) means unlimited.
func (t *Tracker) IsExceeded(tenantID string) bool {
	cfg := t.store.Snapshot()
	ten, _ := cfg.FindTenantByID(tenantID)
	if ten == nil {
		return true
	}
	if ten.QuotaGiB <= 0 {
		return false
	}
	limit := int64(ten.QuotaGiB * float64(GiB))
	return t.UsedBytes(tenantID) >= limit
}

// Flush writes current counters into config.json without bumping config.Version.
func (t *Tracker) Flush() {
	t.mu.RLock()
	month := t.month
	cp := make(map[string]int64, len(t.usage))
	for k, v := range t.usage {
		cp[k] = v
	}
	t.mu.RUnlock()
	_ = t.store.SaveQuotaUsage(cp, month)
}
