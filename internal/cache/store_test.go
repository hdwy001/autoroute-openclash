package cache

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func testTTLs() TTLConfig {
	return TTLConfig{
		Direct:          12 * time.Hour,
		ProxyInitial:    30 * time.Minute,
		ProxyConfirmed:  6 * time.Hour,
		Unknown:         60 * time.Second,
		DNSError:        30 * time.Second,
		StaleWhileReval: 5 * time.Minute,
		JitterRatio:     0, // deterministic in unit tests
	}
}

func TestStateMachineAndTTLEscalation(t *testing.T) {
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	st := NewStore(100, testTTLs(), nil)
	st.SetClock(func() time.Time { return now })
	st.SetContext("wan-v1", 1)

	k := Key{FQDN: "blocked.example.com", Profile: "tcp:443", NetFingerprint: "wan-v1", PolicyVersion: 1}

	// Unverified path must NOT become PROXY_OK
	e0 := st.RecordTransition(k, StateProxyOK, ProbeEvidence{PathVerified: false, DirectStage: "TCP_FAIL", ProxyStage: "OK"})
	if e0.State != StateUnknown {
		t.Fatalf("expected unverified PROXY_OK to downgrade to UNKNOWN, got %s", e0.State)
	}

	// First verified PROXY_OK gets initial 30m TTL
	e1 := st.RecordTransition(k, StateProxyOK, ProbeEvidence{PathVerified: true, DirectStage: "TCP_FAIL", ProxyStage: "OK"})
	if e1.State != StateProxyOK || e1.ConsecutiveProxyOK != 1 {
		t.Fatalf("expected PROXY_OK consec=1, got %+v", e1)
	}
	if got := e1.ExpiresAt.Sub(now); got != 30*time.Minute {
		t.Fatalf("expected 30m initial proxy TTL, got %v", got)
	}

	// Second consecutive PROXY_OK extends TTL to 6h
	e2 := st.RecordTransition(k, StateProxyOK, ProbeEvidence{PathVerified: true, DirectStage: "TCP_FAIL", ProxyStage: "OK"})
	if e2.ConsecutiveProxyOK != 2 {
		t.Fatalf("expected consec=2, got %d", e2.ConsecutiveProxyOK)
	}
	if got := e2.ExpiresAt.Sub(now); got != 6*time.Hour {
		t.Fatalf("expected 6h confirmed proxy TTL, got %v", got)
	}

	// Within 5m SWR window after expiry: UsableStale = true
	now = now.Add(6*time.Hour + 2*time.Minute)
	res := st.Get(k)
	if !res.Found || res.Fresh || !res.UsableStale || !res.NeedsReval {
		t.Fatalf("expected usable stale within 5m SWR, got %+v", res)
	}

	// Past SWR window: no longer usable
	now = now.Add(4 * time.Minute)
	res2 := st.Get(k)
	if res2.UsableStale || res2.Fresh {
		t.Fatalf("expected expired past SWR, got %+v", res2)
	}
}

func TestNetworkChangeAndLRUEvictionRevoke(t *testing.T) {
	var mu sync.Mutex
	var revoked []string
	st := NewStore(2, testTTLs(), func(fqdn string, prev State, reason string) {
		mu.Lock()
		revoked = append(revoked, fqdn+":"+reason)
		mu.Unlock()
	})
	st.SetContext("wan-A", 1)

	ev := ProbeEvidence{PathVerified: true, DirectStage: "OK"}
	st.RecordTransition(Key{FQDN: "a.example.com", Profile: "tcp:443", NetFingerprint: "wan-A", PolicyVersion: 1}, StateDirectOK, ev)
	st.RecordTransition(Key{FQDN: "b.example.com", Profile: "tcp:443", NetFingerprint: "wan-A", PolicyVersion: 1}, StateDirectOK, ev)
	// Adding 3rd entry evicts a.example.com and triggers revoke
	st.RecordTransition(Key{FQDN: "c.example.com", Profile: "tcp:443", NetFingerprint: "wan-A", PolicyVersion: 1}, StateDirectOK, ev)

	mu.Lock()
	if len(revoked) != 1 || revoked[0] != "a.example.com:lru_evicted" {
		t.Fatalf("expected a.example.com lru_evicted, got %v", revoked)
	}
	mu.Unlock()

	// Switching WAN fingerprint revokes remaining entries immediately
	rev := st.SetContext("wan-B", 1)
	if len(rev) != 2 {
		t.Fatalf("expected 2 entries revoked on network change, got %v", rev)
	}
	if st.Len() != 0 {
		t.Fatalf("expected empty store after network switch, got %d", st.Len())
	}
}

func TestSnapshotIntegrityAndClockGuard(t *testing.T) {
	now := time.Date(2026, 12, 18, 1, 0, 0, 0, time.UTC)
	st := NewStore(100, testTTLs(), nil)
	st.SetClock(func() time.Time { return now })
	st.SetContext("wan-A", 1)
	st.RecordTransition(Key{FQDN: "ok.example.com", Profile: "tcp:443", NetFingerprint: "wan-A", PolicyVersion: 1}, StateDirectOK, ProbeEvidence{PathVerified: true})

	snapPath := filepath.Join(t.TempDir(), "snapshot.json")
	saved, err := st.SaveSnapshot(snapPath, 512*1024, 30*time.Minute, false)
	if err != nil || !saved {
		t.Fatalf("SaveSnapshot failed: saved=%v err=%v", saved, err)
	}

	// Unsynced clock refuses to trust persisted TTLs
	st2 := NewStore(100, testTTLs(), nil)
	st2.SetClock(func() time.Time { return now })
	if _, err := st2.LoadSnapshot(snapPath, false, "wan-A", 1); err == nil {
		t.Fatalf("expected error when clockSynced=false")
	}

	// Synced clock + matching context loads cleanly
	n, err := st2.LoadSnapshot(snapPath, true, "wan-A", 1)
	if err != nil || n != 1 {
		t.Fatalf("expected 1 loaded entry, got n=%d err=%v", n, err)
	}

	// Corrupted file is rejected cleanly
	if err := os.WriteFile(snapPath, []byte(`{"schema_version":1,"entries_sha256":"bad","entries":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := st2.LoadSnapshot(snapPath, true, "wan-A", 1); err == nil {
		t.Fatalf("expected checksum mismatch error on tampered snapshot")
	}
}
