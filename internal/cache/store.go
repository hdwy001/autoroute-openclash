package cache

import (
	"container/list"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type State string

const (
	StateUnseen      State = "UNSEEN"
	StatePending     State = "PENDING"
	StateDirectOK    State = "DIRECT_OK"
	StateProxyOK     State = "PROXY_OK"
	StateUnknown     State = "UNKNOWN"
	StateUnsupported State = "UNSUPPORTED"
	StateSuspect     State = "SUSPECT"
	StateStale       State = "STALE"
)

type Key struct {
	FQDN           string `json:"fqdn"`
	Profile        string `json:"profile"`
	NetFingerprint string `json:"net_fingerprint"`
	PolicyVersion  uint64 `json:"policy_version"`
}

func (k Key) String() string {
	return fmt.Sprintf("%s|%s|%s|%d", k.FQDN, k.Profile, k.NetFingerprint, k.PolicyVersion)
}

// ProbeEvidence records structured diagnostic facts without storing URLs, cookies, or client IPs (§4.3, §8).
type ProbeEvidence struct {
	DNSStatus        string `json:"dns_status,omitempty"`     // OK, NXDOMAIN, SERVFAIL, TIMEOUT, SSRF_BLOCKED
	DirectStage      string `json:"direct_stage,omitempty"`   // OK, TCP_FAIL, TLS_FAIL, CERT_ERR, TIMEOUT, SKIPPED
	ProxyStage       string `json:"proxy_stage,omitempty"`    // OK, TCP_FAIL, TLS_FAIL, CERT_ERR, GROUP_INVALID, TIMEOUT, SKIPPED
	AddressFamily    string `json:"address_family,omitempty"` // ipv4, ipv6
	ProxyGroup       string `json:"proxy_group,omitempty"`
	ProxyExitChain   string `json:"proxy_exit_chain,omitempty"`
	ExitEpoch        uint64 `json:"exit_epoch,omitempty"`
	PathVerified     bool   `json:"path_verified"`
	ResolvedIPDiff   bool   `json:"resolved_ip_diff,omitempty"`
	ResourceLimited  bool   `json:"resource_limited,omitempty"`
	LatencyDirectMS  int64  `json:"latency_direct_ms,omitempty"`
	LatencyProxyMS   int64  `json:"latency_proxy_ms,omitempty"`
	Summary          string `json:"summary,omitempty"`
}

type Entry struct {
	Key                 Key           `json:"key"`
	State               State         `json:"state"`
	Evidence            ProbeEvidence `json:"evidence"`
	ConsecutiveProxyOK  int           `json:"consecutive_proxy_ok"`
	CreatedAt           time.Time     `json:"created_at"`
	UpdatedAt           time.Time     `json:"updated_at"`
	ExpiresAt           time.Time     `json:"expires_at"`
	StaleUntil          time.Time     `json:"stale_until"`
	AppliedGeneration   uint64        `json:"applied_generation"`
}

type TTLConfig struct {
	Direct         time.Duration
	ProxyInitial   time.Duration
	ProxyConfirmed time.Duration
	Unknown        time.Duration
	DNSError       time.Duration
	StaleWhileReval time.Duration
	JitterRatio    float64
}

type LookupResult struct {
	Entry         Entry
	Found         bool
	Fresh         bool
	UsableStale   bool
	NeedsReval    bool
}

type RevokeFunc func(fqdn string, prevState State, reason string)

type Store struct {
	mu           sync.RWMutex
	maxEntries   int
	ttls         TTLConfig
	nowFn        func() time.Time
	rng          *rand.Rand
	items        map[string]*list.Element
	lru          *list.List
	onRevoke     RevokeFunc
	dirty        bool
	lastSaveTime time.Time
	activeNetFP  string
	activePolVer uint64
}

type lruNode struct {
	keyStr string
	entry  Entry
}

func NewStore(maxEntries int, ttls TTLConfig, onRevoke RevokeFunc) *Store {
	if maxEntries <= 0 {
		maxEntries = 2000
	}
	if maxEntries > 5000 {
		maxEntries = 5000
	}
	return &Store{
		maxEntries: maxEntries,
		ttls:       ttls,
		nowFn:      time.Now,
		rng:        rand.New(rand.NewSource(time.Now().UnixNano())),
		items:      make(map[string]*list.Element, maxEntries),
		lru:        list.New(),
		onRevoke:   onRevoke,
	}
}

func (s *Store) SetClock(fn func() time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nowFn = fn
}

// SetContext updates the active network fingerprint & policy version.
// Changing network fingerprint immediately invalidates application of old dynamic rules (§4.2, §4.3).
func (s *Store) SetContext(netFP string, policyVer uint64) []string {
	s.mu.Lock()
	var revoked []string
	changed := (s.activeNetFP != "" && s.activeNetFP != netFP) || (s.activePolVer != 0 && s.activePolVer != policyVer)
	s.activeNetFP = netFP
	s.activePolVer = policyVer
	var callbacks []struct {
		fqdn  string
		state State
	}
	if changed {
		for el := s.lru.Front(); el != nil; {
			next := el.Next()
			node := el.Value.(*lruNode)
			if node.entry.Key.NetFingerprint != netFP || node.entry.Key.PolicyVersion != policyVer {
				if node.entry.State == StateDirectOK || node.entry.State == StateProxyOK {
					revoked = append(revoked, node.entry.Key.FQDN)
					callbacks = append(callbacks, struct {
						fqdn  string
						state State
					}{node.entry.Key.FQDN, node.entry.State})
				}
				delete(s.items, node.keyStr)
				s.lru.Remove(el)
				s.dirty = true
			}
			el = next
		}
	}
	cb := s.onRevoke
	s.mu.Unlock()

	if cb != nil {
		for _, item := range callbacks {
			cb(item.fqdn, item.state, "context_changed")
		}
	}
	return revoked
}

func (s *Store) Get(key Key) LookupResult {
	s.mu.Lock()
	defer s.mu.Unlock()

	el, ok := s.items[key.String()]
	if !ok {
		return LookupResult{Found: false}
	}
	s.lru.MoveToFront(el)
	entry := el.Value.(*lruNode).entry
	now := s.nowFn()

	if now.Before(entry.ExpiresAt) {
		return LookupResult{
			Entry: entry,
			Found: true,
			Fresh: true,
		}
	}

	// Same network + path verified + within stale-while-revalidate window (<= 5m)
	sameContext := (s.activeNetFP == "" || entry.Key.NetFingerprint == s.activeNetFP) &&
		(s.activePolVer == 0 || entry.Key.PolicyVersion == s.activePolVer)
	if sameContext && entry.Evidence.PathVerified && now.Before(entry.StaleUntil) &&
		(entry.State == StateDirectOK || entry.State == StateProxyOK) {
		entry.State = StateStale
		return LookupResult{
			Entry:       entry,
			Found:       true,
			Fresh:       false,
			UsableStale: true,
			NeedsReval:  true,
		}
	}

	return LookupResult{
		Entry:      entry,
		Found:      true,
		Fresh:      false,
		NeedsReval: true,
	}
}

// RecordTransition applies state machine rules from V2.1 §4.3.
func (s *Store) RecordTransition(key Key, targetState State, ev ProbeEvidence) Entry {
	s.mu.Lock()
	now := s.nowFn()
	kStr := key.String()

	var prev Entry
	var hasPrev bool
	if el, ok := s.items[kStr]; ok {
		prev = el.Value.(*lruNode).entry
		hasPrev = true
	}

	// Enforce safety invariants:
	// PROXY_OK requires verified path evidence; otherwise downgrade to UNKNOWN.
	if targetState == StateProxyOK && !ev.PathVerified {
		targetState = StateUnknown
		ev.Summary = "downgraded PROXY_OK to UNKNOWN: path unverified"
	}
	// Cert error or both-failed cannot become PROXY_OK.
	if ev.DirectStage == "CERT_ERR" || ev.ProxyStage == "CERT_ERR" {
		if targetState == StateProxyOK {
			targetState = StateUnknown
		}
	}

	consecProxy := 0
	if targetState == StateProxyOK {
		if hasPrev && (prev.State == StateProxyOK || prev.State == StateStale) {
			consecProxy = prev.ConsecutiveProxyOK + 1
		} else {
			consecProxy = 1
		}
	}

	ttl := s.computeTTL(targetState, ev, consecProxy)
	swr := s.ttls.StaleWhileReval
	if swr > 5*time.Minute {
		swr = 5 * time.Minute
	}
	if !ev.PathVerified || (targetState != StateDirectOK && targetState != StateProxyOK) {
		swr = 0
	}

	createdAt := now
	if hasPrev && !prev.CreatedAt.IsZero() {
		createdAt = prev.CreatedAt
	}

	entry := Entry{
		Key:                key,
		State:              targetState,
		Evidence:           ev,
		ConsecutiveProxyOK: consecProxy,
		CreatedAt:          createdAt,
		UpdatedAt:          now,
		ExpiresAt:          now.Add(ttl),
		StaleUntil:         now.Add(ttl + swr),
	}

	var evicted *Entry
	if el, ok := s.items[kStr]; ok {
		el.Value.(*lruNode).entry = entry
		s.lru.MoveToFront(el)
	} else {
		el := s.lru.PushFront(&lruNode{keyStr: kStr, entry: entry})
		s.items[kStr] = el
		if s.lru.Len() > s.maxEntries {
			back := s.lru.Back()
			if back != nil {
				old := back.Value.(*lruNode)
				delete(s.items, old.keyStr)
				s.lru.Remove(back)
				cp := old.entry
				evicted = &cp
			}
		}
	}
	s.dirty = true
	cb := s.onRevoke
	s.mu.Unlock()

	if evicted != nil && cb != nil && (evicted.State == StateDirectOK || evicted.State == StateProxyOK) {
		cb(evicted.Key.FQDN, evicted.State, "lru_evicted")
	}
	return entry
}

func (s *Store) computeTTL(state State, ev ProbeEvidence, consecProxy int) time.Duration {
	var base time.Duration
	switch state {
	case StateDirectOK:
		base = s.ttls.Direct
	case StateProxyOK:
		if consecProxy >= 2 {
			base = s.ttls.ProxyConfirmed
		} else {
			base = s.ttls.ProxyInitial
		}
	case StatePending:
		return 15 * time.Second
	default:
		if ev.DNSStatus != "" && ev.DNSStatus != "OK" {
			base = s.ttls.DNSError
		} else {
			base = s.ttls.Unknown
		}
	}
	if base <= 0 {
		base = 30 * time.Second
	}
	if s.ttls.JitterRatio > 0 {
		// Random jitter in [-jitter, +jitter]
		delta := (s.rng.Float64()*2 - 1) * s.ttls.JitterRatio
		base = time.Duration(float64(base) * (1 + delta))
	}
	return base
}

// PurgeExpired removes entries past their StaleUntil deadline and invokes OnRevoke synchronously.
func (s *Store) PurgeExpired() int {
	s.mu.Lock()
	now := s.nowFn()
	var revoked []struct {
		fqdn  string
		state State
	}
	count := 0
	for el := s.lru.Front(); el != nil; {
		next := el.Next()
		node := el.Value.(*lruNode)
		deadline := node.entry.StaleUntil
		if deadline.IsZero() || deadline.Before(node.entry.ExpiresAt) {
			deadline = node.entry.ExpiresAt
		}
		if now.After(deadline) {
			if node.entry.State == StateDirectOK || node.entry.State == StateProxyOK {
				revoked = append(revoked, struct {
					fqdn  string
					state State
				}{node.entry.Key.FQDN, node.entry.State})
			}
			delete(s.items, node.keyStr)
			s.lru.Remove(el)
			s.dirty = true
			count++
		}
		el = next
	}
	cb := s.onRevoke
	s.mu.Unlock()

	if cb != nil {
		for _, r := range revoked {
			cb(r.fqdn, r.state, "expired")
		}
	}
	return count
}

func (s *Store) DeleteFQDN(fqdn string) bool {
	s.mu.Lock()
	var revoked []struct {
		fqdn  string
		state State
	}
	found := false
	for el := s.lru.Front(); el != nil; {
		next := el.Next()
		node := el.Value.(*lruNode)
		if node.entry.Key.FQDN == fqdn {
			found = true
			if node.entry.State == StateDirectOK || node.entry.State == StateProxyOK {
				revoked = append(revoked, struct {
					fqdn  string
					state State
				}{node.entry.Key.FQDN, node.entry.State})
			}
			delete(s.items, node.keyStr)
			s.lru.Remove(el)
			s.dirty = true
		}
		el = next
	}
	cb := s.onRevoke
	s.mu.Unlock()

	if cb != nil {
		for _, r := range revoked {
			cb(r.fqdn, r.state, "manual_delete")
		}
	}
	return found
}

func (s *Store) Clear() int {
	s.mu.Lock()
	var revoked []struct {
		fqdn  string
		state State
	}
	count := s.lru.Len()
	for el := s.lru.Front(); el != nil; el = el.Next() {
		node := el.Value.(*lruNode)
		if node.entry.State == StateDirectOK || node.entry.State == StateProxyOK {
			revoked = append(revoked, struct {
				fqdn  string
				state State
			}{node.entry.Key.FQDN, node.entry.State})
		}
	}
	s.items = make(map[string]*list.Element, s.maxEntries)
	s.lru.Init()
	s.dirty = true
	cb := s.onRevoke
	s.mu.Unlock()

	if cb != nil {
		for _, r := range revoked {
			cb(r.fqdn, r.state, "clear_all")
		}
	}
	return count
}

func (s *Store) List() []Entry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Entry, 0, s.lru.Len())
	for el := s.lru.Front(); el != nil; el = el.Next() {
		out = append(out, el.Value.(*lruNode).entry)
	}
	return out
}

func (s *Store) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.lru.Len()
}

// ActiveRules returns current fresh/usable-stale DIRECT_OK and PROXY_OK FQDNs for the active context.
func (s *Store) ActiveRules() (direct []string, proxy []string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := s.nowFn()
	seen := make(map[string]struct{}, s.lru.Len())
	for el := s.lru.Front(); el != nil; el = el.Next() {
		e := el.Value.(*lruNode).entry
		if s.activeNetFP != "" && e.Key.NetFingerprint != s.activeNetFP {
			continue
		}
		if s.activePolVer != 0 && e.Key.PolicyVersion != s.activePolVer {
			continue
		}
		if now.After(e.StaleUntil) && now.After(e.ExpiresAt) {
			continue
		}
		if _, dup := seen[e.Key.FQDN]; dup {
			continue
		}
		switch e.State {
		case StateDirectOK:
			seen[e.Key.FQDN] = struct{}{}
			direct = append(direct, e.Key.FQDN)
		case StateProxyOK:
			if e.Evidence.PathVerified {
				seen[e.Key.FQDN] = struct{}{}
				proxy = append(proxy, e.Key.FQDN)
			}
		}
	}
	return direct, proxy
}

// --- Low-frequency atomic JSON snapshot with checksum & size limit (§8) ---

type snapshotFile struct {
	SchemaVersion int       `json:"schema_version"`
	SavedAt       time.Time `json:"saved_at"`
	EntriesSHA256 string    `json:"entries_sha256"`
	Entries       []Entry   `json:"entries"`
}

func (s *Store) SaveSnapshot(path string, maxBytes int64, minInterval time.Duration, force bool) (bool, error) {
	s.mu.Lock()
	now := s.nowFn()
	if !force {
		if !s.dirty {
			s.mu.Unlock()
			return false, nil
		}
		if !s.lastSaveTime.IsZero() && now.Sub(s.lastSaveTime) < minInterval {
			s.mu.Unlock()
			return false, nil
		}
	}
	entries := make([]Entry, 0, s.lru.Len())
	for el := s.lru.Front(); el != nil; el = el.Next() {
		e := el.Value.(*lruNode).entry
		if e.State == StateDirectOK || e.State == StateProxyOK {
			entries = append(entries, e)
		}
	}
	s.mu.Unlock()

	// Trim oldest entries if JSON exceeds maxBytes (default 512 KiB).
	var encoded []byte
	for {
		rawEntries, err := json.Marshal(entries)
		if err != nil {
			return false, err
		}
		sum := sha256.Sum256(rawEntries)
		sf := snapshotFile{
			SchemaVersion: 1,
			SavedAt:       now.UTC(),
			EntriesSHA256: hex.EncodeToString(sum[:]),
			Entries:       entries,
		}
		encoded, err = json.Marshal(sf)
		if err != nil {
			return false, err
		}
		if maxBytes <= 0 || int64(len(encoded)) <= maxBytes || len(entries) == 0 {
			break
		}
		// Drop oldest 25%
		cut := len(entries) * 3 / 4
		entries = entries[:cut]
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return false, err
	}
	tmpPath := path + ".tmp"
	if err := os.WriteFile(tmpPath, encoded, 0600); err != nil {
		return false, err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return false, err
	}

	s.mu.Lock()
	s.dirty = false
	s.lastSaveTime = now
	s.mu.Unlock()
	return true, nil
}

// LoadSnapshot restores validated snapshot entries only if checksum matches, clock is synced,
// and network fingerprint/policy version match current context (§6.1.2, §8).
func (s *Store) LoadSnapshot(path string, clockSynced bool, expectedNetFP string, expectedPolVer uint64) (int, error) {
	if !clockSynced {
		return 0, errors.New("system clock not synchronized; refusing to trust persisted TTLs")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	var sf snapshotFile
	if err := json.Unmarshal(data, &sf); err != nil {
		return 0, fmt.Errorf("corrupt snapshot ignored: %w", err)
	}
	if sf.SchemaVersion != 1 {
		return 0, fmt.Errorf("unsupported snapshot schema version %d", sf.SchemaVersion)
	}
	rawEntries, err := json.Marshal(sf.Entries)
	if err != nil {
		return 0, err
	}
	sum := sha256.Sum256(rawEntries)
	if hex.EncodeToString(sum[:]) != sf.EntriesSHA256 {
		return 0, errors.New("snapshot checksum mismatch; ignored")
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.nowFn()
	loaded := 0
	for i := len(sf.Entries) - 1; i >= 0; i-- {
		e := sf.Entries[i]
		if e.Key.NetFingerprint != expectedNetFP || e.Key.PolicyVersion != expectedPolVer {
			continue
		}
		if now.After(e.ExpiresAt) {
			continue
		}
		kStr := e.Key.String()
		if _, exists := s.items[kStr]; exists {
			continue
		}
		if s.lru.Len() >= s.maxEntries {
			break
		}
		el := s.lru.PushFront(&lruNode{keyStr: kStr, entry: e})
		s.items[kStr] = el
		loaded++
	}
	return loaded, nil
}
