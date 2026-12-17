package provider

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/hdwy001/autoroute-openclash/internal/config"
)

const (
	ProviderProxy  = "autoroute_proxy"
	ProviderDirect = "autoroute_direct"
)

// Refresher triggers Mihomo PUT /providers/rules/{name}.
type Refresher interface {
	RefreshRuleProvider(ctx context.Context, name string) error
}

type Status struct {
	Backend           string    `json:"backend"`
	Format            string    `json:"format"`
	UseEmptySentinel  bool      `json:"use_empty_sentinel"`
	DesiredGeneration uint64    `json:"desired_generation"`
	AppliedGeneration uint64    `json:"applied_generation"`
	DirectCount       int       `json:"direct_count"`
	ProxyCount        int       `json:"proxy_count"`
	LastPublishAt     time.Time `json:"last_publish_at,omitempty"`
	LastError         string    `json:"last_error,omitempty"`
	TotalPUTs         int64     `json:"total_puts"`
	Degraded          bool      `json:"degraded"`
}

type yamlPayload struct {
	Payload []string `yaml:"payload"`
}

type Publisher struct {
	mu               sync.Mutex
	backend          string
	dir              string
	format           string // "domain" or "classical"
	useEmptySentinel bool
	maxTmpBytes      int64
	debounce         time.Duration
	backoff          time.Duration
	minPUTInterval   time.Duration
	refresher        Refresher

	desiredGen       uint64
	appliedGen       uint64
	desiredDirect    []string
	desiredProxy     []string
	appliedDirect    []string
	appliedProxy     []string
	appliedDirectRaw []byte
	appliedProxyRaw  []byte
	lastPUTTime      time.Time
	lastPublishAt    time.Time
	lastErr          string
	totalPUTs        int64
	degraded         bool

	// Optional loopback HTTP server (BackendLoopbackHTTP)
	httpAddr   string
	httpServer *http.Server

	notifyCh chan struct{}
}

type Options struct {
	Backend          string
	Dir              string
	Format           string
	UseEmptySentinel bool
	MaxTmpBytes      int64
	Debounce         time.Duration
	Backoff          time.Duration
	MaxPUTPerSec     float64
	HTTPAddr         string
	Refresher        Refresher
}

func NewPublisher(opts Options) *Publisher {
	if opts.Format == "" {
		opts.Format = "domain"
	}
	if opts.Debounce <= 0 {
		opts.Debounce = time.Second
	}
	if opts.Backoff <= 0 {
		opts.Backoff = 5 * time.Second
	}
	if opts.MaxPUTPerSec <= 0 {
		opts.MaxPUTPerSec = 2.0
	}
	if opts.MaxTmpBytes <= 0 {
		opts.MaxTmpBytes = 2 * 1024 * 1024
	}
	minInterval := time.Duration(float64(time.Second) / opts.MaxPUTPerSec)
	return &Publisher{
		backend:          opts.Backend,
		dir:              opts.Dir,
		format:           opts.Format,
		useEmptySentinel: opts.UseEmptySentinel,
		maxTmpBytes:      opts.MaxTmpBytes,
		debounce:         opts.Debounce,
		backoff:          opts.Backoff,
		minPUTInterval:   minInterval,
		refresher:        opts.Refresher,
		httpAddr:         opts.HTTPAddr,
		notifyCh:         make(chan struct{}, 1),
	}
}

// InitEmptyProviders creates valid minimal empty provider files synchronously before Mihomo starts (§6.1.2).
func (p *Publisher) InitEmptyProviders() error {
	if p.backend == config.BackendObserveOnly {
		return nil
	}
	if p.dir != "" {
		if err := os.MkdirAll(p.dir, 0750); err != nil {
			return fmt.Errorf("create provider dir %s: %w", p.dir, err)
		}
	}
	directRaw, err := p.RenderYAML(nil, ProviderDirect)
	if err != nil {
		return err
	}
	proxyRaw, err := p.RenderYAML(nil, ProviderProxy)
	if err != nil {
		return err
	}
	if p.dir != "" {
		if err := atomicWriteFile(filepath.Join(p.dir, ProviderDirect+".yaml"), directRaw, 0640); err != nil {
			return err
		}
		if err := atomicWriteFile(filepath.Join(p.dir, ProviderProxy+".yaml"), proxyRaw, 0640); err != nil {
			return err
		}
	}
	p.mu.Lock()
	p.appliedDirectRaw = directRaw
	p.appliedProxyRaw = proxyRaw
	p.mu.Unlock()
	return nil
}

// StartHTTPBackend starts the minimal read-only loopback-only HTTP provider server (§6.1.1 C).
func (p *Publisher) StartHTTPBackend() (string, error) {
	host, _, err := net.SplitHostPort(p.httpAddr)
	if err != nil {
		return "", err
	}
	ip := net.ParseIP(host)
	if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return "", fmt.Errorf("refusing non-loopback HTTP provider bind: %s", p.httpAddr)
	}

	mux := http.NewServeMux()
	// Strictly two fixed read-only endpoints; rejects arbitrary paths, never exposes secrets.
	mux.HandleFunc("/providers/"+ProviderDirect+".yaml", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		p.mu.Lock()
		data := append([]byte(nil), p.appliedDirectRaw...)
		p.mu.Unlock()
		if len(data) == 0 {
			data, _ = p.RenderYAML(nil, ProviderDirect)
		}
		w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(data)
		}
	})
	mux.HandleFunc("/providers/"+ProviderProxy+".yaml", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		p.mu.Lock()
		data := append([]byte(nil), p.appliedProxyRaw...)
		p.mu.Unlock()
		if len(data) == 0 {
			data, _ = p.RenderYAML(nil, ProviderProxy)
		}
		w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(data)
		}
	})

	ln, err := net.Listen("tcp", p.httpAddr)
	if err != nil {
		return "", err
	}
	p.httpServer = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 2 * time.Second,
		WriteTimeout:      5 * time.Second,
	}
	go func() {
		_ = p.httpServer.Serve(ln)
	}()
	return ln.Addr().String(), nil
}

func (p *Publisher) CloseHTTPBackend(ctx context.Context) error {
	if p.httpServer != nil {
		return p.httpServer.Shutdown(ctx)
	}
	return nil
}

// RenderYAML produces deterministic YAML with strict bare-FQDN validation (no `+.`, `.`, or wildcards).
func (p *Publisher) RenderYAML(fqdns []string, providerName string) ([]byte, error) {
	clean := make([]string, 0, len(fqdns))
	seen := make(map[string]struct{}, len(fqdns))
	for _, raw := range fqdns {
		d := strings.ToLower(strings.TrimSpace(raw))
		if d == "" {
			continue
		}
		if strings.HasPrefix(d, "+.") || strings.HasPrefix(d, ".") || strings.Contains(d, "*") || strings.ContainsAny(d, " \t\r\n,:") {
			return nil, fmt.Errorf("invalid bare FQDN in provider %s: %q", providerName, raw)
		}
		if d == config.EmptyPlaceholderDirect || d == config.EmptyPlaceholderProxy {
			continue
		}
		if _, dup := seen[d]; dup {
			continue
		}
		seen[d] = struct{}{}
		if p.format == "classical" {
			clean = append(clean, "DOMAIN,"+d)
		} else {
			clean = append(clean, d)
		}
	}
	sort.Strings(clean)

	if len(clean) == 0 && p.useEmptySentinel {
		sentinel := config.EmptyPlaceholderDirect
		if providerName == ProviderProxy {
			sentinel = config.EmptyPlaceholderProxy
		}
		if p.format == "classical" {
			clean = []string{"DOMAIN," + sentinel}
		} else {
			clean = []string{sentinel}
		}
	}

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(yamlPayload{Payload: clean}); err != nil {
		return nil, err
	}
	_ = enc.Close()
	return buf.Bytes(), nil
}

// SetDesired updates desired rule sets (ensuring no FQDN appears in both sets) and schedules debounced publish.
func (p *Publisher) SetDesired(direct, proxy []string) uint64 {
	// Guarantee disjointness before scheduling (§6.2)
	proxySet := make(map[string]struct{}, len(proxy))
	cleanProxy := make([]string, 0, len(proxy))
	for _, d := range proxy {
		d = strings.ToLower(strings.TrimSpace(d))
		if d != "" {
			if _, ok := proxySet[d]; !ok {
				proxySet[d] = struct{}{}
				cleanProxy = append(cleanProxy, d)
			}
		}
	}
	cleanDirect := make([]string, 0, len(direct))
	directSet := make(map[string]struct{}, len(direct))
	for _, d := range direct {
		d = strings.ToLower(strings.TrimSpace(d))
		if d == "" {
			continue
		}
		if _, conflict := proxySet[d]; conflict {
			continue // never place same domain in both
		}
		if _, ok := directSet[d]; !ok {
			directSet[d] = struct{}{}
			cleanDirect = append(cleanDirect, d)
		}
	}
	sort.Strings(cleanDirect)
	sort.Strings(cleanProxy)

	p.mu.Lock()
	if equalSlices(cleanDirect, p.desiredDirect) && equalSlices(cleanProxy, p.desiredProxy) {
		gen := p.desiredGen
		p.mu.Unlock()
		return gen
	}
	p.desiredDirect = cleanDirect
	p.desiredProxy = cleanProxy
	p.desiredGen++
	gen := p.desiredGen
	p.mu.Unlock()

	select {
	case p.notifyCh <- struct{}{}:
	default:
	}
	return gen
}

// Run starts the single-writer debounced publish loop (§6.2).
func (p *Publisher) Run(ctx context.Context) {
	var timer *time.Timer
	var timerC <-chan time.Time

	for {
		select {
		case <-ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			return
		case <-p.notifyCh:
			if timer == nil {
				timer = time.NewTimer(p.debounce)
				timerC = timer.C
			}
		case <-timerC:
			timer = nil
			timerC = nil
			if err := p.FlushNow(ctx); err != nil {
				// Retry with backoff
				timer = time.NewTimer(p.backoff)
				timerC = timer.C
			}
		}
	}
}

// FlushNow synchronously publishes pending desired changes with revoke-before-add ordering (§6.2).
func (p *Publisher) FlushNow(ctx context.Context) error {
	p.mu.Lock()
	if p.backend == config.BackendObserveOnly {
		p.mu.Unlock()
		return nil
	}
	if p.desiredGen == p.appliedGen {
		p.mu.Unlock()
		return nil
	}
	targetGen := p.desiredGen
	targetDirect := append([]string(nil), p.desiredDirect...)
	targetProxy := append([]string(nil), p.desiredProxy...)
	prevDirect := append([]string(nil), p.appliedDirect...)
	prevProxy := append([]string(nil), p.appliedProxy...)
	prevDirectRaw := append([]byte(nil), p.appliedDirectRaw...)
	prevProxyRaw := append([]byte(nil), p.appliedProxyRaw...)
	p.mu.Unlock()

	directChanged := !equalSlices(targetDirect, prevDirect)
	proxyChanged := !equalSlices(targetProxy, prevProxy)
	if !directChanged && !proxyChanged {
		p.mu.Lock()
		p.appliedGen = targetGen
		p.lastErr = ""
		p.mu.Unlock()
		return nil
	}

	directRaw, err := p.RenderYAML(targetDirect, ProviderDirect)
	if err != nil {
		return p.recordErr(err)
	}
	proxyRaw, err := p.RenderYAML(targetProxy, ProviderProxy)
	if err != nil {
		return p.recordErr(err)
	}
	if int64(len(directRaw)+len(proxyRaw)) > p.maxTmpBytes {
		return p.recordErr(fmt.Errorf("provider payload size %d exceeds max_tmp_bytes %d", len(directRaw)+len(proxyRaw), p.maxTmpBytes))
	}

	// Cross-provider safety (§6.2):
	// If any domain moved DIRECT -> PROXY, revoke from DIRECT first before adding to PROXY.
	// If any domain moved PROXY -> DIRECT, revoke from PROXY first before adding to DIRECT.
	order := p.computePublishOrder(prevDirect, prevProxy, targetDirect, targetProxy, directChanged, proxyChanged)

	var appliedFirst string
	for _, name := range order {
		var raw []byte
		if name == ProviderDirect {
			raw = directRaw
		} else {
			raw = proxyRaw
		}
		if err := p.applySingle(ctx, name, raw); err != nil {
			// Partial update failure recovery: restore previously confirmed generation (§6.2)
			if appliedFirst != "" {
				var rollbackRaw []byte
				if appliedFirst == ProviderDirect {
					rollbackRaw = prevDirectRaw
				} else {
					rollbackRaw = prevProxyRaw
				}
				if len(rollbackRaw) > 0 {
					_ = p.applySingle(ctx, appliedFirst, rollbackRaw)
				}
			}
			p.mu.Lock()
			p.degraded = true
			p.lastErr = fmt.Sprintf("partial publish failed on %s: %v", name, err)
			p.mu.Unlock()
			return err
		}
		appliedFirst = name
	}

	p.mu.Lock()
	p.appliedDirect = targetDirect
	p.appliedProxy = targetProxy
	p.appliedDirectRaw = directRaw
	p.appliedProxyRaw = proxyRaw
	p.appliedGen = targetGen
	p.lastPublishAt = time.Now().UTC()
	p.lastErr = ""
	p.degraded = false
	p.mu.Unlock()
	return nil
}

// ClearDynamicRules empties both providers and refreshes Mihomo (used on shutdown/disable/rollback §7).
func (p *Publisher) ClearDynamicRules(ctx context.Context) error {
	p.SetDesired(nil, nil)
	return p.FlushNow(ctx)
}

func (p *Publisher) computePublishOrder(prevDirect, prevProxy, nextDirect, nextProxy []string, directChanged, proxyChanged bool) []string {
	if directChanged && !proxyChanged {
		return []string{ProviderDirect}
	}
	if proxyChanged && !directChanged {
		return []string{ProviderProxy}
	}
	// Both changed: check migration direction
	movedDirectToProxy := hasOverlap(prevDirect, nextProxy)
	movedProxyToDirect := hasOverlap(prevProxy, nextDirect)
	if movedDirectToProxy && !movedProxyToDirect {
		return []string{ProviderDirect, ProviderProxy} // revoke DIRECT first
	}
	if movedProxyToDirect && !movedDirectToProxy {
		return []string{ProviderProxy, ProviderDirect} // revoke PROXY first
	}
	// If bidirectional move, revoke both implicitly by updating DIRECT then PROXY cleanly
	return []string{ProviderDirect, ProviderProxy}
}

func (p *Publisher) applySingle(ctx context.Context, name string, raw []byte) error {
	// Enforce global PUT rate limit (default max 2 PUT/s)
	p.mu.Lock()
	wait := time.Until(p.lastPUTTime.Add(p.minPUTInterval))
	p.mu.Unlock()
	if wait > 0 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}

	if p.dir != "" && (p.backend == config.BackendRAMFile || p.backend == config.BackendHomeRAMFile || p.backend == config.BackendAuto) {
		if err := os.MkdirAll(p.dir, 0750); err != nil {
			return err
		}
		targetPath := filepath.Join(p.dir, name+".yaml")
		if err := atomicWriteFile(targetPath, raw, 0640); err != nil {
			return err
		}
	}
	// Update in-memory buffer for loopback HTTP backend before triggering PUT
	p.mu.Lock()
	if name == ProviderDirect {
		p.appliedDirectRaw = append([]byte(nil), raw...)
	} else {
		p.appliedProxyRaw = append([]byte(nil), raw...)
	}
	p.mu.Unlock()

	if p.refresher != nil {
		if err := p.refresher.RefreshRuleProvider(ctx, name); err != nil {
			return err
		}
	}

	p.mu.Lock()
	p.lastPUTTime = time.Now()
	p.totalPUTs++
	p.mu.Unlock()
	return nil
}

func (p *Publisher) recordErr(err error) error {
	p.mu.Lock()
	p.lastErr = err.Error()
	p.mu.Unlock()
	return err
}

func (p *Publisher) Status() Status {
	p.mu.Lock()
	defer p.mu.Unlock()
	return Status{
		Backend:           p.backend,
		Format:            p.format,
		UseEmptySentinel:  p.useEmptySentinel,
		DesiredGeneration: p.desiredGen,
		AppliedGeneration: p.appliedGen,
		DirectCount:       len(p.appliedDirect),
		ProxyCount:        len(p.appliedProxy),
		LastPublishAt:     p.lastPublishAt,
		LastError:         p.lastErr,
		TotalPUTs:         p.totalPUTs,
		Degraded:          p.degraded,
	}
}

func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".autoroute-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	_ = os.Chmod(tmpName, perm)
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

func equalSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func hasOverlap(a, b []string) bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	set := make(map[string]struct{}, len(a))
	for _, s := range a {
		set[s] = struct{}{}
	}
	for _, s := range b {
		if _, ok := set[s]; ok {
			return true
		}
	}
	return false
}

var ErrObserveOnly = errors.New("provider publishing disabled in OBSERVE_ONLY backend")
