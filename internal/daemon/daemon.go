package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/hdwy001/autoroute-openclash/internal/cache"
	"github.com/hdwy001/autoroute-openclash/internal/config"
	"github.com/hdwy001/autoroute-openclash/internal/health"
	"github.com/hdwy001/autoroute-openclash/internal/mihomo"
	"github.com/hdwy001/autoroute-openclash/internal/network"
	"github.com/hdwy001/autoroute-openclash/internal/observe"
	"github.com/hdwy001/autoroute-openclash/internal/policy"
	"github.com/hdwy001/autoroute-openclash/internal/probe"
	"github.com/hdwy001/autoroute-openclash/internal/provider"
	"github.com/hdwy001/autoroute-openclash/internal/resolver"
)

type StatusReport struct {
	Version        string                  `json:"version"`
	Mode           string                  `json:"mode"`
	EffectiveMode  string                  `json:"effective_mode"`
	FallbackPolicy string                  `json:"fallback_policy"`
	AutoFastStatus string                  `json:"auto_fast_status"`
	StartedAt      time.Time               `json:"started_at"`
	Network        network.Fingerprint     `json:"network"`
	PathStatus     probe.PathStatus        `json:"path_status"`
	Provider       provider.Status         `json:"provider"`
	Observer       observe.CoverageStats   `json:"observer"`
	Queue          probe.QueueStats        `json:"queue"`
	CacheEntries   int                     `json:"cache_entries"`
	Resources      health.ResourceSnapshot `json:"resources"`
	PolicyConflicts []string               `json:"policy_conflicts,omitempty"`
	PolicyWarning  string                  `json:"policy_warning,omitempty"`
	DegradedReason string                  `json:"degraded_reason,omitempty"`
}

type Daemon struct {
	mu             sync.RWMutex
	cfg            config.Config
	effectiveMode  string
	degradedReason string
	startedAt      time.Time

	client    *mihomo.Client
	policyEng *policy.Engine
	cacheSt   *cache.Store
	netTrack  *network.Tracker
	prober    *probe.Prober
	pool      *probe.WorkerPool
	pub       *provider.Publisher
	obs       *observe.Observer
	ringLog   *health.RingLog

	ctrlServer *http.Server
	ctrlSocket string
}

func New(cfg config.Config) (*Daemon, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	secret, _ := config.LoadSecret(cfg.SecretFile)
	client := mihomo.NewClient(cfg.ControllerURL, secret, 3*time.Second)

	pol := policy.NewEngine()
	_ = pol.UpdateLists(
		cfg.ForceDirectDomains,
		cfg.ForceProxyDomains,
		cfg.KnownGFWDomains,
		cfg.KnownCNDomains,
		cfg.ProtectedGroups,
		cfg.LearnableRules,
		nil,
	)

	res, err := resolver.New(
		cfg.Resolver.Type,
		cfg.Resolver.Endpoint,
		cfg.Resolver.BootstrapIP,
		cfg.FakeIPCIDR,
		cfg.Resolver.Timeout.Std(),
	)
	if err != nil {
		return nil, fmt.Errorf("init resolver: %w", err)
	}

	directAddr := net.JoinHostPort(cfg.DirectListener.Listen, fmt.Sprintf("%d", cfg.DirectListener.Port))
	proxyAddr := net.JoinHostPort(cfg.ProxyListener.Listen, fmt.Sprintf("%d", cfg.ProxyListener.Port))

	prober := probe.NewProber(probe.ProberOptions{
		Resolver:      res,
		DirectDial:    probe.NewSOCKS5Dialer(directAddr, cfg.DirectProbeTimeout.Std()),
		ProxyDial:     probe.NewSOCKS5Dialer(proxyAddr, cfg.ProxyProbeTimeout.Std()),
		DirectTimeout: cfg.DirectProbeTimeout.Std(),
		ProxyTimeout:  cfg.ProxyProbeTimeout.Std(),
		TotalBudget:   cfg.TotalProbeBudget.Std(),
		IPv4Enabled:   cfg.IPv4Enabled,
		IPv6Enabled:   cfg.IPv6Enabled,
	})

	pubBackend := cfg.ProviderBackend
	if cfg.Mode != config.ModeAutoAsync {
		pubBackend = config.BackendObserveOnly
	}
	pub := provider.NewPublisher(provider.Options{
		Backend:          pubBackend,
		Dir:              cfg.ProviderDir,
		Format:           cfg.ProviderFormat,
		UseEmptySentinel: cfg.UseEmptySentinel,
		MaxTmpBytes:      cfg.MaxTmpBytes,
		Debounce:         cfg.PublishDebounce.Std(),
		Backoff:          cfg.PublishBackoff.Std(),
		MaxPUTPerSec:     cfg.PublishMaxPUTPerSec,
		HTTPAddr:         cfg.HTTPPublishAddr,
		Refresher:        client,
	})

	d := &Daemon{
		cfg:           cfg,
		effectiveMode: cfg.Mode,
		startedAt:     time.Now().UTC(),
		client:        client,
		policyEng:     pol,
		netTrack:      network.NewTracker(cfg.IPv4Enabled, cfg.IPv6Enabled),
		prober:        prober,
		pub:           pub,
		ringLog:       health.NewRingLog(300),
	}

	d.cacheSt = cache.NewStore(cfg.CacheMaxEntries, cache.TTLConfig{
		Direct:          cfg.TTLDirect.Std(),
		ProxyInitial:    cfg.TTLProxyInitial.Std(),
		ProxyConfirmed:  cfg.TTLProxyConfirmed.Std(),
		Unknown:         cfg.TTLUnknown.Std(),
		DNSError:        cfg.TTLDNSError.Std(),
		StaleWhileReval: cfg.StaleWhileReval.Std(),
		JitterRatio:     cfg.TTLJitterRatio,
	}, func(fqdn string, prev cache.State, reason string) {
		d.ringLog.Add("info", "cache", fmt.Sprintf("revoked %s (%s): %s", fqdn, prev, reason))
		d.syncDesiredProviders()
	})
	fp := d.netTrack.Current()
	d.cacheSt.SetContext(fp.ID, pol.PolicyVersion())

	d.pool = probe.NewWorkerPool(cfg.QueueSize, cfg.MaxConcurrency, cfg.MaxPendingPerETLD, d.handleProbeTask)
	d.obs = observe.NewObserver(
		client,
		cfg.ConnectionsPollInterval.Std(),
		cfg.DirectListener.Name,
		cfg.ProxyListener.Name,
		cfg.EnableMihomoLogs,
		d.handleSignal,
	)

	return d, nil
}

func (d *Daemon) Run(ctx context.Context) error {
	d.ringLog.Add("info", "daemon", fmt.Sprintf("starting autoroute %s (configured mode=%s)", config.Version, d.cfg.Mode))

	// Check startup memory threshold before activating
	res := health.SampleResources(d.cfg.ProviderDir, d.cfg.MemPauseProbeMiB, d.cfg.MemSafeModeMiB)
	if res.MemAvailableMiB >= 0 && res.MemAvailableMiB < d.cfg.MemSafeModeMiB {
		d.degradeToSafeMode(ctx, fmt.Sprintf("low MemAvailable (%d MiB < %d MiB)", res.MemAvailableMiB, d.cfg.MemSafeModeMiB))
	}

	// Ensure minimal empty providers exist cleanly
	if err := d.pub.InitEmptyProviders(); err != nil {
		d.ringLog.Add("warn", "provider", fmt.Sprintf("init empty providers failed: %v", err))
	}

	// Start optional loopback HTTP provider server if configured
	if d.cfg.ProviderBackend == config.BackendLoopbackHTTP && d.cfg.Mode == config.ModeAutoAsync {
		if addr, err := d.pub.StartHTTPBackend(); err != nil {
			d.degradeToObserve(fmt.Sprintf("HTTP provider backend failed to bind: %v", err))
		} else {
			d.ringLog.Add("info", "provider", "loopback HTTP provider listening on "+addr)
		}
	}

	// Verify DIRECT/PROXY paths before trusting persisted snapshot or publishing (§5, §6.1.2)
	d.verifyPaths(ctx)

	// Load snapshot only if clock is synced and paths verified
	if d.cfg.SnapshotEnabled && res.ClockSynced && d.prober.PathStatus().ReadyForAutoPublish() {
		fp := d.netTrack.Current()
		if n, err := d.cacheSt.LoadSnapshot(d.cfg.SnapshotPath, res.ClockSynced, fp.ID, d.policyEng.PolicyVersion()); err == nil && n > 0 {
			d.ringLog.Add("info", "cache", fmt.Sprintf("restored %d verified snapshot entries", n))
			d.syncDesiredProviders()
		}
	}

	// Start root-only Unix socket or loopback control API
	if err := d.startControlAPI(); err != nil {
		d.ringLog.Add("warn", "control", fmt.Sprintf("control API unavailable: %v", err))
	}

	// Start worker pool, publisher, and observer (if not OFF)
	d.pool.Start(ctx)
	go d.pub.Run(ctx)
	if d.EffectiveMode() != config.ModeOff {
		go d.obs.Run(ctx)
	}

	// Periodic maintenance: heartbeat, resource pressure check, network fingerprint, TTL purge, snapshot
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			d.shutdown()
			return nil
		case <-ticker.C:
			d.maintenanceTick(ctx)
		}
	}
}

func (d *Daemon) maintenanceTick(ctx context.Context) {
	_ = health.WriteHeartbeat(d.cfg.HeartbeatPath)

	// Check memory pressure (§8)
	res := health.SampleResources(d.cfg.ProviderDir, d.cfg.MemPauseProbeMiB, d.cfg.MemSafeModeMiB)
	switch res.PressureLevel {
	case "SAFE_MODE":
		d.pool.SetPaused(true)
		d.degradeToSafeMode(ctx, fmt.Sprintf("memory pressure SAFE_MODE (MemAvailable=%d MiB)", res.MemAvailableMiB))
	case "PAUSE_PROBE":
		d.pool.SetPaused(true)
		d.ringLog.Add("warn", "health", fmt.Sprintf("pausing probes due to MemAvailable=%d MiB", res.MemAvailableMiB))
	default:
		d.pool.SetPaused(false)
	}

	// Check network fingerprint changes (§4.2)
	if changed, fp := d.netTrack.Refresh(d.cfg.IPv4Enabled, d.cfg.IPv6Enabled); changed {
		d.ringLog.Add("warn", "network", fmt.Sprintf("network fingerprint changed to %s (epoch=%d); revoking dynamic rules", fp.ID, fp.ExitEpoch))
		d.cacheSt.SetContext(fp.ID, d.policyEng.PolicyVersion())
		d.verifyPaths(ctx)
	}

	// Purge expired entries
	if purged := d.cacheSt.PurgeExpired(); purged > 0 {
		d.syncDesiredProviders()
	}

	// Low-frequency atomic snapshot save (<= 1 per 30m when dirty)
	if d.cfg.SnapshotEnabled && res.ClockSynced {
		_, _ = d.cacheSt.SaveSnapshot(d.cfg.SnapshotPath, d.cfg.SnapshotMaxBytes, d.cfg.SnapshotMinInterval.Std(), false)
	}
}

func (d *Daemon) verifyPaths(ctx context.Context) {
	directAddr := net.JoinHostPort(d.cfg.DirectListener.Listen, fmt.Sprintf("%d", d.cfg.DirectListener.Port))
	proxyAddr := net.JoinHostPort(d.cfg.ProxyListener.Listen, fmt.Sprintf("%d", d.cfg.ProxyListener.Port))
	fp := d.netTrack.Current()
	ps := d.prober.VerifyPaths(ctx, d.client, d.cfg.ProxyGroup, directAddr, proxyAddr, fp.ExitEpoch)
	if !ps.ReadyForAutoPublish() && d.EffectiveMode() == config.ModeAutoAsync {
		d.degradeToObserve("path verification failed: " + ps.Reason)
	}
}

func (d *Daemon) handleSignal(sig observe.Signal) {
	if d.EffectiveMode() == config.ModeOff {
		return
	}
	dec, err := d.policyEng.Evaluate(sig.FQDN, sig.RuleType, sig.RulePayload, sig.TargetProxy)
	if err != nil || !dec.CanProbe {
		return
	}

	fp := d.netTrack.Current()
	key := cache.Key{
		FQDN:           dec.Domain.FQDN,
		Profile:        config.ProfileTCP443,
		NetFingerprint: fp.ID,
		PolicyVersion:  d.policyEng.PolicyVersion(),
	}
	lookup := d.cacheSt.Get(key)
	if lookup.Found && lookup.Fresh {
		return
	}

	prio := 1
	if sig.IsFailure {
		prio = 10
	}
	ok, _ := d.pool.Enqueue(probe.Task{
		Key:         key,
		ETLDPlusOne: dec.Domain.ETLDPlusOne,
		Priority:    prio,
	})
	d.obs.RecordEnqueue(ok)
}

func (d *Daemon) handleProbeTask(ctx context.Context, task probe.Task) {
	d.cacheSt.RecordTransition(task.Key, cache.StatePending, cache.ProbeEvidence{Summary: "probing"})
	res := d.prober.Probe(ctx, task.Key.FQDN)
	entry := d.cacheSt.RecordTransition(task.Key, res.State, res.Evidence)
	d.ringLog.Add("info", "probe", fmt.Sprintf("%s -> %s (%s)", task.Key.FQDN, entry.State, entry.Evidence.Summary))
	if d.EffectiveMode() == config.ModeAutoAsync && (entry.State == cache.StateDirectOK || entry.State == cache.StateProxyOK) {
		d.syncDesiredProviders()
	}
}

func (d *Daemon) syncDesiredProviders() {
	if d.EffectiveMode() != config.ModeAutoAsync {
		return
	}
	if !d.prober.PathStatus().ReadyForAutoPublish() {
		return
	}
	direct, proxy := d.cacheSt.ActiveRules()
	d.pub.SetDesired(direct, proxy)
}

func (d *Daemon) degradeToObserve(reason string) {
	d.mu.Lock()
	if d.effectiveMode == config.ModeAutoAsync {
		d.effectiveMode = config.ModeObserve
		d.degradedReason = reason
	}
	d.mu.Unlock()
	d.ringLog.Add("warn", "health", "degraded to OBSERVE: "+reason)
}

func (d *Daemon) degradeToSafeMode(ctx context.Context, reason string) {
	d.mu.Lock()
	d.effectiveMode = config.ModeOff
	d.degradedReason = reason
	d.mu.Unlock()
	d.ringLog.Add("error", "health", "entering SAFE_MODE (OFF): "+reason)
	cCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	_ = d.pub.ClearDynamicRules(cCtx)
}

func (d *Daemon) EffectiveMode() string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.effectiveMode
}

func (d *Daemon) Status() StatusReport {
	d.mu.RLock()
	eff := d.effectiveMode
	deg := d.degradedReason
	d.mu.RUnlock()

	return StatusReport{
		Version:         config.Version,
		Mode:            d.cfg.Mode,
		EffectiveMode:   eff,
		FallbackPolicy:  d.cfg.FallbackPolicy,
		AutoFastStatus:  "DEFERRED (Batch C)",
		StartedAt:       d.startedAt,
		Network:         d.netTrack.Current(),
		PathStatus:      d.prober.PathStatus(),
		Provider:        d.pub.Status(),
		Observer:        d.obs.Stats(),
		Queue:           d.pool.Stats(),
		CacheEntries:    d.cacheSt.Len(),
		Resources:       health.SampleResources(d.cfg.ProviderDir, d.cfg.MemPauseProbeMiB, d.cfg.MemSafeModeMiB),
		PolicyConflicts: d.policyEng.Conflicts(),
		PolicyWarning:   d.policyEng.LastWarning(),
		DegradedReason:  deg,
	}
}

func (d *Daemon) TestDomain(ctx context.Context, rawDomain string) (map[string]any, error) {
	dec, err := d.policyEng.Evaluate(rawDomain, "MATCH", "", d.cfg.ProxyGroup)
	if err != nil {
		return nil, err
	}
	res := d.prober.Probe(ctx, dec.Domain.FQDN)
	return map[string]any{
		"fqdn":       dec.Domain.FQDN,
		"etld_plus1": dec.Domain.ETLDPlusOne,
		"policy":     dec,
		"probe":      res,
	}, nil
}

func (d *Daemon) startControlAPI() error {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, d.Status())
	})
	mux.HandleFunc("/api/cache", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"entries": d.cacheSt.List()})
	})
	mux.HandleFunc("/api/cache/clear", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST required", http.StatusMethodNotAllowed)
			return
		}
		n := d.cacheSt.Clear()
		_ = d.pub.ClearDynamicRules(r.Context())
		writeJSON(w, http.StatusOK, map[string]any{"cleared": n})
	})
	mux.HandleFunc("/api/cache/delete", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST required", http.StatusMethodNotAllowed)
			return
		}
		fqdn := r.URL.Query().Get("fqdn")
		norm, err := policy.NormalizeDomain(fqdn)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		deleted := d.cacheSt.DeleteFQDN(norm.FQDN)
		writeJSON(w, http.StatusOK, map[string]any{"fqdn": norm.FQDN, "deleted": deleted})
	})
	mux.HandleFunc("/api/test-domain", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST required", http.StatusMethodNotAllowed)
			return
		}
		domain := r.URL.Query().Get("domain")
		out, err := d.TestDomain(r.Context(), domain)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, http.StatusOK, out)
	})
	mux.HandleFunc("/api/logs", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"logs": d.ringLog.List()})
	})
	mux.HandleFunc("/api/disable", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST required", http.StatusMethodNotAllowed)
			return
		}
		d.degradeToSafeMode(r.Context(), "disabled via control API")
		writeJSON(w, http.StatusOK, map[string]any{"effective_mode": d.EffectiveMode()})
	})

	var ln net.Listener
	var err error
	if runtime.GOOS != "windows" && d.cfg.ControlSocketPath != "" {
		_ = os.MkdirAll(filepath.Dir(d.cfg.ControlSocketPath), 0700)
		_ = os.Remove(d.cfg.ControlSocketPath)
		ln, err = net.Listen("unix", d.cfg.ControlSocketPath)
		if err == nil {
			_ = os.Chmod(d.cfg.ControlSocketPath, 0600)
			d.ctrlSocket = d.cfg.ControlSocketPath
		}
	} else if d.cfg.ControlLoopbackAddr != "" {
		ln, err = net.Listen("tcp", d.cfg.ControlLoopbackAddr)
	} else {
		return errors.New("no control socket or loopback address configured")
	}
	if err != nil {
		return err
	}

	d.ctrlServer = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 2 * time.Second,
		WriteTimeout:      10 * time.Second,
	}
	go func() {
		_ = d.ctrlServer.Serve(ln)
	}()
	return nil
}

func (d *Daemon) shutdown() {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	// Always clear dynamic rules on stop (§7)
	_ = d.pub.ClearDynamicRules(ctx)
	_ = d.pub.CloseHTTPBackend(ctx)
	if d.ctrlServer != nil {
		_ = d.ctrlServer.Shutdown(ctx)
	}
	if d.ctrlSocket != "" {
		_ = os.Remove(d.ctrlSocket)
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
