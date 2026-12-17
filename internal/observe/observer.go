package observe

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hdwy001/autoroute-openclash/internal/mihomo"
	"github.com/hdwy001/autoroute-openclash/internal/policy"
)

type SourceType string

const (
	SourceConnections SourceType = "connections"
	SourceMihomoLogs  SourceType = "mihomo_logs"
	SourceDnsmasq     SourceType = "dnsmasq"
)

type Signal struct {
	FQDN        string
	Source      SourceType
	RuleType    string
	RulePayload string
	TargetProxy string
	IsFailure   bool
	ObservedAt  time.Time
}

type CoverageStats struct {
	ConnectionsSeen  int64  `json:"connections_seen"`
	LogsSeen         int64  `json:"logs_seen"`
	DnsmasqSeen      int64  `json:"dnsmasq_seen"`
	SelfProbeSkipped int64  `json:"self_probe_skipped"`
	Enqueued         int64  `json:"enqueued"`
	Dropped          int64  `json:"dropped"`
	LimitedCoverage  bool   `json:"limited_coverage"`
	CoverageNote     string `json:"coverage_note"`
}

// Observer ingests multi-signal connection/log/DNS metadata while filtering out
// AutoRoute's own probe listeners and never persisting client IPs, URLs, or raw logs (§3.1).
type Observer struct {
	client          *mihomo.Client
	pollInterval    time.Duration
	probeListeners  map[string]struct{}
	enableLogs      bool
	onSignal        func(Signal)

	connectionsSeen  atomic.Int64
	logsSeen         atomic.Int64
	dnsmasqSeen      atomic.Int64
	selfProbeSkipped atomic.Int64
	enqueued         atomic.Int64
	dropped          atomic.Int64

	mu              sync.RWMutex
	seenConnIDs     map[string]time.Time
	limitedCoverage bool
	coverageNote    string
}

func NewObserver(client *mihomo.Client, pollInterval time.Duration, directListenerName, proxyListenerName string, enableLogs bool, onSignal func(Signal)) *Observer {
	if pollInterval <= 0 {
		pollInterval = 2 * time.Second
	}
	pl := map[string]struct{}{}
	if directListenerName != "" {
		pl[directListenerName] = struct{}{}
	}
	if proxyListenerName != "" {
		pl[proxyListenerName] = struct{}{}
	}
	limited := !enableLogs
	note := "multi-signal (/connections + /logs)"
	if limited {
		note = "LIMITED_COVERAGE: /connections snapshot only (short-lived RST connections may be missed)"
	}
	return &Observer{
		client:          client,
		pollInterval:    pollInterval,
		probeListeners:  pl,
		enableLogs:      enableLogs,
		onSignal:        onSignal,
		seenConnIDs:     make(map[string]time.Time),
		limitedCoverage: limited,
		coverageNote:    note,
	}
}

func (o *Observer) Run(ctx context.Context) {
	var wg sync.WaitGroup

	// 1. /connections polling with backoff
	wg.Add(1)
	go func() {
		defer wg.Done()
		o.pollConnectionsLoop(ctx)
	}()

	// 2. /logs info/warning stream (if enabled)
	if o.enableLogs && o.client != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			o.streamLogsLoop(ctx)
		}()
	}

	wg.Wait()
}

func (o *Observer) pollConnectionsLoop(ctx context.Context) {
	interval := o.pollInterval
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if o.client == nil {
				continue
			}
			cCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			conns, err := o.client.GetConnections(cCtx)
			cancel()
			if err != nil {
				continue
			}
			o.ProcessConnections(conns)
		}
	}
}

// ProcessConnections filters out self-probe listeners, deduplicates connection IDs,
// and emits sanitized domain signals.
func (o *Observer) ProcessConnections(conns []mihomo.Connection) {
	now := time.Now()
	o.mu.Lock()
	// Prune old connection IDs (> 2m) to keep memory bounded
	for id, ts := range o.seenConnIDs {
		if now.Sub(ts) > 2*time.Minute {
			delete(o.seenConnIDs, id)
		}
	}
	o.mu.Unlock()

	for _, c := range conns {
		// Filter out AutoRoute's own dedicated probe listeners (§5.2)
		if _, isSelf := o.probeListeners[c.Metadata.InboundName]; isSelf {
			o.selfProbeSkipped.Add(1)
			continue
		}
		if c.ID != "" {
			o.mu.Lock()
			if _, seen := o.seenConnIDs[c.ID]; seen {
				o.mu.Unlock()
				continue
			}
			o.seenConnIDs[c.ID] = now
			o.mu.Unlock()
		}
		host := strings.TrimSpace(c.Metadata.Host)
		if host == "" {
			continue
		}
		norm, err := policy.NormalizeDomain(host)
		if err != nil || norm.IsIP || norm.IsLocal || norm.IsSentinel {
			continue
		}
		targetProxy := ""
		if len(c.Chains) > 0 {
			targetProxy = c.Chains[len(c.Chains)-1]
		}
		o.connectionsSeen.Add(1)
		if o.onSignal != nil {
			o.onSignal(Signal{
				FQDN:        norm.FQDN,
				Source:      SourceConnections,
				RuleType:    c.Rule,
				RulePayload: c.RulePayload,
				TargetProxy: targetProxy,
				ObservedAt:  now,
			})
		}
	}
}

func (o *Observer) streamLogsLoop(ctx context.Context) {
	backoff := time.Second
	for {
		if ctx.Err() != nil {
			return
		}
		err := o.client.StreamLogs(ctx, "info", 4096, func(line string) {
			o.ProcessLogLine(line)
		})
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			o.mu.Lock()
			o.limitedCoverage = true
			o.coverageNote = "LIMITED_COVERAGE: Mihomo /logs stream disconnected, falling back to /connections"
			o.mu.Unlock()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
			if backoff < 30*time.Second {
				backoff *= 2
			}
		}
	}
}

type mihomoLogMsg struct {
	Type    string `json:"type"`
	Payload string `json:"payload"`
}

// Matches Mihomo TCP/UDP log lines like: [TCP] 192.168.1.10:51234 --> example.com:443 match Match using DIRECT
// or dial DIRECT (match Match) 192.168.1.10:51234 --> example.com:443 error: ...
var logHostRe = regexp.MustCompile(`-->\s+([a-zA-Z0-9._-]+):(\d+)`)
var logMatchRe = regexp.MustCompile(`match\s+([A-Za-z0-9_-]+)(?:\(([^)]*)\))?`)

// ProcessLogLine extracts only sanitized domain + rule + failure bit (never stores source IP or raw line) (§3.1).
func (o *Observer) ProcessLogLine(raw string) {
	payload := raw
	if strings.HasPrefix(strings.TrimSpace(raw), "{") {
		var lm mihomoLogMsg
		if err := json.Unmarshal([]byte(raw), &lm); err == nil && lm.Payload != "" {
			payload = lm.Payload
		}
	}
	// Skip self-probe listener log entries
	for ln := range o.probeListeners {
		if strings.Contains(payload, ln) {
			o.selfProbeSkipped.Add(1)
			return
		}
	}

	m := logHostRe.FindStringSubmatch(payload)
	if len(m) < 2 {
		return
	}
	norm, err := policy.NormalizeDomain(m[1])
	if err != nil || norm.IsIP || norm.IsLocal || norm.IsSentinel {
		return
	}
	ruleType := ""
	rulePayload := ""
	if mm := logMatchRe.FindStringSubmatch(payload); len(mm) >= 2 {
		ruleType = strings.ToUpper(mm[1])
		if len(mm) >= 3 {
			rulePayload = mm[2]
		}
	}
	isFail := strings.Contains(strings.ToLower(payload), "error:") || strings.Contains(strings.ToLower(payload), "failed")
	o.logsSeen.Add(1)
	if o.onSignal != nil {
		o.onSignal(Signal{
			FQDN:        norm.FQDN,
			Source:      SourceMihomoLogs,
			RuleType:    ruleType,
			RulePayload: rulePayload,
			IsFailure:   isFail,
			ObservedAt:  time.Now(),
		})
	}
}

// ProcessDnsmasqLine parses a dnsmasq query[A]/query[AAAA] line without retaining client IPs (§3.1).
var dnsmasqQueryRe = regexp.MustCompile(`query\[A(?:AAA)?\]\s+([a-zA-Z0-9._-]+)\s+from\s+`)

func (o *Observer) ProcessDnsmasqLine(line string) {
	m := dnsmasqQueryRe.FindStringSubmatch(line)
	if len(m) < 2 {
		return
	}
	norm, err := policy.NormalizeDomain(m[1])
	if err != nil || norm.IsIP || norm.IsLocal || norm.IsSentinel {
		return
	}
	o.dnsmasqSeen.Add(1)
	if o.onSignal != nil {
		o.onSignal(Signal{
			FQDN:       norm.FQDN,
			Source:     SourceDnsmasq,
			ObservedAt: time.Now(),
		})
	}
}

func (o *Observer) RecordEnqueue(accepted bool) {
	if accepted {
		o.enqueued.Add(1)
	} else {
		o.dropped.Add(1)
	}
}

func (o *Observer) Stats() CoverageStats {
	o.mu.RLock()
	lim := o.limitedCoverage
	note := o.coverageNote
	o.mu.RUnlock()
	return CoverageStats{
		ConnectionsSeen:  o.connectionsSeen.Load(),
		LogsSeen:         o.logsSeen.Load(),
		DnsmasqSeen:      o.dnsmasqSeen.Load(),
		SelfProbeSkipped: o.selfProbeSkipped.Load(),
		Enqueued:         o.enqueued.Load(),
		Dropped:          o.dropped.Load(),
		LimitedCoverage:  lim,
		CoverageNote:     note,
	}
}
