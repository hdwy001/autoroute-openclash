package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	xproxy "golang.org/x/net/proxy"

	"github.com/hdwy001/autoroute-openclash/internal/cache"
	"github.com/hdwy001/autoroute-openclash/internal/mihomo"
	"github.com/hdwy001/autoroute-openclash/internal/resolver"
)

// DialFunc dials a TCP address (either direct-bound SOCKS5 listener, bypass dialer, or proxy-bound SOCKS5 listener).
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// RealIPResolver resolves real public IPs independent of Mihomo Fake-IP.
type RealIPResolver interface {
	Resolve(ctx context.Context, fqdn string, wantV4, wantV6 bool) resolver.Result
}

// PathStatus describes verified exit proof for DIRECT and PROXY paths (§5.1, §5.2).
type PathStatus struct {
	DirectVerified bool      `json:"direct_verified"`
	ProxyVerified  bool      `json:"proxy_verified"`
	ProxyGroup     string    `json:"proxy_group"`
	ProxyChain     []string  `json:"proxy_chain"`
	IPv4Verified   bool      `json:"ipv4_verified"`
	IPv6Verified   bool      `json:"ipv6_verified"`
	ExitEpoch      uint64    `json:"exit_epoch"`
	Reason         string    `json:"reason"`
	VerifiedAt     time.Time `json:"verified_at"`
}

func (p PathStatus) ReadyForAutoPublish() bool {
	return p.DirectVerified && p.ProxyVerified && (p.IPv4Verified || p.IPv6Verified)
}

// Prober executes TCP/443 + TLS handshake only (never sends HTTP requests/forms/credentials) (§5.3).
type Prober struct {
	mu             sync.RWMutex
	resolver       RealIPResolver
	directDial     DialFunc
	proxyDial      DialFunc
	directTimeout  time.Duration
	proxyTimeout   time.Duration
	totalBudget    time.Duration
	ipv4Enabled    bool
	ipv6Enabled    bool
	rootCAs        *x509.CertPool // nil uses system roots (customizable in unit tests)
	pathStatus     PathStatus
}

type ProberOptions struct {
	Resolver      RealIPResolver
	DirectDial    DialFunc
	ProxyDial     DialFunc
	DirectTimeout time.Duration
	ProxyTimeout  time.Duration
	TotalBudget   time.Duration
	IPv4Enabled   bool
	IPv6Enabled   bool
	RootCAs       *x509.CertPool
}

func NewProber(opts ProberOptions) *Prober {
	if opts.DirectTimeout <= 0 {
		opts.DirectTimeout = 800 * time.Millisecond
	}
	if opts.ProxyTimeout <= 0 {
		opts.ProxyTimeout = 1200 * time.Millisecond
	}
	if opts.TotalBudget <= 0 {
		opts.TotalBudget = 3 * time.Second
	}
	return &Prober{
		resolver:      opts.Resolver,
		directDial:    opts.DirectDial,
		proxyDial:     opts.ProxyDial,
		directTimeout: opts.DirectTimeout,
		proxyTimeout:  opts.ProxyTimeout,
		totalBudget:   opts.TotalBudget,
		ipv4Enabled:   opts.IPv4Enabled,
		ipv6Enabled:   opts.IPv6Enabled,
		rootCAs:       opts.RootCAs,
	}
}

// NewSOCKS5Dialer creates a DialFunc routing through a dedicated local loopback Mihomo SOCKS5 listener.
func NewSOCKS5Dialer(socksAddr string, timeout time.Duration) DialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		base := &net.Dialer{Timeout: timeout}
		d, err := xproxy.SOCKS5("tcp", socksAddr, nil, base)
		if err != nil {
			return nil, err
		}
		if cd, ok := d.(xproxy.ContextDialer); ok {
			return cd.DialContext(ctx, network, addr)
		}
		return d.Dial(network, addr)
	}
}

func (p *Prober) SetPathStatus(st PathStatus) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.pathStatus = st
}

func (p *Prober) PathStatus() PathStatus {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.pathStatus
}

// VerifyPaths checks Mihomo proxy group resolution (rejecting DIRECT/REJECT/loops)
// and verifies that dedicated listeners are reachable.
func (p *Prober) VerifyPaths(ctx context.Context, client *mihomo.Client, proxyGroup, directSocksAddr, proxySocksAddr string, exitEpoch uint64) PathStatus {
	st := PathStatus{
		ProxyGroup: proxyGroup,
		ExitEpoch:  exitEpoch,
		VerifiedAt: time.Now().UTC(),
	}

	if client == nil {
		st.Reason = "PATH_UNVERIFIED: controller client unavailable"
		p.SetPathStatus(st)
		return st
	}

	proxies, err := client.GetProxies(ctx)
	if err != nil {
		st.Reason = fmt.Sprintf("PATH_UNVERIFIED: failed to query /proxies: %v", err)
		p.SetPathStatus(st)
		return st
	}

	res, err := mihomo.ResolveGroupChain(proxies, proxyGroup)
	if err != nil || !res.ValidProxy {
		reason := res.RejectReason
		if err != nil {
			reason = err.Error()
		}
		st.ProxyChain = res.Chain
		st.Reason = fmt.Sprintf("PATH_UNVERIFIED: %s", reason)
		p.SetPathStatus(st)
		return st
	}
	st.ProxyChain = res.Chain

	// Verify both dedicated loopback SOCKS5 listeners are accepting connections
	d := net.Dialer{Timeout: 800 * time.Millisecond}
	if conn, err := d.DialContext(ctx, "tcp", directSocksAddr); err != nil {
		st.Reason = fmt.Sprintf("PATH_UNVERIFIED: direct listener %s unreachable: %v", directSocksAddr, err)
		p.SetPathStatus(st)
		return st
	} else {
		_ = conn.Close()
		st.DirectVerified = true
	}

	if conn, err := d.DialContext(ctx, "tcp", proxySocksAddr); err != nil {
		st.Reason = fmt.Sprintf("PATH_UNVERIFIED: proxy listener %s unreachable: %v", proxySocksAddr, err)
		p.SetPathStatus(st)
		return st
	} else {
		_ = conn.Close()
		st.ProxyVerified = true
	}

	st.IPv4Verified = p.ipv4Enabled
	st.IPv6Verified = p.ipv6Enabled
	st.Reason = "verified via dedicated Mihomo loopback listeners and /proxies chain"
	p.SetPathStatus(st)
	return st
}

// ProbeResult is the outcome of a single domain probe.
type ProbeResult struct {
	State    cache.State
	Evidence cache.ProbeEvidence
}

// Probe performs DIRECT-first TCP/443 + TLS handshake; only probes PROXY if DIRECT fails cleanly (§4.3, §5.3).
func (p *Prober) Probe(ctx context.Context, fqdn string) ProbeResult {
	totalCtx, cancel := context.WithTimeout(ctx, p.totalBudget)
	defer cancel()

	ps := p.PathStatus()
	ev := cache.ProbeEvidence{
		ProxyGroup:     ps.ProxyGroup,
		ProxyExitChain: strings.Join(ps.ProxyChain, " -> "),
		ExitEpoch:      ps.ExitEpoch,
		PathVerified:   ps.ReadyForAutoPublish(),
	}

	if !p.ipv4Enabled && !p.ipv6Enabled {
		ev.Summary = "no address family enabled"
		return ProbeResult{State: cache.StateUnsupported, Evidence: ev}
	}

	// Step 1: Independent real-IP resolution (SSRF/Fake-IP/private protected)
	dnsRes := p.resolver.Resolve(totalCtx, fqdn, p.ipv4Enabled, p.ipv6Enabled)
	ev.DNSStatus = string(dnsRes.Status)
	if dnsRes.Status != resolver.StatusOK || len(dnsRes.IPs) == 0 {
		ev.DirectStage = "SKIPPED"
		ev.ProxyStage = "SKIPPED"
		ev.Summary = fmt.Sprintf("DNS %s: %s", dnsRes.Status, dnsRes.Reason)
		return ProbeResult{State: cache.StateUnknown, Evidence: ev}
	}

	targetIP := dnsRes.IPs[0]
	if targetIP.To4() != nil {
		ev.AddressFamily = "ipv4"
	} else {
		ev.AddressFamily = "ipv6"
	}

	// Step 2: DIRECT TCP/443 + TLS handshake using resolved public IP + original SNI + strict cert check
	dStart := time.Now()
	dCtx, dCancel := context.WithTimeout(totalCtx, p.directTimeout)
	directStage, directErr := p.probeTLS(dCtx, p.directDial, net.JoinHostPort(targetIP.String(), "443"), fqdn)
	dCancel()
	ev.LatencyDirectMS = time.Since(dStart).Milliseconds()
	ev.DirectStage = directStage

	// DIRECT succeeded -> do NOT consume proxy probe (§4.3)
	if directErr == nil {
		ev.ProxyStage = "SKIPPED"
		ev.Summary = "DIRECT TCP/443 + TLS handshake succeeded"
		return ProbeResult{State: cache.StateDirectOK, Evidence: ev}
	}

	// Certificate error on DIRECT means we reached the endpoint (or MITM/bad cert), NOT a network block (§4.3, §5.3).
	if directStage == "CERT_ERR" {
		ev.ProxyStage = "SKIPPED"
		ev.Summary = fmt.Sprintf("DIRECT TLS certificate error: %v", directErr)
		return ProbeResult{State: cache.StateUnknown, Evidence: ev}
	}

	// Step 3: PROXY probe via SOCKS5 CONNECT domain (matches real proxy DNS strategy) + strict TLS cert check
	if p.proxyDial == nil {
		ev.ProxyStage = "SKIPPED"
		ev.Summary = "DIRECT failed and proxy dialer not configured"
		return ProbeResult{State: cache.StateUnknown, Evidence: ev}
	}

	pStart := time.Now()
	pCtx, pCancel := context.WithTimeout(totalCtx, p.proxyTimeout)
	proxyStage, proxyErr := p.probeTLS(pCtx, p.proxyDial, net.JoinHostPort(fqdn, "443"), fqdn)
	pCancel()
	ev.LatencyProxyMS = time.Since(pStart).Milliseconds()
	ev.ProxyStage = proxyStage

	if proxyErr != nil {
		// Both DIRECT and PROXY failed -> NEVER classify as GFW/PROXY_OK (§4.3)
		ev.Summary = fmt.Sprintf("both DIRECT (%s) and PROXY (%s) failed", directStage, proxyStage)
		return ProbeResult{State: cache.StateUnknown, Evidence: ev}
	}

	if !ev.PathVerified {
		ev.Summary = "DIRECT failed and PROXY succeeded, but path verification is incomplete (PATH_UNVERIFIED)"
		return ProbeResult{State: cache.StateUnknown, Evidence: ev}
	}

	ev.Summary = fmt.Sprintf("DIRECT failed (%s), PROXY TCP/443 + TLS succeeded via %s", directStage, ps.ProxyGroup)
	return ProbeResult{State: cache.StateProxyOK, Evidence: ev}
}

func (p *Prober) probeTLS(ctx context.Context, dial DialFunc, dialAddr, sni string) (string, error) {
	if dial == nil {
		return "SKIPPED", errors.New("dialer is nil")
	}
	conn, err := dial(ctx, "tcp", dialAddr)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || isTimeout(err) {
			return "TIMEOUT", err
		}
		return "TCP_FAIL", err
	}
	defer conn.Close()

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}

	tlsCfg := &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: false,
		MinVersion:         tls.VersionTLS12,
		RootCAs:            p.rootCAs,
	}
	tlsConn := tls.Client(conn, tlsCfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		if isCertErr(err) {
			return "CERT_ERR", err
		}
		if errors.Is(err, context.DeadlineExceeded) || isTimeout(err) {
			return "TIMEOUT", err
		}
		return "TLS_FAIL", err
	}
	// Strictly TCP connect + TLS handshake only; close cleanly without sending any HTTP request bytes.
	return "OK", nil
}

func isCertErr(err error) bool {
	var ua x509.UnknownAuthorityError
	var hn x509.HostnameError
	var ci x509.CertificateInvalidError
	var si x509.SystemRootsError
	return errors.As(err, &ua) || errors.As(err, &hn) || errors.As(err, &ci) || errors.As(err, &si)
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
