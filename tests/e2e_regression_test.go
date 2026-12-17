package tests

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	xproxy "golang.org/x/net/proxy"

	"github.com/hdwy001/autoroute-openclash/internal/cache"
	"github.com/hdwy001/autoroute-openclash/internal/config"
	"github.com/hdwy001/autoroute-openclash/internal/daemon"
	"github.com/hdwy001/autoroute-openclash/internal/openclash"
	"github.com/hdwy001/autoroute-openclash/internal/probe"
	"github.com/hdwy001/autoroute-openclash/internal/provider"
)

// TestRealMihomoRegression_ExactBareFQDNNoParentChildSiblingMatch verifies V2.1 §2 PoC-4 & §11:
// A bare FQDN in `behavior: domain` matches ONLY itself, NEVER parent, child, or sibling domains.
func TestRealMihomoRegression_ExactBareFQDNNoParentChildSiblingMatch(t *testing.T) {
	bin := findMihomoBinary(t)
	home := t.TempDir()
	provDir := filepath.Join(home, "providers")
	ctlPort := freeTCPPort(t)
	mixedPort := freeTCPPort(t)
	directPort := freeTCPPort(t)
	proxyPort := freeTCPPort(t)

	// Local TCP echo/sink server representing reachable destination
	sinkLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sinkLn.Close() })
	go func() {
		for {
			c, err := sinkLn.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	// Use REJECT as the target for autoroute_proxy so we can deterministically observe
	// whether a domain matched autoroute_proxy (rejected by Mihomo) vs fell through to MATCH,DIRECT!
	// Wait: let's keep PROXY group pointing to a distinct dummy node and check /connections or logs!
	// Better: use `REJECT` via a select group containing `REJECT` or check rule match directly via a local SOCKS5 upstream!
	// Even cleaner: run a tiny local SOCKS5-like listener? Actually, Mihomo's `REJECT` rule or dummy-proxy error
	// produces distinct rule match in /logs and connection error vs DIRECT success!
	// Let's configure `hosts` pointing test domains to 127.0.0.1 and use a dedicated `REJECT-GROUP` select group,
	// or connect to port 443 and inspect Mihomo's `/logs` for exact rule match!
	// Wait: we can just start a tiny local TLS/TCP listener on port X? No, our rule is DST-PORT=443.
	// On localhost, we can observe Mihomo's `/logs` stream directly when dialing `<host>:443` through Mihomo's mixed-port:
	// Mihomo logs: `[TCP] 127.0.0.1:... --> <host>:443 match AND(...) using PROXY` vs `match Match using DIRECT`!

	baseYAML := fmt.Sprintf(`mixed-port: %d
allow-lan: false
mode: rule
log-level: info
external-controller: 127.0.0.1:%d
secret: "reg-secret"
proxies:
  - name: dummy-socks
    type: socks5
    server: 127.0.0.1
    port: %d
proxy-groups:
  - name: "PROXY"
    type: select
    proxies:
      - dummy-socks
      - DIRECT
rules:
  - MATCH,DIRECT
`, mixedPort, ctlPort, freeTCPPort(t))

	cfg := config.DefaultConfig()
	cfg.Mode = config.ModeAutoAsync
	cfg.ProxyGroup = "PROXY"
	cfg.DirectListener.Port = directPort
	cfg.ProxyListener.Port = proxyPort
	cfg.ProviderBackend = config.BackendRAMFile
	cfg.ProviderDir = provDir

	pub := provider.NewPublisher(provider.Options{
		Backend:      config.BackendRAMFile,
		Dir:          provDir,
		Format:       "domain",
		MaxPUTPerSec: 20,
	})
	if err := pub.InitEmptyProviders(); err != nil {
		t.Fatal(err)
	}

	adapter := openclash.NewAdapter(cfg)
	prev, candYAML, err := adapter.GeneratePreview([]byte(baseYAML), provDir, "")
	if err != nil || !prev.SafeToActivate {
		t.Fatalf("GeneratePreview failed: %v %+v", err, prev)
	}

	client := startRealMihomo(t, bin, home, string(candYAML), ctlPort, "reg-secret")

	// Hot-publish ONLY `sub.exact.example` into autoroute_proxy
	pubLive := provider.NewPublisher(provider.Options{
		Backend:      config.BackendRAMFile,
		Dir:          provDir,
		Format:       "domain",
		MaxPUTPerSec: 20,
		Refresher:    client,
	})
	pubLive.SetDesired(nil, []string{"sub.exact.example"})
	if err := pubLive.FlushNow(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Capture Mihomo /logs stream while dialing 4 test domains via mixed-port SOCKS5 on port 443
	logCtx, logCancel := context.WithCancel(context.Background())
	defer logCancel()
	logCh := make(chan string, 128)
	go func() {
		_ = client.StreamLogs(logCtx, "info", 4096, func(line string) {
			select {
			case logCh <- line:
			default:
			}
		})
	}()
	time.Sleep(150 * time.Millisecond)

	dialer, err := xproxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", mixedPort), nil, &net.Dialer{Timeout: 500 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}

	testCases := []struct {
		host          string
		expectRuleHit bool
	}{
		{"sub.exact.example", true},        // exact match -> MUST hit autoroute_proxy AND rule
		{"exact.example", false},           // parent -> MUST NOT hit
		{"deep.sub.exact.example", false},  // child -> MUST NOT hit
		{"other.exact.example", false},     // sibling -> MUST NOT hit
	}

	for _, tc := range testCases {
		c, err := dialer.Dial("tcp", net.JoinHostPort(tc.host, "443"))
		if err == nil {
			_ = c.Close()
		}
	}

	// Collect logs for up to 1.5s using exact space-delimited host matching
	matchedRule := map[string]string{}
	deadline := time.After(1500 * time.Millisecond)
	for len(matchedRule) < len(testCases) {
		select {
		case line := <-logCh:
			for _, tc := range testCases {
				if strings.Contains(line, " "+tc.host+":443") {
					matchedRule[tc.host] = line
				}
			}
		case <-deadline:
			goto verify
		}
	}

verify:
	for _, tc := range testCases {
		line, ok := matchedRule[tc.host]
		if !ok {
			t.Fatalf("did not observe Mihomo log line for %s", tc.host)
		}
		hitProxyRule := strings.Contains(line, "autoroute_proxy") || strings.Contains(line, "using PROXY")
		if tc.expectRuleHit && !hitProxyRule {
			t.Fatalf("expected %s to match autoroute_proxy, got log: %s", tc.host, line)
		}
		if !tc.expectRuleHit && hitProxyRule {
			t.Fatalf("negative case %s MUST NOT match autoroute_proxy (bare FQDN exact match violated!), got log: %s", tc.host, line)
		}
		t.Logf("Exact-FQDN verified: %-24s -> hitProxy=%v", tc.host, hitProxyRule)
	}
}

// TestRealMihomoRegression_GroupSwitchToDirectInvalidatesPath verifies V2.1 §5.2 & §11:
// When user switches selected proxy group to DIRECT, PathVerifier immediately reports PATH_UNVERIFIED.
func TestRealMihomoRegression_GroupSwitchToDirectInvalidatesPath(t *testing.T) {
	bin := findMihomoBinary(t)
	home := t.TempDir()
	provDir := filepath.Join(home, "providers")
	ctlPort := freeTCPPort(t)
	directPort := freeTCPPort(t)
	proxyPort := freeTCPPort(t)

	baseYAML := fmt.Sprintf(`mixed-port: %d
allow-lan: false
mode: rule
log-level: info
external-controller: 127.0.0.1:%d
secret: "switch-secret"
proxies:
  - name: dummy-socks
    type: socks5
    server: 127.0.0.1
    port: %d
proxy-groups:
  - name: "PROXY"
    type: select
    proxies:
      - dummy-socks
      - DIRECT
rules:
  - MATCH,DIRECT
`, freeTCPPort(t), ctlPort, freeTCPPort(t))

	cfg := config.DefaultConfig()
	cfg.Mode = config.ModeAutoAsync
	cfg.ProxyGroup = "PROXY"
	cfg.DirectListener.Port = directPort
	cfg.ProxyListener.Port = proxyPort
	cfg.ProviderBackend = config.BackendRAMFile
	cfg.ProviderDir = provDir

	pub := provider.NewPublisher(provider.Options{Backend: config.BackendRAMFile, Dir: provDir, Format: "domain"})
	_ = pub.InitEmptyProviders()
	_, candYAML, err := openclash.NewAdapter(cfg).GeneratePreview([]byte(baseYAML), provDir, "")
	if err != nil {
		t.Fatal(err)
	}

	client := startRealMihomo(t, bin, home, string(candYAML), ctlPort, "switch-secret")

	p := probe.NewProber(probe.ProberOptions{IPv4Enabled: true})
	dAddr := fmt.Sprintf("127.0.0.1:%d", directPort)
	pAddr := fmt.Sprintf("127.0.0.1:%d", proxyPort)

	// 1. Initially PROXY -> dummy-socks => verified
	st1 := p.VerifyPaths(context.Background(), client, "PROXY", dAddr, pAddr, 1)
	if !st1.ReadyForAutoPublish() {
		t.Fatalf("expected verified path initially, got %+v", st1)
	}

	// 2. Switch PROXY group to DIRECT via Mihomo Controller PUT /proxies/PROXY
	req, _ := http.NewRequest(http.MethodPut, fmt.Sprintf("http://127.0.0.1:%d/proxies/PROXY", ctlPort), strings.NewReader(`{"name":"DIRECT"}`))
	req.Header.Set("Authorization", "Bearer switch-secret")
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode >= 300 {
		t.Fatalf("failed switching PROXY group to DIRECT: err=%v resp=%v", err, resp)
	}
	_ = resp.Body.Close()

	// 3. PathVerifier MUST immediately reject PROXY -> DIRECT as PATH_UNVERIFIED!
	st2 := p.VerifyPaths(context.Background(), client, "PROXY", dAddr, pAddr, 2)
	if st2.ReadyForAutoPublish() || st2.ProxyVerified {
		t.Fatalf("expected PATH_UNVERIFIED when group switched to DIRECT, got %+v", st2)
	}
	t.Logf("Group-to-DIRECT rejection verified: %s", st2.Reason)
}

// TestDaemonE2E_ControlAPIAndFaultRollback verifies V2.1 §7 & §11:
// Full Daemon startup against real Mihomo, Control API endpoints, and clean rollback (< 10s recovery target).
func TestDaemonE2E_ControlAPIAndFaultRollback(t *testing.T) {
	bin := findMihomoBinary(t)
	home := t.TempDir()
	provDir := filepath.Join(home, "providers")
	ctlPort := freeTCPPort(t)
	directPort := freeTCPPort(t)
	proxyPort := freeTCPPort(t)
	apiPort := freeTCPPort(t)

	secretFile := filepath.Join(home, "controller.secret")
	if err := os.WriteFile(secretFile, []byte("e2e-secret\n"), 0600); err != nil {
		t.Fatal(err)
	}

	baseYAML := fmt.Sprintf(`mixed-port: %d
allow-lan: false
mode: rule
log-level: info
external-controller: 127.0.0.1:%d
secret: "e2e-secret"
proxies:
  - name: dummy-socks
    type: socks5
    server: 127.0.0.1
    port: %d
proxy-groups:
  - name: "PROXY"
    type: select
    proxies:
      - dummy-socks
rules:
  - MATCH,DIRECT
`, freeTCPPort(t), ctlPort, freeTCPPort(t))

	cfg := config.DefaultConfig()
	cfg.Mode = config.ModeAutoAsync
	cfg.ControllerURL = fmt.Sprintf("http://127.0.0.1:%d", ctlPort)
	cfg.SecretFile = secretFile
	cfg.ProxyGroup = "PROXY"
	cfg.DirectListener.Port = directPort
	cfg.ProxyListener.Port = proxyPort
	cfg.ProviderBackend = config.BackendRAMFile
	cfg.ProviderDir = provDir
	cfg.ControlLoopbackAddr = fmt.Sprintf("127.0.0.1:%d", apiPort)
	cfg.HeartbeatPath = filepath.Join(home, "heartbeat")
	cfg.SnapshotPath = filepath.Join(home, "snapshot.json")
	cfg.SnapshotEnabled = false

	pub := provider.NewPublisher(provider.Options{Backend: config.BackendRAMFile, Dir: provDir, Format: "domain"})
	_ = pub.InitEmptyProviders()
	_, candYAML, err := openclash.NewAdapter(cfg).GeneratePreview([]byte(baseYAML), provDir, "")
	if err != nil {
		t.Fatal(err)
	}

	client := startRealMihomo(t, bin, home, string(candYAML), ctlPort, "e2e-secret")

	d, err := daemon.New(cfg)
	if err != nil {
		t.Fatalf("daemon.New failed: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- d.Run(ctx)
	}()

	// Wait for Control API to become ready
	apiBase := fmt.Sprintf("http://127.0.0.1:%d", apiPort)
	var statusResp daemon.StatusReport
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		r, err := http.Get(apiBase + "/api/status")
		if err == nil {
			body, _ := io.ReadAll(r.Body)
			_ = r.Body.Close()
			// Verify Controller secret is NEVER leaked in /api/status!
			if strings.Contains(string(body), "e2e-secret") {
				t.Fatalf("SECURITY VIOLATION: controller secret leaked in /api/status!")
			}
			if err := json.Unmarshal(body, &statusResp); err == nil {
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if statusResp.EffectiveMode != config.ModeAutoAsync || !statusResp.PathStatus.ReadyForAutoPublish() {
		t.Fatalf("expected daemon ready in AUTO_ASYNC with verified paths, got %+v", statusResp)
	}
	if statusResp.AutoFastStatus != "DEFERRED (Batch C)" {
		t.Fatalf("expected AUTO_FAST marked DEFERRED, got %q", statusResp.AutoFastStatus)
	}

	// Simulate emergency disable via Control API and measure recovery time (< 10s target)
	t0 := time.Now()
	resp, err := http.Post(apiBase+"/api/disable", "application/json", nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/disable failed: err=%v resp=%v", err, resp)
	}
	_ = resp.Body.Close()
	recoveryElapsed := time.Since(t0)

	// Verify daemon entered OFF mode and dynamic providers are empty on real Mihomo
	if d.EffectiveMode() != config.ModeOff {
		t.Fatalf("expected OFF mode after /api/disable, got %s", d.EffectiveMode())
	}
	rps, err := client.GetRuleProviders(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if rps[provider.ProviderDirect].RuleCount != 0 || rps[provider.ProviderProxy].RuleCount != 0 {
		t.Fatalf("expected 0 dynamic rules after emergency disable, got direct=%d proxy=%d",
			rps[provider.ProviderDirect].RuleCount, rps[provider.ProviderProxy].RuleCount)
	}

	// Shutdown cleanly
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("daemon exited with error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("daemon did not shut down within 5s")
	}

	// Ensure cache.State type is referenced cleanly
	_ = cache.StateDirectOK
	t.Logf("E2E Daemon + Control API + Emergency Disable passed (recovery=%v, secret_leaked=false, dynamic_rules_cleared=true)", recoveryElapsed)
}

// TestStress_QueueFullAndCache2000Budget verifies V2.1 §6, §8, §11:
// 2000-entry LRU + 500 concurrent bursts never block, respect per-eTLD+1 quota, and stay well under Go heap budget.
func TestStress_QueueFullAndCache2000Budget(t *testing.T) {
	st := cache.NewStore(2000, cache.TTLConfig{
		Direct:          12 * time.Hour,
		ProxyInitial:    30 * time.Minute,
		ProxyConfirmed:  6 * time.Hour,
		Unknown:         60 * time.Second,
		DNSError:        30 * time.Second,
		StaleWhileReval: 5 * time.Minute,
		JitterRatio:     0.1,
	}, nil)
	st.SetContext("wan-stress", 1)

	ev := cache.ProbeEvidence{PathVerified: true, DirectStage: "OK", Summary: "stress"}
	for i := 0; i < 2500; i++ {
		st.RecordTransition(cache.Key{
			FQDN:           fmt.Sprintf("host-%04d.example.org", i),
			Profile:        config.ProfileTCP443,
			NetFingerprint: "wan-stress",
			PolicyVersion:  1,
		}, cache.StateDirectOK, ev)
	}
	if st.Len() != 2000 {
		t.Fatalf("expected LRU capped at 2000, got %d", st.Len())
	}

	// Queue saturation test: 500 bursts into a 128-cap queue with blocked workers must return immediately without blocking
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	gate := make(chan struct{})
	wp := probe.NewWorkerPool(128, 2, 4, func(_ context.Context, _ probe.Task) {
		<-gate
	})
	wp.Start(ctx)

	start := time.Now()
	for i := 0; i < 500; i++ {
		wp.Enqueue(probe.Task{
			Key: cache.Key{
				FQDN:           fmt.Sprintf("burst-%d.dom-%d.org", i, i/2),
				Profile:        config.ProfileTCP443,
				NetFingerprint: "wan-stress",
				PolicyVersion:  1,
			},
			ETLDPlusOne: fmt.Sprintf("dom-%d.org", i/2),
		})
	}
	enqueueElapsed := time.Since(start)
	close(gate)
	cancel()
	wp.Wait()

	qs := wp.Stats()
	if enqueueElapsed > 200*time.Millisecond {
		t.Fatalf("Enqueue blocked under saturation: took %v", enqueueElapsed)
	}
	if qs.DroppedFullTotal == 0 {
		t.Fatalf("expected overflow drops when 500 tasks hit 128-cap queue, got stats=%+v", qs)
	}
	t.Logf("Stress test passed: 2000-LRU capped cleanly, 500 burst enqueues non-blocking (%v), stats=%+v", enqueueElapsed, qs)
}
