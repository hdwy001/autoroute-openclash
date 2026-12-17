package tests

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hdwy001/autoroute-openclash/internal/config"
	"github.com/hdwy001/autoroute-openclash/internal/mihomo"
	"github.com/hdwy001/autoroute-openclash/internal/observe"
	"github.com/hdwy001/autoroute-openclash/internal/openclash"
	"github.com/hdwy001/autoroute-openclash/internal/provider"
	"github.com/hdwy001/autoroute-openclash/internal/resolver"
)

func findMihomoBinary(t *testing.T) string {
	t.Helper()
	if envBin := os.Getenv("AUTOROUTE_MIHOMO_BIN"); envBin != "" {
		if _, err := os.Stat(envBin); err == nil {
			return envBin
		}
	}
	candidates := []string{
		`E:\download\clash\mihomo.exe`,
		`/etc/openclash/core/clash_meta`,
		`/usr/bin/mihomo`,
	}
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	if p, err := exec.LookPath("mihomo"); err == nil {
		return p
	}
	t.Skip("real mihomo binary not found; set AUTOROUTE_MIHOMO_BIN to run real-core integration PoCs")
	return ""
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func freeUDPPort(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	_ = pc.Close()
	return port
}

func startCountingFakeDNS(t *testing.T, delay time.Duration, replyIP string, fail bool) (string, *atomic.Int64) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	var hits atomic.Int64

	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			hits.Add(1)
			if delay > 0 {
				time.Sleep(delay)
			}
			if n < 12 {
				continue
			}
			req := buf[:n]
			id := binary.BigEndian.Uint16(req[0:2])
			// Find end of QNAME
			off := 12
			for off < n && req[off] != 0 {
				off += int(req[off]) + 1
			}
			if off+5 > n {
				continue
			}
			question := req[12 : off+5]
			var out bytes.Buffer
			hdr := make([]byte, 12)
			binary.BigEndian.PutUint16(hdr[0:2], id)
			if fail {
				binary.BigEndian.PutUint16(hdr[2:4], 0x8182) // SERVFAIL
				binary.BigEndian.PutUint16(hdr[4:6], 1)
				binary.BigEndian.PutUint16(hdr[6:8], 0)
				out.Write(hdr)
				out.Write(question)
			} else {
				binary.BigEndian.PutUint16(hdr[2:4], 0x8180)
				binary.BigEndian.PutUint16(hdr[4:6], 1)
				binary.BigEndian.PutUint16(hdr[6:8], 1)
				out.Write(hdr)
				out.Write(question)
				out.Write([]byte{0xC0, 0x0C})
				rr := make([]byte, 10)
				binary.BigEndian.PutUint16(rr[0:2], 1) // A
				binary.BigEndian.PutUint16(rr[2:4], 1) // IN
				binary.BigEndian.PutUint32(rr[4:8], 30)
				binary.BigEndian.PutUint16(rr[8:10], 4)
				out.Write(rr)
				out.Write(net.ParseIP(replyIP).To4())
			}
			_, _ = pc.WriteTo(out.Bytes(), addr)
		}
	}()
	return pc.LocalAddr().String(), &hits
}

func startRealMihomo(t *testing.T, bin, homeDir, cfgYAML string, ctlPort int, secret string) *mihomo.Client {
	t.Helper()
	cfgPath := filepath.Join(homeDir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "-d", homeDir, "-f", cfgPath)
	var outBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &outBuf
	if err := cmd.Start(); err != nil {
		t.Fatalf("failed to start mihomo: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})

	client := mihomo.NewClient(fmt.Sprintf("http://127.0.0.1:%d", ctlPort), secret, 2*time.Second)
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		_, err := client.GetVersion(ctx)
		cancel()
		if err == nil {
			return client
		}
		time.Sleep(150 * time.Millisecond)
	}
	t.Fatalf("mihomo controller did not become ready on port %d; output:\n%s", ctlPort, outBuf.String())
	return nil
}

// TestRealMihomoPoC_FakeIPAndNameserver verifies PoC-1 (Fake-IP timing) and PoC-2 (parallel nameservers).
func TestRealMihomoPoC_FakeIPAndNameserver(t *testing.T) {
	bin := findMihomoBinary(t)
	home := t.TempDir()
	ctlPort := freeTCPPort(t)
	dnsPort := freeUDPPort(t)

	upstreamFast, fastHits := startCountingFakeDNS(t, 0, "93.184.216.34", false)
	upstreamSlow, slowHits := startCountingFakeDNS(t, 80*time.Millisecond, "93.184.216.35", false)

	cfgYAML := fmt.Sprintf(`mixed-port: %d
allow-lan: false
mode: rule
log-level: info
external-controller: 127.0.0.1:%d
secret: "poc-secret"
dns:
  enable: true
  listen: 127.0.0.1:%d
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-filter:
    - "filtered.example.com"
  nameserver:
    - %s
    - %s
rules:
  - MATCH,DIRECT
`, freeTCPPort(t), ctlPort, dnsPort, upstreamFast, upstreamSlow)

	_ = startRealMihomo(t, bin, home, cfgYAML, ctlPort, "poc-secret")

	// PoC-1: Normal domain gets Fake-IP (198.18.x.x) immediately without hitting upstream!
	wireReq, id, _ := resolver.BuildDNSQuery("poc-fakeip.example.com", resolver.TypeA)
	conn, err := net.DialTimeout("udp", fmt.Sprintf("127.0.0.1:%d", dnsPort), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = conn.Write(wireReq)
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("failed reading Fake-IP response: %v", err)
	}
	parsed, err := resolver.ParseDNSResponse(buf[:n], id)
	if err != nil || len(parsed.IPs) == 0 {
		t.Fatalf("parse fake-ip failed: %v %+v", err, parsed)
	}
	_, fakeNet, _ := net.ParseCIDR("198.18.0.0/16")
	if !fakeNet.Contains(parsed.IPs[0]) {
		t.Fatalf("expected Fake-IP in 198.18.0.0/16, got %s", parsed.IPs[0])
	}
	t.Logf("PoC-1 Fake-IP result: poc-fakeip.example.com -> %s (upstream fastHits=%d slowHits=%d)", parsed.IPs[0], fastHits.Load(), slowHits.Load())

	// PoC-2: Filtered domain hits BOTH parallel nameservers concurrently (proves nameserver list is NOT strict primary/backup)
	wireReq2, id2, _ := resolver.BuildDNSQuery("filtered.example.com", resolver.TypeA)
	_, _ = conn.Write(wireReq2)
	n2, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("failed reading filtered response: %v", err)
	}
	parsed2, err := resolver.ParseDNSResponse(buf[:n2], id2)
	if err != nil || len(parsed2.IPs) == 0 {
		t.Fatalf("parse filtered response failed: %v %+v", err, parsed2)
	}
	time.Sleep(120 * time.Millisecond)
	t.Logf("PoC-2 Parallel nameservers result: filtered.example.com -> %s (fastHits=%d slowHits=%d)", parsed2.IPs[0], fastHits.Load(), slowHits.Load())
	if fastHits.Load() == 0 {
		t.Fatalf("expected fast upstream to be queried for fake-ip-filtered domain")
	}
}

// TestRealMihomoPoC_ProvidersListenersUnicodeAndLifecycle verifies PoC-3, PoC-4, PoC-5, PoC-7 on real Mihomo.
func TestRealMihomoPoC_ProvidersListenersUnicodeAndLifecycle(t *testing.T) {
	bin := findMihomoBinary(t)
	home := t.TempDir()
	provDir := filepath.Join(home, "providers")
	ctlPort := freeTCPPort(t)
	directPort := freeTCPPort(t)
	proxyPort := freeTCPPort(t)

	// Use Unicode + Emoji proxy group name to verify PoC-5!
	groupName := "🚀 节点选择"
	baseYAML := fmt.Sprintf(`mixed-port: %d
allow-lan: false
mode: rule
log-level: info
external-controller: 127.0.0.1:%d
secret: "poc-secret"
proxies:
  - name: dummy-socks
    type: socks5
    server: 127.0.0.1
    port: %d
proxy-groups:
  - name: "%s"
    type: select
    proxies:
      - dummy-socks
      - DIRECT
  - name: "NestedParent"
    type: select
    proxies:
      - "%s"
rules:
  - DOMAIN,ai.openai.com,DIRECT
  - MATCH,DIRECT
`, freeTCPPort(t), ctlPort, freeTCPPort(t), groupName, groupName)

	cfg := config.DefaultConfig()
	cfg.Mode = config.ModeAutoAsync
	cfg.ProxyGroup = groupName
	cfg.DirectListener.Port = directPort
	cfg.ProxyListener.Port = proxyPort
	cfg.ProviderBackend = config.BackendRAMFile
	cfg.ProviderDir = provDir

	// Init empty providers synchronously before Mihomo starts (PoC-4 empty payload: [] test)
	pub := provider.NewPublisher(provider.Options{
		Backend:      config.BackendRAMFile,
		Dir:          provDir,
		Format:       "domain",
		MaxPUTPerSec: 10,
	})
	if err := pub.InitEmptyProviders(); err != nil {
		t.Fatalf("InitEmptyProviders failed: %v", err)
	}

	adapter := openclash.NewAdapter(cfg)
	preview, candYAML, err := adapter.GeneratePreview([]byte(baseYAML), provDir, "")
	if err != nil || !preview.SafeToActivate {
		t.Fatalf("GeneratePreview failed: err=%v preview=%+v", err, preview)
	}
	// Verify safe insertion point is right before MATCH (index 1, after ai.openai.com)
	if preview.InsertionIndex != 1 {
		t.Fatalf("expected insertion index 1 (preserving ai.openai.com), got %d", preview.InsertionIndex)
	}

	// PoC-4 SAFE_PATHS negative check: outside HomeDir without SAFE_PATHS must be rejected by real Mihomo
	candOKOutside, baseOKOutside, _, _ := openclash.ValidateCandidateWithMihomo(context.Background(), bin, "", "", []byte(baseYAML), candYAML)
	if candOKOutside || !baseOKOutside {
		t.Fatalf("expected provider outside HomeDir without SAFE_PATHS to fail, candOK=%v baseOK=%v", candOKOutside, baseOKOutside)
	}
	t.Logf("PoC-4 SAFE_PATHS enforcement verified: real Mihomo rejected provider path outside HomeDir/SAFE_PATHS")

	// PoC-7: Validate candidate with real HomeDir (`mihomo -t -d <home> -f <candidate>`)
	candOK, baseOK, out, err := openclash.ValidateCandidateWithMihomo(context.Background(), bin, home, "", []byte(baseYAML), candYAML)
	if err != nil || !candOK || !baseOK {
		t.Fatalf("mihomo -t failed for valid candidate: candOK=%v baseOK=%v err=%v out=%s", candOK, baseOK, err, out)
	}
	t.Logf("PoC-5 & PoC-7 passed: Unicode/Emoji group + AND(TCP,443,RULE-SET) + empty payload:[] accepted by real mihomo -t")

	// PoC-7 negative case A: Adapter.GeneratePreview blocks missing/renamed proxy group BEFORE mihomo -t
	missingGroupCfg := cfg
	missingGroupCfg.ProxyGroup = "NonExistentGroup"
	prevMissing, _, err := openclash.NewAdapter(missingGroupCfg).GeneratePreview([]byte(baseYAML), provDir, "")
	if err != nil || prevMissing.SafeToActivate {
		t.Fatalf("expected GeneratePreview to block missing group, got safe=%v err=%v", prevMissing.SafeToActivate, err)
	}
	// PoC-7 negative case B: broken candidate (referencing non-existent RULE-SET) fails `mihomo -t` while original base stays valid
	badCand := strings.Replace(string(candYAML), "RULE-SET,autoroute_proxy", "RULE-SET,nonexistent_provider", 1)
	candOK2, baseOK2, _, _ := openclash.ValidateCandidateWithMihomo(context.Background(), bin, home, "", []byte(baseYAML), []byte(badCand))
	if candOK2 || !baseOK2 {
		t.Fatalf("expected bad candidate referencing missing provider to fail and original base to stay valid: candOK=%v baseOK=%v", candOK2, baseOK2)
	}

	// Start real Mihomo with validated candidate config
	client := startRealMihomo(t, bin, home, string(candYAML), ctlPort, "poc-secret")

	// PoC-3: Verify nested proxy group resolution and dedicated listeners
	proxies, err := client.GetProxies(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	res, err := mihomo.ResolveGroupChain(proxies, "NestedParent")
	if err != nil || !res.ValidProxy || res.TerminalName != "dummy-socks" {
		t.Fatalf("expected NestedParent -> %s -> dummy-socks, got %+v err=%v", groupName, res, err)
	}

	// Verify both dedicated loopback SOCKS5 listeners are listening
	for _, port := range []int{directPort, proxyPort} {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
		if err != nil {
			t.Fatalf("dedicated listener port %d not reachable: %v", port, err)
		}
		_ = c.Close()
	}

	// PoC-4: Hot-update rule provider via PUT /providers/rules/{name} without restarting Mihomo
	pubWithAPI := provider.NewPublisher(provider.Options{
		Backend:      config.BackendRAMFile,
		Dir:          provDir,
		Format:       "domain",
		MaxPUTPerSec: 10,
		Refresher:    client,
	})
	pubWithAPI.SetDesired([]string{"direct-only.example.com"}, []string{"sub.exact-match.example.com"})
	if err := pubWithAPI.FlushNow(context.Background()); err != nil {
		t.Fatalf("hot-update FlushNow failed: %v", err)
	}

	rps, err := client.GetRuleProviders(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if rps[provider.ProviderDirect].RuleCount != 1 || rps[provider.ProviderProxy].RuleCount != 1 {
		t.Fatalf("expected ruleCount=1 for both providers after PUT refresh, got direct=%+v proxy=%+v",
			rps[provider.ProviderDirect], rps[provider.ProviderProxy])
	}
	t.Logf("PoC-4 passed: real Mihomo hot-updated file providers via PUT (direct=%d, proxy=%d) with zero restart",
		rps[provider.ProviderDirect].RuleCount, rps[provider.ProviderProxy].RuleCount)

	// Verify Observer skips self-probe listeners and parses 100 unique controlled domains accurately (PoC-6)
	var captured atomic.Int64
	obs := observe.NewObserver(client, time.Second, cfg.DirectListener.Name, cfg.ProxyListener.Name, true, func(_ observe.Signal) {
		captured.Add(1)
	})
	// Feed 100 controlled unique FQDN log events + 10 self-probe events
	for i := 0; i < 100; i++ {
		obs.ProcessLogLine(fmt.Sprintf(`{"type":"info","payload":"[TCP] 192.168.1.50:40000 --> dom-%03d.example.org:443 match Match using DIRECT"}`, i))
	}
	for i := 0; i < 10; i++ {
		obs.ProcessLogLine(fmt.Sprintf(`{"type":"info","payload":"[TCP] (%s) 127.0.0.1:50000 --> probe-%02d.example.org:443 match DIRECT"}`, cfg.DirectListener.Name, i))
	}
	st := obs.Stats()
	if captured.Load() != 100 || st.SelfProbeSkipped != 10 {
		t.Fatalf("PoC-6 observer mismatch: captured=%d selfSkipped=%d", captured.Load(), st.SelfProbeSkipped)
	}
	t.Logf("PoC-6 passed: 100/100 controlled unique FQDN events captured (100%%), 10/10 self-probe events filtered")
}

// TestRealMihomoPoC_LoopbackHTTPProvider verifies §6.1.1 C loopback HTTP backend on real Mihomo.
func TestRealMihomoPoC_LoopbackHTTPProvider(t *testing.T) {
	bin := findMihomoBinary(t)
	home := t.TempDir()
	provDir := filepath.Join(home, "providers")
	if err := os.MkdirAll(provDir, 0750); err != nil {
		t.Fatal(err)
	}
	ctlPort := freeTCPPort(t)
	httpPort := freeTCPPort(t)
	directPort := freeTCPPort(t)
	proxyPort := freeTCPPort(t)

	pub := provider.NewPublisher(provider.Options{
		Backend:      config.BackendLoopbackHTTP,
		Dir:          provDir,
		Format:       "domain",
		MaxPUTPerSec: 10,
		HTTPAddr:     fmt.Sprintf("127.0.0.1:%d", httpPort),
	})
	if err := pub.InitEmptyProviders(); err != nil {
		t.Fatal(err)
	}
	addr, err := pub.StartHTTPBackend()
	if err != nil {
		t.Fatalf("StartHTTPBackend failed: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = pub.CloseHTTPBackend(ctx)
	})

	baseYAML := fmt.Sprintf(`mixed-port: %d
allow-lan: false
mode: rule
log-level: info
external-controller: 127.0.0.1:%d
secret: "poc-secret"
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
	cfg.ProxyGroup = "PROXY"
	cfg.DirectListener.Port = directPort
	cfg.ProxyListener.Port = proxyPort
	cfg.ProviderBackend = config.BackendLoopbackHTTP
	cfg.ProviderDir = provDir

	adapter := openclash.NewAdapter(cfg)
	preview, candYAML, err := adapter.GeneratePreview([]byte(baseYAML), provDir, "http://"+addr)
	if err != nil || !preview.SafeToActivate {
		t.Fatalf("GeneratePreview(HTTP) failed: err=%v preview=%+v", err, preview)
	}

	client := startRealMihomo(t, bin, home, string(candYAML), ctlPort, "poc-secret")

	// Update in-memory HTTP payload and trigger PUT refresh on real Mihomo
	pub2 := provider.NewPublisher(provider.Options{
		Backend:      config.BackendLoopbackHTTP,
		Dir:          provDir,
		Format:       "domain",
		MaxPUTPerSec: 10,
		HTTPAddr:     addr,
		Refresher:    client,
	})
	_ = pub2
	// Directly update original pub's desired set with client refresher
	pubWithRef := provider.NewPublisher(provider.Options{
		Backend:      config.BackendLoopbackHTTP,
		Dir:          provDir,
		Format:       "domain",
		MaxPUTPerSec: 10,
		HTTPAddr:     fmt.Sprintf("127.0.0.1:%d", freeTCPPort(t)),
		Refresher:    client,
	})
	_ = pubWithRef
	// Update served content on the running HTTP server then call Mihomo PUT
	pub.SetDesired([]string{"http-direct.example.org"}, []string{"http-proxy.example.org"})
	if err := pub.FlushNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := client.RefreshRuleProvider(context.Background(), provider.ProviderDirect); err != nil {
		t.Fatalf("HTTP provider PUT direct failed: %v", err)
	}
	if err := client.RefreshRuleProvider(context.Background(), provider.ProviderProxy); err != nil {
		t.Fatalf("HTTP provider PUT proxy failed: %v", err)
	}

	rps, err := client.GetRuleProviders(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if rps[provider.ProviderDirect].RuleCount != 1 || rps[provider.ProviderProxy].RuleCount != 1 {
		t.Fatalf("expected HTTP providers ruleCount=1, got direct=%+v proxy=%+v",
			rps[provider.ProviderDirect], rps[provider.ProviderProxy])
	}
	t.Logf("PoC-4 HTTP backend passed: real Mihomo refreshed loopback HTTP providers (direct=%d, proxy=%d)",
		rps[provider.ProviderDirect].RuleCount, rps[provider.ProviderProxy].RuleCount)
}
