package provider

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hdwy001/autoroute-openclash/internal/config"
)

type mockRefresher struct {
	mu      sync.Mutex
	calls   []string
	failOn  string
}

func (m *mockRefresher) RefreshRuleProvider(_ context.Context, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = append(m.calls, name)
	if m.failOn == name {
		return errors.New("injected PUT failure")
	}
	return nil
}

func TestPublisherRevokeBeforeAddAndPartialRollback(t *testing.T) {
	dir := t.TempDir()
	ref := &mockRefresher{}
	pub := NewPublisher(Options{
		Backend:      config.BackendRAMFile,
		Dir:          dir,
		Format:       "domain",
		MaxPUTPerSec: 100, // fast in unit test
		Refresher:    ref,
	})
	if err := pub.InitEmptyProviders(); err != nil {
		t.Fatal(err)
	}

	// Step 1: publish a.example.com to DIRECT
	pub.SetDesired([]string{"a.example.com"}, nil)
	if err := pub.FlushNow(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Step 2: migrate a.example.com from DIRECT -> PROXY; MUST revoke DIRECT first!
	ref.calls = nil
	pub.SetDesired(nil, []string{"a.example.com"})
	if err := pub.FlushNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(ref.calls) != 2 || ref.calls[0] != ProviderDirect || ref.calls[1] != ProviderProxy {
		t.Fatalf("expected revoke-before-add order [direct, proxy], got %v", ref.calls)
	}

	// Step 3: partial update failure on PROXY rolls back DIRECT to previous confirmed content
	ref.calls = nil
	ref.failOn = ProviderProxy
	pub.SetDesired([]string{"b.example.com"}, []string{"a.example.com", "c.example.com"})
	if err := pub.FlushNow(context.Background()); err == nil {
		t.Fatalf("expected error on injected proxy PUT failure")
	}
	st := pub.Status()
	if !st.Degraded || st.AppliedGeneration == st.DesiredGeneration {
		t.Fatalf("expected degraded and applied != desired after partial failure, got %+v", st)
	}
	rawDirect, err := os.ReadFile(filepath.Join(dir, ProviderDirect+".yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawDirect), "b.example.com") {
		t.Fatalf("expected DIRECT provider rolled back after partial failure, still contains b.example.com: %s", string(rawDirect))
	}
}

func TestPublisherRejectsWildcardAndPrefix(t *testing.T) {
	pub := NewPublisher(Options{Backend: config.BackendRAMFile, Format: "domain"})
	for _, bad := range []string{"+.example.com", ".example.com", "*.example.com"} {
		if _, err := pub.RenderYAML([]string{bad}, ProviderProxy); err == nil {
			t.Fatalf("expected error for non-bare FQDN %q", bad)
		}
	}
}

func TestPublisherSentinelAndRateLimit(t *testing.T) {
	pub := NewPublisher(Options{
		Backend:          config.BackendRAMFile,
		Dir:              t.TempDir(),
		Format:           "domain",
		UseEmptySentinel: true,
		MaxPUTPerSec:     20,
		Refresher:        &mockRefresher{},
	})
	raw, err := pub.RenderYAML(nil, ProviderProxy)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), config.EmptyPlaceholderProxy) {
		t.Fatalf("expected sentinel in empty YAML, got: %s", string(raw))
	}
	start := time.Now()
	pub.SetDesired([]string{"x.example.com"}, []string{"y.example.com"})
	if err := pub.FlushNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) < 40*time.Millisecond {
		t.Fatalf("expected rate limiter delay between 2 PUTs")
	}
}
