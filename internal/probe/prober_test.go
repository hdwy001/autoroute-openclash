package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hdwy001/autoroute-openclash/internal/cache"
	"github.com/hdwy001/autoroute-openclash/internal/resolver"
)

type stubResolver struct {
	res resolver.Result
}

func (s stubResolver) Resolve(_ context.Context, _ string, _, _ bool) resolver.Result {
	return s.res
}

func startLocalTLSServer(t *testing.T, dnsName string) (string, *x509.CertPool, *atomic.Int32) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var bytesRead atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(500 * time.Millisecond))
				buf := make([]byte, 64)
				n, _ := conn.Read(buf) // triggers handshake and verifies prober sends 0 app bytes
				bytesRead.Add(int32(n))
			}(c)
		}
	}()
	return ln.Addr().String(), pool, &bytesRead
}

func TestProberDirectSuccessSkipsProxyAndSendsZeroHTTPBytes(t *testing.T) {
	tlsAddr, pool, appBytes := startLocalTLSServer(t, "ok.example.com")
	var proxyCalled atomic.Int32

	p := NewProber(ProberOptions{
		Resolver: stubResolver{res: resolver.Result{
			Status: resolver.StatusOK,
			IPs:    []net.IP{net.ParseIP("93.184.216.34")},
		}},
		DirectDial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", tlsAddr)
		},
		ProxyDial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			proxyCalled.Add(1)
			return (&net.Dialer{}).DialContext(ctx, "tcp", tlsAddr)
		},
		IPv4Enabled: true,
		RootCAs:     pool,
	})
	p.SetPathStatus(PathStatus{DirectVerified: true, ProxyVerified: true, IPv4Verified: true, ProxyGroup: "PROXY"})

	res := p.Probe(context.Background(), "ok.example.com")
	if res.State != cache.StateDirectOK {
		t.Fatalf("expected DIRECT_OK, got %+v", res)
	}
	if proxyCalled.Load() != 0 {
		t.Fatalf("expected proxy not called when DIRECT succeeds, got %d", proxyCalled.Load())
	}
	time.Sleep(30 * time.Millisecond)
	if appBytes.Load() != 0 {
		t.Fatalf("prober must NOT send HTTP/app payload bytes, got %d", appBytes.Load())
	}
}

func TestProberDirectFailProxySuccessRequiresVerifiedPath(t *testing.T) {
	tlsAddr, pool, _ := startLocalTLSServer(t, "blocked.example.com")
	p := NewProber(ProberOptions{
		Resolver: stubResolver{res: resolver.Result{
			Status: resolver.StatusOK,
			IPs:    []net.IP{net.ParseIP("93.184.216.34")},
		}},
		DirectDial: func(_ context.Context, _, _ string) (net.Conn, error) {
			return nil, errors.New("connection reset by peer")
		},
		ProxyDial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", tlsAddr)
		},
		IPv4Enabled: true,
		RootCAs:     pool,
	})

	// Unverified path -> must NOT become PROXY_OK
	resUnverified := p.Probe(context.Background(), "blocked.example.com")
	if resUnverified.State != cache.StateUnknown {
		t.Fatalf("expected UNKNOWN when path unverified, got %+v", resUnverified)
	}

	// Verified path -> becomes PROXY_OK
	p.SetPathStatus(PathStatus{DirectVerified: true, ProxyVerified: true, IPv4Verified: true, ProxyGroup: "PROXY"})
	resOK := p.Probe(context.Background(), "blocked.example.com")
	if resOK.State != cache.StateProxyOK {
		t.Fatalf("expected PROXY_OK when path verified, got %+v", resOK)
	}
}

func TestProberCertErrorAndBothFailedNeverBecomeProxyOK(t *testing.T) {
	// Server cert is for other.example.com, probing wrong.example.com triggers CERT_ERR
	tlsAddr, pool, _ := startLocalTLSServer(t, "other.example.com")
	var proxyCalled atomic.Int32
	p := NewProber(ProberOptions{
		Resolver: stubResolver{res: resolver.Result{
			Status: resolver.StatusOK,
			IPs:    []net.IP{net.ParseIP("93.184.216.34")},
		}},
		DirectDial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", tlsAddr)
		},
		ProxyDial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			proxyCalled.Add(1)
			return (&net.Dialer{}).DialContext(ctx, "tcp", tlsAddr)
		},
		IPv4Enabled: true,
		RootCAs:     pool,
	})
	p.SetPathStatus(PathStatus{DirectVerified: true, ProxyVerified: true, IPv4Verified: true, ProxyGroup: "PROXY"})

	res := p.Probe(context.Background(), "wrong.example.com")
	if res.State != cache.StateUnknown || res.Evidence.DirectStage != "CERT_ERR" || proxyCalled.Load() != 0 {
		t.Fatalf("expected UNKNOWN + CERT_ERR + no proxy call, got %+v proxyCalled=%d", res, proxyCalled.Load())
	}

	// Both fail -> UNKNOWN
	pBothFail := NewProber(ProberOptions{
		Resolver: stubResolver{res: resolver.Result{
			Status: resolver.StatusOK,
			IPs:    []net.IP{net.ParseIP("93.184.216.34")},
		}},
		DirectDial:  func(_ context.Context, _, _ string) (net.Conn, error) { return nil, errors.New("rst") },
		ProxyDial:   func(_ context.Context, _, _ string) (net.Conn, error) { return nil, errors.New("rst") },
		IPv4Enabled: true,
	})
	pBothFail.SetPathStatus(PathStatus{DirectVerified: true, ProxyVerified: true, IPv4Verified: true, ProxyGroup: "PROXY"})
	resBoth := pBothFail.Probe(context.Background(), "down.example.com")
	if resBoth.State != cache.StateUnknown {
		t.Fatalf("expected UNKNOWN when both fail, got %+v", resBoth)
	}
}

func TestWorkerPoolSingleflight100Concurrent(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var executed atomic.Int32
	gate := make(chan struct{})
	wp := NewWorkerPool(128, 2, 4, func(_ context.Context, _ Task) {
		executed.Add(1)
		<-gate
	})
	wp.Start(ctx)

	task := Task{
		Key:         cache.Key{FQDN: "same.example.com", Profile: "tcp:443", NetFingerprint: "wan1", PolicyVersion: 1},
		ETLDPlusOne: "example.com",
	}
	accepted := 0
	for i := 0; i < 100; i++ {
		if ok, _ := wp.Enqueue(task); ok {
			accepted++
		}
	}
	close(gate)
	cancel()
	wp.Wait()

	if accepted != 1 || executed.Load() != 1 {
		t.Fatalf("expected 100 concurrent triggers to merge into 1 execution, accepted=%d executed=%d", accepted, executed.Load())
	}
}
