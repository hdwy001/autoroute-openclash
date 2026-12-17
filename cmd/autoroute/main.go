package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"github.com/hdwy001/autoroute-openclash/internal/config"
	"github.com/hdwy001/autoroute-openclash/internal/daemon"
	"github.com/hdwy001/autoroute-openclash/internal/health"
	"github.com/hdwy001/autoroute-openclash/internal/mihomo"
	"github.com/hdwy001/autoroute-openclash/internal/provider"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	sub := os.Args[1]
	fs := flag.NewFlagSet(sub, flag.ExitOnError)
	cfgPath := fs.String("config", "/etc/autoroute/config.json", "Path to AutoRoute JSON config")
	socketPath := fs.String("socket", "", "Override control Unix socket path")
	loopbackAddr := fs.String("ctrl", "", "Override control loopback address (host:port)")

	switch sub {
	case "version":
		fmt.Printf("autoroute %s (%s/%s)\n", config.Version, runtime.GOOS, runtime.GOARCH)
		return

	case "init-providers":
		_ = fs.Parse(os.Args[2:])
		cfg := loadConfigOrDefault(*cfgPath)
		pub := provider.NewPublisher(provider.Options{
			Backend:          cfg.ProviderBackend,
			Dir:              cfg.ProviderDir,
			Format:           cfg.ProviderFormat,
			UseEmptySentinel: cfg.UseEmptySentinel,
		})
		if err := pub.InitEmptyProviders(); err != nil {
			fatalf("init-providers failed: %v", err)
		}
		fmt.Printf("initialized empty providers in %s\n", cfg.ProviderDir)
		return

	case "daemon":
		_ = fs.Parse(os.Args[2:])
		cfg := loadConfigOrDefault(*cfgPath)
		if *socketPath != "" {
			cfg.ControlSocketPath = *socketPath
		}
		if *loopbackAddr != "" {
			cfg.ControlLoopbackAddr = *loopbackAddr
		}
		d, err := daemon.New(cfg)
		if err != nil {
			fatalf("daemon init failed: %v", err)
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if err := d.Run(ctx); err != nil {
			fatalf("daemon exited with error: %v", err)
		}
		return

	case "doctor":
		_ = fs.Parse(os.Args[2:])
		cfg := loadConfigOrDefault(*cfgPath)
		runDoctor(cfg)
		return

	case "status":
		_ = fs.Parse(os.Args[2:])
		cfg := loadConfigOrDefault(*cfgPath)
		callControlAPI(cfg, *socketPath, *loopbackAddr, http.MethodGet, "/api/status")
		return

	case "cache":
		if len(os.Args) < 3 {
			fatalf("usage: autoroute cache <list|clear>")
		}
		action := os.Args[2]
		_ = fs.Parse(os.Args[3:])
		cfg := loadConfigOrDefault(*cfgPath)
		switch action {
		case "list":
			callControlAPI(cfg, *socketPath, *loopbackAddr, http.MethodGet, "/api/cache")
		case "clear":
			callControlAPI(cfg, *socketPath, *loopbackAddr, http.MethodPost, "/api/cache/clear")
		default:
			fatalf("unknown cache action %q (expected list or clear)", action)
		}
		return

	case "test-domain":
		_ = fs.Parse(os.Args[2:])
		if fs.NArg() < 1 {
			fatalf("usage: autoroute test-domain [flags] <fqdn>")
		}
		domain := fs.Arg(0)
		cfg := loadConfigOrDefault(*cfgPath)
		callControlAPI(cfg, *socketPath, *loopbackAddr, http.MethodPost, "/api/test-domain?domain="+url.QueryEscape(domain))
		return

	case "disable":
		_ = fs.Parse(os.Args[2:])
		cfg := loadConfigOrDefault(*cfgPath)
		callControlAPI(cfg, *socketPath, *loopbackAddr, http.MethodPost, "/api/disable")
		return

	case "rollback":
		_ = fs.Parse(os.Args[2:])
		cfg := loadConfigOrDefault(*cfgPath)
		runRollback(cfg)
		return

	default:
		printUsage()
		os.Exit(1)
	}
}

func loadConfigOrDefault(path string) config.Config {
	cfg, err := config.LoadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return config.DefaultConfig()
		}
		fatalf("config error: %v", err)
	}
	return cfg
}

func runDoctor(cfg config.Config) {
	res := health.SampleResources(cfg.ProviderDir, cfg.MemPauseProbeMiB, cfg.MemSafeModeMiB)
	secret, _ := config.LoadSecret(cfg.SecretFile)
	client := mihomo.NewClient(cfg.ControllerURL, secret, 2*time.Second)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	ver, verErr := client.GetVersion(ctx)
	proxies, proxErr := client.GetProxies(ctx)
	var groupCheck any = "unavailable"
	if proxErr == nil {
		if gr, err := mihomo.ResolveGroupChain(proxies, cfg.ProxyGroup); err == nil {
			groupCheck = gr
		}
	}

	report := map[string]any{
		"version":         config.Version,
		"config_valid":    cfg.Validate() == nil,
		"mode":            cfg.Mode,
		"fallback_policy": cfg.FallbackPolicy,
		"auto_fast":       "DEFERRED (Batch C)",
		"resources":       res,
		"mihomo_reachable": verErr == nil,
		"mihomo_version":  ver.Version,
		"proxy_group":     cfg.ProxyGroup,
		"group_resolution": groupCheck,
		"provider_dir":    cfg.ProviderDir,
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(report)
}

func runRollback(cfg config.Config) {
	fmt.Println("Clearing AutoRoute dynamic providers...")
	secret, _ := config.LoadSecret(cfg.SecretFile)
	client := mihomo.NewClient(cfg.ControllerURL, secret, 3*time.Second)
	pub := provider.NewPublisher(provider.Options{
		Backend:          cfg.ProviderBackend,
		Dir:              cfg.ProviderDir,
		Format:           cfg.ProviderFormat,
		UseEmptySentinel: cfg.UseEmptySentinel,
		Refresher:        client,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := pub.InitEmptyProviders(); err != nil {
		fmt.Fprintf(os.Stderr, "warning: init empty providers failed: %v\n", err)
	}
	if err := pub.ClearDynamicRules(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "warning: controller refresh failed (%v); run /usr/share/autoroute/rollback.sh if OpenClash override cleanup is required\n", err)
	} else {
		fmt.Println("Dynamic providers cleared and refreshed via Mihomo Controller.")
	}
}

func callControlAPI(cfg config.Config, sockOverride, ctrlOverride, method, path string) {
	sock := cfg.ControlSocketPath
	if sockOverride != "" {
		sock = sockOverride
	}
	ctrl := cfg.ControlLoopbackAddr
	if ctrlOverride != "" {
		ctrl = ctrlOverride
	}

	var client *http.Client
	var baseURL string
	if ctrl != "" {
		client = &http.Client{Timeout: 5 * time.Second}
		baseURL = "http://" + ctrl
	} else {
		client = &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, "unix", sock)
				},
			},
		}
		baseURL = "http://unix"
	}

	req, err := http.NewRequest(method, baseURL+path, nil)
	if err != nil {
		fatalf("request build error: %v", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		fatalf("failed to reach autoroute daemon: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if resp.StatusCode >= 400 {
		fatalf("daemon returned HTTP %d: %s", resp.StatusCode, string(body))
	}
	fmt.Println(string(body))
}

func printUsage() {
	fmt.Println(`autoroute - AutoRoute for OpenClash (v0.1.0-alpha)
Usage:
  autoroute daemon [-config PATH]
  autoroute init-providers [-config PATH]
  autoroute doctor [-config PATH]
  autoroute status [-config PATH]
  autoroute cache list|clear [-config PATH]
  autoroute test-domain [-config PATH] <fqdn>
  autoroute disable [-config PATH]
  autoroute rollback [-config PATH]
  autoroute version`)
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}
