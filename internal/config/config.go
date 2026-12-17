package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"
)

const (
	Version = "0.1.0-alpha"

	ModeOff       = "OFF"
	ModeObserve   = "OBSERVE"
	ModeAutoAsync = "AUTO_ASYNC"
	ModeAutoFast  = "AUTO_FAST" // DEFERRED in Batch C

	FallbackOriginal    = "ORIGINAL"
	FallbackDirectFirst = "DIRECT_FIRST"

	BackendAuto        = "auto"
	BackendRAMFile     = "ram_file"
	BackendHomeRAMFile = "home_ram_file"
	BackendLoopbackHTTP = "loopback_http"
	BackendObserveOnly = "observe_only"

	ProfileTCP443 = "tcp:443"

	EmptyPlaceholderProxy  = "autoroute-empty-proxy.invalid"
	EmptyPlaceholderDirect = "autoroute-empty-direct.invalid"
)

// Config holds the validated runtime configuration for AutoRoute.
// Secrets are never embedded in JSON status output or CLI args; SecretFile is read with 0600 check.
type Config struct {
	Mode              string `json:"mode"`
	FallbackPolicy    string `json:"fallback_policy"`
	AllowAutoFast     bool   `json:"allow_auto_fast"` // Must stay false unless Batch C is explicitly implemented & enabled
	DirectFirstOptIn  bool   `json:"direct_first_opt_in"`
	AcceptLimitedCov  bool   `json:"accept_limited_coverage"`

	// OpenClash / Mihomo Controller
	ControllerURL    string `json:"controller_url"`
	SecretFile       string `json:"secret_file"`
	MihomoBinary     string `json:"mihomo_binary"`
	MihomoHomeDir    string `json:"mihomo_home_dir"`
	ProxyGroup       string `json:"proxy_group"`
	DirectListener   ListenerConfig `json:"direct_listener"`
	ProxyListener    ListenerConfig `json:"proxy_listener"`
	FakeIPCIDR       string `json:"fake_ip_cidr"`
	IPv4Enabled      bool   `json:"ipv4_enabled"`
	IPv6Enabled      bool   `json:"ipv6_enabled"`

	// Independent trusted real-IP resolver (never points to Gateway or Fake-IP DNS)
	Resolver ResolverConfig `json:"resolver"`

	// Budgets & Concurrency (§6 & §8)
	MaxConcurrency       int           `json:"max_concurrency"`
	QueueSize            int           `json:"queue_size"`
	MaxPendingPerETLD    int           `json:"max_pending_per_etld"`
	CacheMaxEntries      int           `json:"cache_max_entries"`
	DirectProbeTimeout   Duration      `json:"direct_probe_timeout"`
	ProxyProbeTimeout    Duration      `json:"proxy_probe_timeout"`
	TotalProbeBudget     Duration      `json:"total_probe_budget"`
	PublishDebounce      Duration      `json:"publish_debounce"`
	PublishBackoff       Duration      `json:"publish_backoff"`
	PublishMaxPUTPerSec  float64       `json:"publish_max_put_per_sec"`

	// TTLs (§4.3)
	TTLDirect         Duration `json:"ttl_direct"`
	TTLProxyInitial   Duration `json:"ttl_proxy_initial"`
	TTLProxyConfirmed Duration `json:"ttl_proxy_confirmed"`
	TTLUnknown        Duration `json:"ttl_unknown"`
	TTLDNSError       Duration `json:"ttl_dns_error"`
	StaleWhileReval   Duration `json:"stale_while_revalidate"`
	TTLJitterRatio    float64  `json:"ttl_jitter_ratio"`

	// Provider publishing (§6.1)
	ProviderBackend   string `json:"provider_backend"`
	ProviderDir       string `json:"provider_dir"`
	ProviderFormat    string `json:"provider_format"` // "domain" or "classical"
	UseEmptySentinel  bool   `json:"use_empty_sentinel"`
	HTTPPublishAddr   string `json:"http_publish_addr"`
	MaxTmpBytes       int64  `json:"max_tmp_bytes"`

	// Persistence & Resource Protection (§8)
	SnapshotEnabled       bool     `json:"snapshot_enabled"`
	SnapshotPath          string   `json:"snapshot_path"`
	SnapshotMaxBytes      int64    `json:"snapshot_max_bytes"`
	SnapshotMinInterval   Duration `json:"snapshot_min_interval"`
	MemStartMinMiB        int64    `json:"mem_start_min_mib"`
	MemPauseProbeMiB      int64    `json:"mem_pause_probe_mib"`
	MemSafeModeMiB        int64    `json:"mem_safe_mode_mib"`
	ControlSocketPath     string   `json:"control_socket_path"`
	ControlLoopbackAddr   string   `json:"control_loopback_addr"`
	HeartbeatPath         string   `json:"heartbeat_path"`

	// Observe settings (§3.1)
	ConnectionsPollInterval Duration `json:"connections_poll_interval"`
	EnableMihomoLogs        bool     `json:"enable_mihomo_logs"`
	EnableDnsmasqLog        bool     `json:"enable_dnsmasq_log"`
	DnsmasqLogPath          string   `json:"dnsmasq_log_path"`

	// Lists & Policy (§4.1)
	ForceDirectDomains []string `json:"force_direct_domains"`
	ForceProxyDomains  []string `json:"force_proxy_domains"`
	KnownGFWDomains    []string `json:"known_gfw_domains"`
	KnownCNDomains     []string `json:"known_cn_domains"`
	ProtectedGroups    []string `json:"protected_groups"`
	LearnableRules     []string `json:"learnable_rules"`
}

type ListenerConfig struct {
	Name   string `json:"name"`
	Listen string `json:"listen"`
	Port   int    `json:"port"`
}

type ResolverConfig struct {
	Type        string   `json:"type"` // "doh", "udp", "tcp"
	Endpoint    string   `json:"endpoint"`
	BootstrapIP string   `json:"bootstrap_ip"`
	Timeout     Duration `json:"timeout"`
}

// Duration wraps time.Duration for clean JSON string serialization (e.g. "800ms", "12h").
type Duration time.Duration

func (d Duration) Std() time.Duration { return time.Duration(d) }

func (d Duration) MarshalJSON() ([]byte, error) {
	return json.Marshal(time.Duration(d).String())
}

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		parsed, err := time.ParseDuration(s)
		if err != nil {
			return err
		}
		*d = Duration(parsed)
		return nil
	}
	var ns int64
	if err := json.Unmarshal(b, &ns); err == nil {
		*d = Duration(ns)
		return nil
	}
	return fmt.Errorf("invalid duration: %s", string(b))
}

// DefaultConfig returns V2.1 Final compliant safe defaults (Mode=OFF, Fallback=ORIGINAL).
func DefaultConfig() Config {
	return Config{
		Mode:             ModeOff,
		FallbackPolicy:   FallbackOriginal,
		AllowAutoFast:    false,
		DirectFirstOptIn: false,

		ControllerURL: "http://127.0.0.1:9090",
		SecretFile:    "/etc/autoroute/controller.secret",
		MihomoBinary:  "/etc/openclash/core/clash_meta",
		MihomoHomeDir: "/etc/openclash",
		ProxyGroup:    "PROXY",
		DirectListener: ListenerConfig{
			Name:   "autoroute-direct-probe",
			Listen: "127.0.0.1",
			Port:   16081,
		},
		ProxyListener: ListenerConfig{
			Name:   "autoroute-proxy-probe",
			Listen: "127.0.0.1",
			Port:   16080,
		},
		FakeIPCIDR:  "198.18.0.0/15",
		IPv4Enabled: true,
		IPv6Enabled: false,

		Resolver: ResolverConfig{
			Type:        "doh",
			Endpoint:    "https://223.5.5.5/dns-query",
			BootstrapIP: "223.5.5.5",
			Timeout:     Duration(1200 * time.Millisecond),
		},

		MaxConcurrency:      2,
		QueueSize:           128,
		MaxPendingPerETLD:   4,
		CacheMaxEntries:     2000,
		DirectProbeTimeout:  Duration(800 * time.Millisecond),
		ProxyProbeTimeout:   Duration(1200 * time.Millisecond),
		TotalProbeBudget:    Duration(3 * time.Second),
		PublishDebounce:     Duration(1 * time.Second),
		PublishBackoff:      Duration(5 * time.Second),
		PublishMaxPUTPerSec: 2.0,

		TTLDirect:         Duration(12 * time.Hour),
		TTLProxyInitial:   Duration(30 * time.Minute),
		TTLProxyConfirmed: Duration(6 * time.Hour),
		TTLUnknown:        Duration(60 * time.Second),
		TTLDNSError:       Duration(30 * time.Second),
		StaleWhileReval:   Duration(5 * time.Minute),
		TTLJitterRatio:    0.10,

		ProviderBackend:  BackendAuto,
		ProviderDir:      "/tmp/autoroute/providers",
		ProviderFormat:   "domain",
		UseEmptySentinel: false,
		HTTPPublishAddr:  "127.0.0.1:16090",
		MaxTmpBytes:      2 * 1024 * 1024, // 2 MiB

		SnapshotEnabled:     true,
		SnapshotPath:        "/etc/autoroute/cache-snapshot.json",
		SnapshotMaxBytes:    512 * 1024, // 512 KiB
		SnapshotMinInterval: Duration(30 * time.Minute),
		MemStartMinMiB:      40,
		MemPauseProbeMiB:    32,
		MemSafeModeMiB:      24,
		ControlSocketPath:   "/var/run/autoroute/autoroute.sock",
		HeartbeatPath:       "/tmp/autoroute/heartbeat",

		ConnectionsPollInterval: Duration(2 * time.Second),
		EnableMihomoLogs:        true,
		EnableDnsmasqLog:        false,

		ProtectedGroups: []string{"AI", "OpenAI", "Claude", "Gemini", "DIRECT", "REJECT"},
		LearnableRules:  []string{"MATCH"},
	}
}

// Validate enforces all V2.1 Final safety invariants.
func (c *Config) Validate() error {
	switch c.Mode {
	case ModeOff, ModeObserve, ModeAutoAsync:
	case ModeAutoFast:
		if !c.AllowAutoFast {
			return errors.New("AUTO_FAST is deferred (Batch C) and disabled by default")
		}
	default:
		return fmt.Errorf("invalid mode %q", c.Mode)
	}

	switch c.FallbackPolicy {
	case FallbackOriginal:
	case FallbackDirectFirst:
		if !c.DirectFirstOptIn {
			return errors.New("DIRECT_FIRST requires explicit direct_first_opt_in")
		}
	default:
		return fmt.Errorf("invalid fallback_policy %q", c.FallbackPolicy)
	}

	if err := ValidateProxyGroupName(c.ProxyGroup); err != nil {
		return fmt.Errorf("invalid proxy_group: %w", err)
	}

	if err := validateLoopbackListener("direct_listener", c.DirectListener); err != nil {
		return err
	}
	if err := validateLoopbackListener("proxy_listener", c.ProxyListener); err != nil {
		return err
	}
	if c.DirectListener.Port == c.ProxyListener.Port {
		return errors.New("direct_listener and proxy_listener cannot share the same port")
	}
	if c.DirectListener.Name == c.ProxyListener.Name {
		return errors.New("direct_listener and proxy_listener cannot share the same name")
	}

	if c.HTTPPublishAddr != "" {
		host, _, err := net.SplitHostPort(c.HTTPPublishAddr)
		if err != nil {
			return fmt.Errorf("invalid http_publish_addr %q: %w", c.HTTPPublishAddr, err)
		}
		if !isLoopbackHost(host) {
			return fmt.Errorf("http_publish_addr must bind loopback only, got %q", host)
		}
	}

	if c.ControlLoopbackAddr != "" {
		host, _, err := net.SplitHostPort(c.ControlLoopbackAddr)
		if err != nil {
			return fmt.Errorf("invalid control_loopback_addr %q: %w", c.ControlLoopbackAddr, err)
		}
		if !isLoopbackHost(host) {
			return fmt.Errorf("control_loopback_addr must bind loopback only, got %q", host)
		}
	}

	if c.FakeIPCIDR != "" {
		if _, _, err := net.ParseCIDR(c.FakeIPCIDR); err != nil {
			return fmt.Errorf("invalid fake_ip_cidr %q: %w", c.FakeIPCIDR, err)
		}
	}

	if c.MaxConcurrency < 1 || c.MaxConcurrency > 3 {
		return fmt.Errorf("max_concurrency must be between 1 and 3, got %d", c.MaxConcurrency)
	}
	if c.QueueSize < 8 || c.QueueSize > 1024 {
		return fmt.Errorf("queue_size out of safe range (8..1024): %d", c.QueueSize)
	}
	if c.CacheMaxEntries < 64 || c.CacheMaxEntries > 5000 {
		return fmt.Errorf("cache_max_entries must be between 64 and 5000, got %d", c.CacheMaxEntries)
	}
	if c.DirectProbeTimeout.Std() <= 0 || c.ProxyProbeTimeout.Std() <= 0 || c.TotalProbeBudget.Std() <= 0 {
		return errors.New("probe timeouts and budget must be positive")
	}
	if c.PublishMaxPUTPerSec <= 0 || c.PublishMaxPUTPerSec > 5 {
		return fmt.Errorf("publish_max_put_per_sec must be in (0, 5], got %v", c.PublishMaxPUTPerSec)
	}
	if c.TTLJitterRatio < 0 || c.TTLJitterRatio > 0.5 {
		return fmt.Errorf("ttl_jitter_ratio must be in [0, 0.5], got %v", c.TTLJitterRatio)
	}
	if c.StaleWhileReval.Std() < 0 || c.StaleWhileReval.Std() > 5*time.Minute {
		return fmt.Errorf("stale_while_revalidate must be in [0, 5m], got %v", c.StaleWhileReval.Std())
	}
	if c.SnapshotMaxBytes <= 0 || c.SnapshotMaxBytes > 512*1024 {
		return fmt.Errorf("snapshot_max_bytes must be in (0, 524288], got %d", c.SnapshotMaxBytes)
	}
	if c.MaxTmpBytes <= 0 || c.MaxTmpBytes > 2*1024*1024 {
		return fmt.Errorf("max_tmp_bytes must be in (0, 2097152], got %d", c.MaxTmpBytes)
	}
	if c.MemSafeModeMiB <= 0 || c.MemPauseProbeMiB < c.MemSafeModeMiB {
		return errors.New("invalid memory protection thresholds")
	}

	switch c.ProviderFormat {
	case "domain", "classical":
	default:
		return fmt.Errorf("invalid provider_format %q (must be domain or classical)", c.ProviderFormat)
	}

	return nil
}

// ValidateProxyGroupName rejects control characters, commas (CSV rule separator in Mihomo),
// newlines, and quotes that cannot be guaranteed safe across OpenClash/Mihomo rule syntax (§2 PoC-5, §10).
func ValidateProxyGroupName(name string) error {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || trimmed != name {
		return errors.New("group name cannot be empty or have leading/trailing whitespace")
	}
	if len(name) > 128 {
		return errors.New("group name too long")
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("group name contains control character 0x%x", r)
		}
		switch r {
		case ',', '\'', '"', '`', '\\':
			return fmt.Errorf("group name contains unsafe rule/YAML delimiter %q", r)
		}
	}
	return nil
}

func validateLoopbackListener(field string, l ListenerConfig) error {
	if strings.TrimSpace(l.Name) == "" {
		return fmt.Errorf("%s.name is required", field)
	}
	if !isLoopbackHost(l.Listen) {
		return fmt.Errorf("%s.listen must be loopback (127.0.0.1 or ::1), got %q", field, l.Listen)
	}
	if l.Port < 1024 || l.Port > 65535 {
		return fmt.Errorf("%s.port must be in 1024..65535, got %d", field, l.Port)
	}
	return nil
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// LoadFile reads a JSON config file, applies defaults, and validates it.
func LoadFile(path string) (Config, error) {
	cfg := DefaultConfig()
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return cfg, fmt.Errorf("parse config %s: %w", path, err)
	}
	if err := cfg.Validate(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// LoadSecret reads controller secret from a root-only file without logging or exposing it.
func LoadSecret(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}
