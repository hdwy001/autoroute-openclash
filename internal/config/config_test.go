package config

import (
	"testing"
	"time"
)

func TestDefaultConfigValid(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Mode != ModeOff {
		t.Fatalf("expected default mode OFF, got %s", cfg.Mode)
	}
	if cfg.FallbackPolicy != FallbackOriginal {
		t.Fatalf("expected default fallback ORIGINAL, got %s", cfg.FallbackPolicy)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default config should be valid: %v", err)
	}
}

func TestValidateRejectsUnsafeConfig(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Config)
	}{
		{
			name:   "AUTO_FAST blocked by default",
			mutate: func(c *Config) { c.Mode = ModeAutoFast },
		},
		{
			name:   "DIRECT_FIRST requires opt-in",
			mutate: func(c *Config) { c.FallbackPolicy = FallbackDirectFirst; c.DirectFirstOptIn = false },
		},
		{
			name:   "non-loopback proxy listener",
			mutate: func(c *Config) { c.ProxyListener.Listen = "0.0.0.0" },
		},
		{
			name:   "non-loopback HTTP publish addr",
			mutate: func(c *Config) { c.HTTPPublishAddr = "192.168.1.1:16090" },
		},
		{
			name:   "comma in proxy group name",
			mutate: func(c *Config) { c.ProxyGroup = "Proxy,Inject" },
		},
		{
			name:   "quote in proxy group name",
			mutate: func(c *Config) { c.ProxyGroup = `Proxy"Bad` },
		},
		{
			name:   "concurrency above 3",
			mutate: func(c *Config) { c.MaxConcurrency = 4 },
		},
		{
			name:   "cache above 5000",
			mutate: func(c *Config) { c.CacheMaxEntries = 5001 },
		},
		{
			name:   "stale while revalidate above 5m",
			mutate: func(c *Config) { c.StaleWhileReval = Duration(6 * time.Minute) },
		},
		{
			name:   "duplicate listener port",
			mutate: func(c *Config) { c.DirectListener.Port = c.ProxyListener.Port },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultConfig()
			tc.mutate(&cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatalf("expected validation error for %s, got nil", tc.name)
			}
		})
	}
}

func TestUnicodeAndEmojiGroupNameAllowedWhenSafe(t *testing.T) {
	for _, name := range []string{"节点选择", "🚀 节点选择", "香港-IEPL 01"} {
		if err := ValidateProxyGroupName(name); err != nil {
			t.Fatalf("expected safe unicode group %q to pass, got %v", name, err)
		}
	}
}
