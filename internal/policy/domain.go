package policy

import (
	"errors"
	"fmt"
	"net"
	"strings"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"

	"github.com/hdwy001/autoroute-openclash/internal/config"
)

var (
	ErrEmptyDomain       = errors.New("empty domain")
	ErrInvalidDomain     = errors.New("invalid domain")
	ErrInjectionDetected = errors.New("domain contains unsafe YAML/rule/control characters")
)

type NormalizedDomain struct {
	Raw          string
	FQDN         string // normalized ASCII lowercase without trailing dot
	ETLDPlusOne  string // PSL-based registrable domain (statistics/fairness only, never cache key)
	IsIP         bool
	IsLocal      bool
	IsSentinel   bool
	Labels       int
}

var reservedSuffixes = []string{
	".local",
	".lan",
	".home.arpa",
	".internal",
	".invalid",
	".test",
	".example",
	".localhost",
	".arpa",
	".intranet",
	".corp",
	".home",
}

// NormalizeDomain strictly normalizes and validates a domain per V2.1 §4.2.
func NormalizeDomain(raw string) (NormalizedDomain, error) {
	if raw == "" {
		return NormalizedDomain{}, ErrEmptyDomain
	}

	// Reject leading/trailing whitespace, control chars, or YAML/rule injection tokens immediately.
	for _, r := range raw {
		if r <= 0x20 || r == 0x7f {
			return NormalizedDomain{}, ErrInjectionDetected
		}
		switch r {
		case ',', ':', '#', '\'', '"', '`', '\\', '/', '?', '&', '=', ';', '[', ']', '{', '}', '*', '+', '(', ')':
			// Allow ':' only if raw is an IPv6 literal
			if r == ':' && net.ParseIP(strings.Trim(raw, "[]")) != nil {
				continue
			}
			return NormalizedDomain{}, fmt.Errorf("%w: character %q", ErrInjectionDetected, r)
		}
	}

	// Check IPv4 / IPv6 literals separately; never rewrite them as domains.
	trimmedBrackets := strings.TrimPrefix(strings.TrimSuffix(raw, "]"), "[")
	if ip := net.ParseIP(trimmedBrackets); ip != nil {
		return NormalizedDomain{
			Raw:     raw,
			FQDN:    ip.String(),
			IsIP:    true,
			IsLocal: isNonPublicIP(ip),
		}, nil
	}

	// Strip at most a single trailing root dot.
	s := raw
	if strings.HasSuffix(s, ".") {
		s = strings.TrimSuffix(s, ".")
		if strings.HasSuffix(s, ".") {
			return NormalizedDomain{}, fmt.Errorf("%w: multiple trailing dots", ErrInvalidDomain)
		}
	}
	if s == "" || strings.HasPrefix(s, ".") || strings.Contains(s, "..") {
		return NormalizedDomain{}, fmt.Errorf("%w: malformed dot placement", ErrInvalidDomain)
	}

	// IDNA ASCII conversion (UTS #46 Lookup profile) + ASCII lowercase.
	ascii, err := idna.Lookup.ToASCII(s)
	if err != nil {
		return NormalizedDomain{}, fmt.Errorf("%w: idna: %v", ErrInvalidDomain, err)
	}
	ascii = strings.ToLower(ascii)

	if len(ascii) > 253 {
		return NormalizedDomain{}, fmt.Errorf("%w: length %d exceeds 253", ErrInvalidDomain, len(ascii))
	}

	labels := strings.Split(ascii, ".")
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return NormalizedDomain{}, fmt.Errorf("%w: invalid label %q", ErrInvalidDomain, lbl)
		}
		if strings.HasPrefix(lbl, "-") || strings.HasSuffix(lbl, "-") {
			return NormalizedDomain{}, fmt.Errorf("%w: label %q starts/ends with hyphen", ErrInvalidDomain, lbl)
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
				return NormalizedDomain{}, fmt.Errorf("%w: illegal byte %q in %q", ErrInvalidDomain, c, lbl)
			}
		}
	}

	isSentinel := ascii == config.EmptyPlaceholderProxy || ascii == config.EmptyPlaceholderDirect
	isLocal := len(labels) == 1 || ascii == "localhost"
	if !isLocal {
		for _, suf := range reservedSuffixes {
			if strings.HasSuffix(ascii, suf) {
				isLocal = true
				break
			}
		}
	}

	etld1 := ""
	if !isLocal && len(labels) >= 2 {
		// publicsuffix.EffectiveTLDPlusOne uses the full Public Suffix List (ICANN + private sections).
		if reg, err := publicsuffix.EffectiveTLDPlusOne(ascii); err == nil {
			etld1 = reg
		} else {
			// Fallback to full FQDN if domain itself is a public suffix (never blindly take last 2 labels).
			etld1 = ascii
		}
	}

	return NormalizedDomain{
		Raw:         raw,
		FQDN:        ascii,
		ETLDPlusOne: etld1,
		IsIP:        false,
		IsLocal:     isLocal,
		IsSentinel:  isSentinel,
		Labels:      len(labels),
	}, nil
}

func isNonPublicIP(ip net.IP) bool {
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	return false
}
