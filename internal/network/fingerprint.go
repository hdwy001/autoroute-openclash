package network

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

// Fingerprint captures network exit context (WAN interfaces, address families, proxy group epoch)
// while avoiding needless full cache clears on simple DHCP renewal when topology/exit is unchanged (§4.2).
type Fingerprint struct {
	ID            string    `json:"id"`
	InterfaceHash string    `json:"interface_hash"`
	IPv4Enabled   bool      `json:"ipv4_enabled"`
	IPv6Enabled   bool      `json:"ipv6_enabled"`
	ExitEpoch     uint64    `json:"exit_epoch"`
	UpdatedAt     time.Time `json:"updated_at"`
}

type Tracker struct {
	mu      sync.RWMutex
	current Fingerprint
}

func NewTracker(ipv4, ipv6 bool) *Tracker {
	t := &Tracker{}
	t.current = t.compute(ipv4, ipv6, 1)
	return t
}

func (t *Tracker) Current() Fingerprint {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.current
}

// Refresh recalculates the network fingerprint. Returns (changed, current).
func (t *Tracker) Refresh(ipv4, ipv6 bool) (bool, Fingerprint) {
	t.mu.Lock()
	defer t.mu.Unlock()
	next := t.compute(ipv4, ipv6, t.current.ExitEpoch)
	if next.ID != t.current.ID {
		next.ExitEpoch = t.current.ExitEpoch + 1
		next.ID = hashParts(next.InterfaceHash, fmt.Sprintf("v4=%v,v6=%v,ep=%d", ipv4, ipv6, next.ExitEpoch))
		t.current = next
		return true, next
	}
	return false, t.current
}

// BumpExitEpoch forces an epoch increment (e.g., when proxy group selection or OpenClash reload changes exit).
func (t *Tracker) BumpExitEpoch() Fingerprint {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.current.ExitEpoch++
	t.current.UpdatedAt = time.Now().UTC()
	t.current.ID = hashParts(t.current.InterfaceHash, fmt.Sprintf("v4=%v,v6=%v,ep=%d", t.current.IPv4Enabled, t.current.IPv6Enabled, t.current.ExitEpoch))
	return t.current
}

func (t *Tracker) compute(ipv4, ipv6 bool, epoch uint64) Fingerprint {
	ifaces, err := net.Interfaces()
	var parts []string
	if err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			// Record interface name and subnet prefixes (not transient host IP alone) to reduce DHCP churn.
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, a := range addrs {
				ipNet, ok := a.(*net.IPNet)
				if !ok || ipNet.IP.IsLoopback() || ipNet.IP.IsLinkLocalUnicast() {
					continue
				}
				is4 := ipNet.IP.To4() != nil
				if is4 && !ipv4 {
					continue
				}
				if !is4 && !ipv6 {
					continue
				}
				masked := ipNet.IP.Mask(ipNet.Mask)
				ones, _ := ipNet.Mask.Size()
				parts = append(parts, fmt.Sprintf("%s:%s/%d", iface.Name, masked.String(), ones))
			}
		}
	}
	sort.Strings(parts)
	ifHash := hashParts(strings.Join(parts, ";"))
	id := hashParts(ifHash, fmt.Sprintf("v4=%v,v6=%v,ep=%d", ipv4, ipv6, epoch))
	return Fingerprint{
		ID:            id,
		InterfaceHash: ifHash,
		IPv4Enabled:   ipv4,
		IPv6Enabled:   ipv6,
		ExitEpoch:     epoch,
		UpdatedAt:     time.Now().UTC(),
	}
}

func hashParts(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}
