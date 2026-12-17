package policy

import (
	"fmt"
	"strings"
	"sync"
)

type SemanticClass string

const (
	ClassProtected SemanticClass = "PROTECTED"
	ClassLearnable SemanticClass = "LEARNABLE"
	ClassUnknown   SemanticClass = "UNKNOWN"
)

type DecisionAction string

const (
	ActionSkipLocal       DecisionAction = "SKIP_LOCAL"
	ActionSkipIP          DecisionAction = "SKIP_IP"
	ActionForceDirect     DecisionAction = "FORCE_DIRECT"
	ActionForceProxy      DecisionAction = "FORCE_PROXY"
	ActionKnownGFW        DecisionAction = "KNOWN_GFW"
	ActionKnownCN         DecisionAction = "KNOWN_CN"
	ActionProtectedRule   DecisionAction = "PROTECTED_RULE"
	ActionLearnable       DecisionAction = "LEARNABLE"
	ActionUnknownSkip     DecisionAction = "UNKNOWN_SKIP"
	ActionConflictBlocked DecisionAction = "CONFLICT_BLOCKED"
)

type Decision struct {
	Domain       NormalizedDomain
	Action       DecisionAction
	CanProbe     bool
	CanApplyRule bool
	Reason       string
	Conflict     string
}

// RuleEntry models a rule returned by Mihomo GET /rules.
type RuleEntry struct {
	Type    string `json:"type"`
	Payload string `json:"payload"`
	Proxy   string `json:"proxy"`
}

// ListSnapshot is an immutable validated version of user/known lists.
// If reload fails, Engine retains the previous trusted snapshot and records ListWarning (§4.1).
type ListSnapshot struct {
	Version         uint64
	ForceDirect     map[string]struct{}
	ForceProxy      map[string]struct{}
	KnownGFW        map[string]struct{}
	KnownCN         map[string]struct{}
	ProtectedGroups map[string]struct{}
	LearnableRules  map[string]struct{}
	Conflicts       []string
}

type Engine struct {
	mu              sync.RWMutex
	snapshot        *ListSnapshot
	ruleGeneration  uint64
	lastListWarning string
}

func NewEngine() *Engine {
	return &Engine{
		snapshot: &ListSnapshot{
			Version:         1,
			ForceDirect:     map[string]struct{}{},
			ForceProxy:      map[string]struct{}{},
			KnownGFW:        map[string]struct{}{},
			KnownCN:         map[string]struct{}{},
			ProtectedGroups: map[string]struct{}{"DIRECT": {}, "REJECT": {}},
			LearnableRules:  map[string]struct{}{"MATCH": {}},
		},
		ruleGeneration: 1,
	}
}

// UpdateLists validates and atomically swaps lists.
// If any list input is invalid or empty due to a load error, pass loadErr != nil to keep the previous trusted snapshot.
func (e *Engine) UpdateLists(forceDirect, forceProxy, knownGFW, knownCN, protectedGroups, learnableRules []string, loadErr error) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	if loadErr != nil {
		e.lastListWarning = fmt.Sprintf("list reload failed, retaining trusted version %d: %v", e.snapshot.Version, loadErr)
		return loadErr
	}

	next := &ListSnapshot{
		Version:         e.snapshot.Version + 1,
		ForceDirect:     normalizeList(forceDirect),
		ForceProxy:      normalizeList(forceProxy),
		KnownGFW:        normalizeList(knownGFW),
		KnownCN:         normalizeList(knownCN),
		ProtectedGroups: make(map[string]struct{}, len(protectedGroups)+2),
		LearnableRules:  make(map[string]struct{}, len(learnableRules)+1),
	}
	next.ProtectedGroups["DIRECT"] = struct{}{}
	next.ProtectedGroups["REJECT"] = struct{}{}
	for _, g := range protectedGroups {
		if g = strings.TrimSpace(g); g != "" {
			next.ProtectedGroups[g] = struct{}{}
		}
	}
	for _, r := range learnableRules {
		if r = strings.TrimSpace(strings.ToUpper(r)); r != "" {
			next.LearnableRules[r] = struct{}{}
		}
	}
	if len(next.LearnableRules) == 0 {
		next.LearnableRules["MATCH"] = struct{}{}
	}

	// Detect explicit conflicts between ForceDirect and ForceProxy; never silently overwrite (§4.1).
	for d := range next.ForceDirect {
		if _, dup := next.ForceProxy[d]; dup {
			next.Conflicts = append(next.Conflicts, fmt.Sprintf("domain %q exists in both force_direct and force_proxy", d))
		}
	}

	e.snapshot = next
	e.lastListWarning = ""
	return nil
}

func (e *Engine) PolicyVersion() uint64 {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.snapshot.Version
}

func (e *Engine) RuleGeneration() uint64 {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.ruleGeneration
}

func (e *Engine) BumpRuleGeneration() uint64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.ruleGeneration++
	return e.ruleGeneration
}

func (e *Engine) LastWarning() string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.lastListWarning
}

func (e *Engine) Conflicts() []string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]string, len(e.snapshot.Conflicts))
	copy(out, e.snapshot.Conflicts)
	return out
}

// ClassifyRule classifies a Mihomo rule hit (from /rules or /connections) into PROTECTED / LEARNABLE / UNKNOWN (§4.1).
func (e *Engine) ClassifyRule(ruleType, rulePayload, targetProxy string) SemanticClass {
	e.mu.RLock()
	snap := e.snapshot
	e.mu.RUnlock()

	rt := strings.ToUpper(strings.TrimSpace(ruleType))
	rp := strings.TrimSpace(rulePayload)
	tp := strings.TrimSpace(targetProxy)

	if rt == "" {
		return ClassUnknown
	}

	// 1. Explicit protected groups (e.g., AI, OpenAI, Claude, DIRECT, REJECT)
	if _, ok := snap.ProtectedGroups[tp]; ok {
		// Note: MATCH -> DIRECT/PROXY is still governed by learnable rules below if explicitly approved
		if rt != "MATCH" {
			return ClassProtected
		}
	}

	// 2. Explicit learnable rules (e.g., MATCH or approved broad foreign fallback)
	if _, ok := snap.LearnableRules[rt]; ok {
		return ClassLearnable
	}
	if rp != "" {
		if _, ok := snap.LearnableRules[strings.ToUpper(rt+","+rp)]; ok {
			return ClassLearnable
		}
	}

	// 3. Explicit domestic / security / AI / private rule payloads -> PROTECTED
	upperPayload := strings.ToUpper(rp)
	if strings.Contains(upperPayload, "CN") ||
		strings.Contains(upperPayload, "PRIVATE") ||
		strings.Contains(upperPayload, "LAN") ||
		strings.Contains(upperPayload, "DIRECT") ||
		strings.Contains(upperPayload, "REJECT") ||
		strings.Contains(upperPayload, "AI") ||
		strings.Contains(upperPayload, "OPENAI") ||
		strings.Contains(upperPayload, "GFW") {
		return ClassProtected
	}

	// 4. Broad foreign geolocation / fallback rule-sets explicitly named as non-CN/foreign
	if strings.Contains(upperPayload, "PROXY") ||
		strings.Contains(upperPayload, "FOREIGN") ||
		strings.Contains(upperPayload, "GEOLOCATION-!CN") {
		return ClassLearnable
	}

	// 5. Unknown RULE-SET or DOMAIN rules cannot be assumed safe or learnable blindly (§4.1).
	return ClassUnknown
}

// Evaluate determines whether a domain can be probed and/or have dynamic rules applied,
// strictly following V2.1 §4.1 6-tier priority.
// Notice: `.cn` suffix alone NEVER classifies a domain as domestic direct!
func (e *Engine) Evaluate(rawDomain, matchedRuleType, matchedRulePayload, matchedTargetProxy string) (Decision, error) {
	norm, err := NormalizeDomain(rawDomain)
	if err != nil {
		return Decision{}, err
	}

	// Tier 1: Local, private, reserved, sentinel, or IP literals -> never probe/override.
	if norm.IsIP {
		return Decision{
			Domain:   norm,
			Action:   ActionSkipIP,
			CanProbe: false,
			Reason:   "IP literal is excluded from domain learning",
		}, nil
	}
	if norm.IsLocal || norm.IsSentinel {
		return Decision{
			Domain:   norm,
			Action:   ActionSkipLocal,
			CanProbe: false,
			Reason:   "local/private/reserved/sentinel domain",
		}, nil
	}

	e.mu.RLock()
	snap := e.snapshot
	e.mu.RUnlock()

	// Tier 2: Explicit user force lists with conflict check.
	_, inForceDirect := snap.ForceDirect[norm.FQDN]
	_, inForceProxy := snap.ForceProxy[norm.FQDN]
	if inForceDirect && inForceProxy {
		return Decision{
			Domain:   norm,
			Action:   ActionConflictBlocked,
			CanProbe: false,
			Reason:   "conflict between force_direct and force_proxy requires manual resolution",
			Conflict: fmt.Sprintf("%s is in both force_direct and force_proxy", norm.FQDN),
		}, nil
	}
	if inForceDirect {
		return Decision{
			Domain:   norm,
			Action:   ActionForceDirect,
			CanProbe: false,
			Reason:   "user force_direct rule",
		}, nil
	}
	if inForceProxy {
		return Decision{
			Domain:   norm,
			Action:   ActionForceProxy,
			CanProbe: false,
			Reason:   "user force_proxy rule",
		}, nil
	}

	// Tier 3: Known GFW / known proxy list (takes precedence over generic IP/region rules).
	if matchDomainOrSuffix(norm.FQDN, snap.KnownGFW) {
		return Decision{
			Domain:   norm,
			Action:   ActionKnownGFW,
			CanProbe: false,
			Reason:   "known GFW/proxy list (zero active probe)",
		}, nil
	}

	// Tier 4: Trusted known domestic/direct list (explicit list only; never raw .cn suffix).
	if matchDomainOrSuffix(norm.FQDN, snap.KnownCN) {
		return Decision{
			Domain:   norm,
			Action:   ActionKnownCN,
			CanProbe: false,
			Reason:   "trusted domestic/direct list (zero active probe)",
		}, nil
	}

	// Tier 5 & 6: Semantic classification of Mihomo rule hit.
	sem := e.ClassifyRule(matchedRuleType, matchedRulePayload, matchedTargetProxy)
	switch sem {
	case ClassProtected:
		return Decision{
			Domain:   norm,
			Action:   ActionProtectedRule,
			CanProbe: false,
			Reason:   fmt.Sprintf("protected Mihomo rule (%s:%s -> %s)", matchedRuleType, matchedRulePayload, matchedTargetProxy),
		}, nil
	case ClassLearnable:
		return Decision{
			Domain:       norm,
			Action:       ActionLearnable,
			CanProbe:     true,
			CanApplyRule: true,
			Reason:       fmt.Sprintf("approved learnable rule (%s:%s)", matchedRuleType, matchedRulePayload),
		}, nil
	default:
		// DNS-only or unclassified rule: do not blindly probe or publish (§4.1).
		return Decision{
			Domain:       norm,
			Action:       ActionUnknownSkip,
			CanProbe:     false,
			CanApplyRule: false,
			Reason:       "unclassified rule scope (requires approved learnable classification)",
		}, nil
	}
}

func normalizeList(items []string) map[string]struct{} {
	out := make(map[string]struct{}, len(items))
	for _, raw := range items {
		raw = strings.TrimSpace(raw)
		if raw == "" || strings.HasPrefix(raw, "#") {
			continue
		}
		if norm, err := NormalizeDomain(raw); err == nil && !norm.IsIP && !norm.IsSentinel {
			out[norm.FQDN] = struct{}{}
		}
	}
	return out
}

func matchDomainOrSuffix(fqdn string, set map[string]struct{}) bool {
	if _, ok := set[fqdn]; ok {
		return true
	}
	idx := strings.IndexByte(fqdn, '.')
	for idx != -1 {
		fqdn = fqdn[idx+1:]
		if _, ok := set[fqdn]; ok {
			return true
		}
		idx = strings.IndexByte(fqdn, '.')
	}
	return false
}
