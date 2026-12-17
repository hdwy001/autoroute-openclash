package policy

import (
	"errors"
	"testing"

	"github.com/hdwy001/autoroute-openclash/internal/config"
)

func TestNormalizeDomain(t *testing.T) {
	// Standard FQDN with trailing root dot and uppercase
	n, err := NormalizeDomain("Sub.Example.COM.")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if n.FQDN != "sub.example.com" {
		t.Fatalf("expected sub.example.com, got %s", n.FQDN)
	}
	if n.ETLDPlusOne != "example.com" {
		t.Fatalf("expected example.com, got %s", n.ETLDPlusOne)
	}

	// PSL multi-part & private suffix check (must NOT just take last 2 labels!)
	n2, err := NormalizeDomain("a.b.bbc.co.uk")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if n2.ETLDPlusOne != "bbc.co.uk" {
		t.Fatalf("PSL failed for co.uk: got %s", n2.ETLDPlusOne)
	}
	n3, err := NormalizeDomain("my-app.github.io")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if n3.ETLDPlusOne != "my-app.github.io" {
		t.Fatalf("PSL private section failed for github.io: got %s", n3.ETLDPlusOne)
	}

	// IDNA conversion
	nIDN, err := NormalizeDomain("测试.example.com")
	if err != nil {
		t.Fatalf("IDNA failed: %v", err)
	}
	if nIDN.FQDN != "xn--0zwm56d.example.com" {
		t.Fatalf("unexpected punycode: %s", nIDN.FQDN)
	}

	// IP literals flagged separately
	nIP, err := NormalizeDomain("1.1.1.1")
	if err != nil || !nIP.IsIP {
		t.Fatalf("expected IPv4 literal, got %+v err=%v", nIP, err)
	}
	nIP6, err := NormalizeDomain("2606:4700:4700::1111")
	if err != nil || !nIP6.IsIP {
		t.Fatalf("expected IPv6 literal, got %+v err=%v", nIP6, err)
	}

	// Sentinel & local domains
	nSent, err := NormalizeDomain(config.EmptyPlaceholderProxy)
	if err != nil || !nSent.IsSentinel || !nSent.IsLocal {
		t.Fatalf("expected sentinel+local, got %+v err=%v", nSent, err)
	}

	// Injection attempts rejected
	for _, bad := range []string{"a.com,PROXY", "a.com\nDOMAIN,b.com", "a.com:443", "a..com", "a.com..", "*.example.com", "+.example.com"} {
		if _, err := NormalizeDomain(bad); err == nil {
			t.Fatalf("expected error for %q, got nil", bad)
		}
	}
}

func TestPolicyPriorityAndConflicts(t *testing.T) {
	eng := NewEngine()
	err := eng.UpdateLists(
		[]string{"direct.example.com", "conflict.example.com"},
		[]string{"proxy.example.com", "conflict.example.com"},
		[]string{"google.com"},
		[]string{"baidu.com"},
		[]string{"AI", "OpenAI"},
		[]string{"MATCH"},
		nil,
	)
	if err != nil {
		t.Fatalf("UpdateLists failed: %v", err)
	}
	if len(eng.Conflicts()) != 1 {
		t.Fatalf("expected 1 conflict, got %v", eng.Conflicts())
	}

	// Conflict blocks silently overwriting
	dec, err := eng.Evaluate("conflict.example.com", "MATCH", "", "PROXY")
	if err != nil || dec.Action != ActionConflictBlocked || dec.CanProbe {
		t.Fatalf("expected conflict blocked, got %+v err=%v", dec, err)
	}

	// Known GFW & Known CN -> zero active probe
	decGFW, _ := eng.Evaluate("www.google.com", "MATCH", "", "PROXY")
	if decGFW.Action != ActionKnownGFW || decGFW.CanProbe {
		t.Fatalf("expected KNOWN_GFW no probe, got %+v", decGFW)
	}
	decCN, _ := eng.Evaluate("www.baidu.com", "MATCH", "", "PROXY")
	if decCN.Action != ActionKnownCN || decCN.CanProbe {
		t.Fatalf("expected KNOWN_CN no probe, got %+v", decCN)
	}

	// .cn suffix alone is NOT blindly treated as domestic direct!
	decRawCN, _ := eng.Evaluate("unknown-service.cn", "MATCH", "", "PROXY")
	if decRawCN.Action != ActionLearnable || !decRawCN.CanProbe {
		t.Fatalf(".cn suffix must not be blindly skipped without explicit list/rule, got %+v", decRawCN)
	}

	// Protected AI group must NOT be learned
	decAI, _ := eng.Evaluate("api.openai.com", "RULE-SET", "openai", "AI")
	if decAI.Action != ActionProtectedRule || decAI.CanProbe {
		t.Fatalf("AI protected rule must not be probed, got %+v", decAI)
	}

	// Unknown RULE-SET without approval -> skipped conservatively
	decUnk, _ := eng.Evaluate("mystery.org", "RULE-SET", "custom-vendor", "SomeGroup")
	if decUnk.Action != ActionUnknownSkip || decUnk.CanProbe {
		t.Fatalf("unknown rule-set should be skipped conservatively, got %+v", decUnk)
	}

	// Failed reload retains previous trusted version and records warning
	prevVer := eng.PolicyVersion()
	_ = eng.UpdateLists(nil, nil, nil, nil, nil, nil, errors.New("disk read failed"))
	if eng.PolicyVersion() != prevVer {
		t.Fatalf("failed reload should retain version %d, got %d", prevVer, eng.PolicyVersion())
	}
	if eng.LastWarning() == "" {
		t.Fatalf("expected warning after failed list reload")
	}
	decStillGFW, _ := eng.Evaluate("www.google.com", "MATCH", "", "PROXY")
	if decStillGFW.Action != ActionKnownGFW {
		t.Fatalf("previous trusted list should remain active, got %+v", decStillGFW)
	}
}
