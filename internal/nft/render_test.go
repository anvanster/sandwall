package nft

import (
	"flag"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var update = flag.Bool("update", false, "rewrite golden files")

func golden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run go test -update to create)", err)
	}
	if string(want) != got {
		t.Errorf("%s mismatch (run go test -update to accept)\n--- got ---\n%s\n--- want ---\n%s", name, got, want)
	}
}

func TestRenderBase(t *testing.T) {
	golden(t, "base.nft", RenderBase(BaseConfig{
		BlockedRanges: DefaultBlockedRanges,
		BlockedExempt: []netip.Prefix{netip.MustParsePrefix("10.99.0.0/24")},
	}))
}

func TestRenderSandbox(t *testing.T) {
	got, err := RenderSandbox(SandboxConfig{
		Index:          7,
		AllowCIDRs:     []string{"203.0.113.0/24", "198.51.100.7/32"},
		MaxConns:       64,
		NewConnsPerSec: 20,
		Allowed: []AllowEntry{
			{Addr: netip.MustParseAddr("151.101.0.223"), Timeout: 300 * time.Second},
			{Addr: netip.MustParseAddr("140.82.112.3"), Timeout: 60 * time.Second},
			{Addr: netip.MustParseAddr("151.101.0.223"), Timeout: 120 * time.Second},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "sandbox.nft", got)
}

func TestRenderBaseProxy(t *testing.T) {
	golden(t, "base-proxy.nft", RenderBase(BaseConfig{
		BlockedRanges: DefaultBlockedRanges, Proxy: true,
		DirectCIDRs: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
	}))
}

func TestRenderSandboxProxied(t *testing.T) {
	got, err := RenderSandbox(SandboxConfig{
		Index: 7, AllowCIDRs: []string{"203.0.113.0/24"}, MaxConns: 64, NewConnsPerSec: 20, Proxied: true,
		Allowed: []AllowEntry{
			{Addr: netip.MustParseAddr("151.101.0.223"), Timeout: 300 * time.Second},
			{Addr: netip.MustParseAddr("192.0.2.80"), Timeout: 60 * time.Second},
		},
		Direct: []AllowEntry{{Addr: netip.MustParseAddr("192.0.2.80"), Timeout: 60 * time.Second}},
	})
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "sandbox-proxy.nft", got)
}

// Behind a proxy with the SNI check (the default): no_proxy destinations
// get the check through the direct relay.
func TestRenderSandboxProxiedSNICheck(t *testing.T) {
	got, err := RenderSandbox(SandboxConfig{
		Index: 7, AllowCIDRs: []string{"203.0.113.0/24"}, MaxConns: 64, NewConnsPerSec: 20, Proxied: true, SNICheck: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "sandbox-proxy-sni.nft", got)
}

func TestRenderBaseSNICheck(t *testing.T) {
	golden(t, "base-sni.nft", RenderBase(BaseConfig{BlockedRanges: DefaultBlockedRanges, SNICheck: true}))
}

func TestRenderSandboxSNICheck(t *testing.T) {
	got, err := RenderSandbox(SandboxConfig{
		Index: 7, AllowCIDRs: []string{"203.0.113.0/24"}, MaxConns: 64, NewConnsPerSec: 20, SNICheck: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "sandbox-sni.nft", got)
}

func TestRenderSandboxSNICheckPorts(t *testing.T) {
	got, err := RenderSandbox(SandboxConfig{
		Index: 7, AllowCIDRs: []string{"203.0.113.0/24"}, MaxConns: 64, NewConnsPerSec: 20,
		SNICheck: true, SNIPorts: []int{443, 8443},
	})
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "sandbox-sni-ports.nft", got)
}

func TestRenderSandboxQuarantined(t *testing.T) {
	got, err := RenderSandbox(SandboxConfig{
		Index: 7, AllowCIDRs: []string{"203.0.113.0/24"}, MaxConns: 64, NewConnsPerSec: 20, SNICheck: true,
		Quarantined: true, PreserveAllowed: true,
		Allowed: []AllowEntry{{Addr: netip.MustParseAddr("151.101.0.223"), Timeout: 300 * time.Second}},
	})
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "sandbox-quarantined.nft", got)
}

func TestRenderSandboxReject(t *testing.T) {
	cfg := SandboxConfig{
		Index: 7, AllowCIDRs: []string{"203.0.113.0/24"}, MaxConns: 64, NewConnsPerSec: 20, SNICheck: true,
		Reject: true,
	}
	got, err := RenderSandbox(cfg)
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "sandbox-reject.nft", got)
	// The rate limit is the one denial of a running sandbox that stays a drop.
	for _, line := range strings.Split(got, "\n") {
		drops := strings.HasSuffix(line, " drop")
		if drops != strings.Contains(line, LogPrefix(7, ReasonRateLimit)) {
			t.Errorf("unexpected verdict: %s", line)
		}
	}

	// Quarantine cuts off without an answer, whatever the deny action.
	cfg.Quarantined = true
	got, err = RenderSandbox(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got, "jump conn_reject") {
		t.Errorf("a quarantined sandbox must not be answered:\n%s", got)
	}
}

// Without Reject nothing changes for sandboxes created before it existed.
func TestRenderSandboxDropIsDefault(t *testing.T) {
	got, err := RenderSandbox(SandboxConfig{Index: 7, MaxConns: 64, NewConnsPerSec: 20})
	if err != nil {
		t.Fatal(err)
	}
	for _, reason := range []string{ReasonDNSBypass, ReasonIPv6, ReasonBlockedRange, ReasonNotAllowed, ReasonHostAccess, ReasonRateLimit} {
		if !strings.Contains(got, logDrop(7, reason)) {
			t.Errorf("%s is not dropped:\n%s", reason, got)
		}
	}
}

// The listeners on a sandbox's host-side address answer that sandbox and
// the host only.
func TestRenderBaseClosesListeners(t *testing.T) {
	got := RenderBase(BaseConfig{BlockedRanges: DefaultBlockedRanges})
	want := `add rule inet sandwall input iifname != "veth-h*" iifname != "lo" ip daddr 10.200.0.0/16 counter drop`
	if !strings.Contains(got, want+"\n") {
		t.Errorf("missing rule %q in:\n%s", want, got)
	}
}

// A packet that a sandbox sent to a host address and that another table's
// DNAT forwards (a published container port) is judged by sbin_<k>, like
// everything else the sandbox sends to the host. With and without the relay.
func TestRenderBaseForwardedHostAccess(t *testing.T) {
	want := `add rule inet sandwall forward iifname "veth-h*" ct status dnat iifname vmap @in_vmap`
	for name, cfg := range map[string]BaseConfig{
		"plain": {BlockedRanges: DefaultBlockedRanges},
		"sni":   {BlockedRanges: DefaultBlockedRanges, SNICheck: true},
		"proxy": {BlockedRanges: DefaultBlockedRanges, Proxy: true},
	} {
		got := RenderBase(cfg)
		if !strings.Contains(got, want+"\n") {
			t.Errorf("%s: missing rule %q in:\n%s", name, want, got)
		}
	}
	// sbin_<k> ends in the host_access denial, for every packet it did not
	// accept by the address of the sandbox's own proxy and relay.
	sb, err := RenderSandbox(SandboxConfig{Index: 7, MaxConns: 64, NewConnsPerSec: 20, SNICheck: true, Reject: true})
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(sb), "\n")
	var last string
	for _, l := range lines {
		if strings.HasPrefix(l, "add rule inet sandwall sbin_7 ") {
			last = l
		}
	}
	if !strings.Contains(last, "sandwall:7:host_access") || !strings.HasSuffix(last, "jump conn_reject") {
		t.Errorf("sbin_7 does not end in the host_access denial: %q", last)
	}
}

func TestRenderSandboxRejectsBadInput(t *testing.T) {
	if _, err := RenderSandbox(SandboxConfig{Index: 0, MaxConns: 1, NewConnsPerSec: 1}); err == nil {
		t.Error("index 0 accepted")
	}
	if _, err := RenderSandbox(SandboxConfig{Index: 1, MaxConns: 0, NewConnsPerSec: 1}); err == nil {
		t.Error("zero max_conns accepted")
	}
	if _, err := RenderSandbox(SandboxConfig{Index: 1, MaxConns: 1, NewConnsPerSec: 1, AllowCIDRs: []string{"nope"}}); err == nil {
		t.Error("bad CIDR accepted")
	}
}

func TestRenderRemoveSandbox(t *testing.T) {
	got, err := RenderRemoveSandbox(7)
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "remove.nft", got)
}

func TestRenderAllow(t *testing.T) {
	if RenderAllow(3, nil, true) != "" {
		t.Error("empty allow should render nothing")
	}
	entries := []AllowEntry{
		{Addr: netip.MustParseAddr("8.8.4.4"), Timeout: 90 * time.Second},
		{Addr: netip.MustParseAddr("1.1.1.1"), Timeout: 500 * time.Millisecond},
	}
	golden(t, "allow.nft", RenderAllow(3, entries, false))
	golden(t, "allow-direct.nft", RenderAllow(3, entries, true))
}

func TestLogPrefixRoundTrip(t *testing.T) {
	k, reason, ok := ParseLogPrefix(LogPrefix(42, ReasonDNSBypass))
	if !ok || k != 42 || reason != ReasonDNSBypass {
		t.Errorf("round trip = %d %q %v", k, reason, ok)
	}
	for _, bad := range []string{"", "foo:1:x ", "sandwall:", "sandwall:x:y ", "sandwall:1: "} {
		if _, _, ok := ParseLogPrefix(bad); ok {
			t.Errorf("ParseLogPrefix(%q) accepted", bad)
		}
	}
}

func TestRenderVMNetns(t *testing.T) {
	got, err := RenderVMNetns(7)
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "vm-netns.nft", got)
}

func TestRenderSandboxPreserveAndResetDirect(t *testing.T) {
	render := func(reset bool) string {
		got, err := RenderSandbox(SandboxConfig{Index: 7, MaxConns: 1, NewConnsPerSec: 1, Proxied: true, PreserveAllowed: true, ResetDirect: reset})
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if s := render(false); strings.Contains(s, "flush set inet sandwall allow_7") || strings.Contains(s, "flush set inet sandwall direct_7") {
		t.Error("preserving restore flushed a DNS-learned set")
	}
	if s := render(true); strings.Contains(s, "flush set inet sandwall allow_7") || !strings.Contains(s, "flush set inet sandwall direct_7") {
		t.Error("ResetDirect must flush direct_7 and only direct_7")
	}
}
