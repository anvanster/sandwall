//go:build linux

package shaper

import (
	"context"
	"strings"
	"testing"

	"github.com/anvanster/sandwall/internal/addressing"
)

// A host without iproute2 can run sandboxes whose policies set no bandwidth
// limit: clearing limits that only tc could have set is not an error there.
func TestApplyWithoutTc(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	sb := addressing.Sandbox{HostVeth: "veth-h-none", IFB: "eg-ifb-none"}

	if err := Apply(context.Background(), sb, Limits{}); err != nil {
		t.Fatalf("no limits and no tc: %v", err)
	}
	err := Apply(context.Background(), sb, Limits{IngressBits: 1_000_000})
	if err == nil {
		t.Fatal("a limit without tc was accepted")
	}
	if !strings.Contains(err.Error(), "tc ") {
		t.Errorf("a limit without tc: the error does not name tc: %v", err)
	}
}
