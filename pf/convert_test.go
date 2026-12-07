//go:build freebsd && cgo

package pf

import (
	"errors"
	"strings"
	"testing"
)

// ruleToC must put AnchorCall into pfioc_rule.anchor_call, which is what
// DIOCADDRULE hands to the kernel's pf_kanchor_setup, and leave it empty
// for an ordinary rule.
func TestRuleToCAnchorCall(t *testing.T) {
	for _, call := range []string{"", "vnetlab/*", "/vnetlab/underlay"} {
		r := Rule{AnchorCall: call, Direction: DirectionIn, Quick: true, Interface: "lo0"}
		pr, err := ruleToC(r, "go-freebsd-pf-test")
		if err != nil {
			t.Fatalf("ruleToC(%q): %v", call, err)
		}
		got := ruleFromC(&pr)
		if got.AnchorCall != call {
			t.Errorf("anchor_call = %q, want %q", got.AnchorCall, call)
		}
		if got.Anchor != "go-freebsd-pf-test" || got.Action != ActionPass ||
			got.Direction != DirectionIn || !got.Quick || got.Interface != "lo0" {
			t.Errorf("other fields of %q: %+v", call, got)
		}
	}
}

func TestRuleToCAnchorCallTooLong(t *testing.T) {
	_, err := ruleToC(Rule{AnchorCall: strings.Repeat("a", anchorPathSize)}, "")
	if !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("err = %v; want ErrInvalidArgument", err)
	}
}
