package pf

import (
	"testing"
	"time"
)

func TestEtherActionAndDirection(t *testing.T) {
	for k, want := range map[uint64]Action{0: ActionPass, 1: ActionBlock, 12: ActionMatch,
		2: ActionUnknown, 13: ActionUnknown, 256: ActionUnknown, 1<<32 + 1: ActionUnknown} {
		if got := etherActionFromKernel(k); got != want {
			t.Errorf("action %d = %v, want %v", k, got, want)
		}
	}
	if ActionUnknown.String() != "unknown" || ValidateRule(Rule{Action: ActionUnknown}) == nil {
		t.Error("ActionUnknown must print as unknown and be rejected by ValidateRule")
	}
	for k, want := range map[uint8]Direction{0: DirectionAny, 1: DirectionIn, 2: DirectionOut} {
		if got := etherDirectionFromKernel(k); got != want {
			t.Errorf("direction %d = %v, want %v", k, got, want)
		}
	}
}

func TestEtherAddrFromKernel(t *testing.T) {
	zero := make([]byte, 6)
	full := []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	mac := []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}

	// Not set: all-zero address, whatever the mask (the kernel's isset).
	for _, mask := range [][]byte{zero, full} {
		a := etherAddrFromKernel(zero, mask, false)
		if a.MAC != nil || a.Mask != nil || !a.IsAny() {
			t.Errorf("zero address with mask %x: %+v", mask, a)
		}
	}
	// Negated without an address: kept, and not "any".
	if a := etherAddrFromKernel(zero, zero, true); a.MAC != nil || !a.Negate || a.IsAny() {
		t.Errorf("negated empty address: %+v", a)
	}

	a := etherAddrFromKernel(mac, full, true)
	if a.MAC.String() != "00:11:22:33:44:55" || a.Mask.String() != "ff:ff:ff:ff:ff:ff" || !a.Negate {
		t.Errorf("address: %+v", a)
	}
	// The result must not alias the input.
	mac[0] = 0xaa
	if a.MAC[0] != 0 {
		t.Error("MAC aliases the input slice")
	}

	prefix := etherAddrFromKernel([]byte{2, 0, 0, 0, 0, 0}, []byte{0xff, 0, 0, 0, 0, 0}, false)
	if prefix.MAC.String() != "02:00:00:00:00:00" || prefix.Mask.String() != "ff:00:00:00:00:00" {
		t.Errorf("masked address: %+v", prefix)
	}
}

func TestEtherLabels(t *testing.T) {
	if got := etherLabels([]string{"", "", "", "", ""}); got != nil {
		t.Errorf("no labels = %q, want nil", got)
	}
	got := etherLabels([]string{"a", "b", "", "", ""})
	if len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Errorf("labels = %q", got)
	}
}

func TestEtherDummynetAndTimestamp(t *testing.T) {
	if p, q := etherDummynet(0, pfDNQueue); p != 0 || q {
		t.Errorf("no pipe: %d %v", p, q)
	}
	if p, q := etherDummynet(3, pfDNIsPipe); p != 3 || q {
		t.Errorf("dnpipe 3: %d %v", p, q)
	}
	if p, q := etherDummynet(4, pfDNQueue); p != 4 || !q {
		t.Errorf("dnqueue 4: %d %v", p, q)
	}
	if !etherTimestamp(0).IsZero() {
		t.Error("timestamp 0 is not the zero time")
	}
	if got := etherTimestamp(1700000000); !got.Equal(time.Unix(1700000000, 0)) {
		t.Errorf("timestamp = %v", got)
	}
}

func TestEtherAnchorPath(t *testing.T) {
	for _, c := range []struct{ parent, name, want string }{
		{"", "vnetlab", "vnetlab"},
		{"vnetlab", "l2", "vnetlab/l2"},
		{"a/b", "_1", "a/b/_1"},
	} {
		if got := etherAnchorPath(c.parent, c.name); got != c.want {
			t.Errorf("etherAnchorPath(%q, %q) = %q, want %q", c.parent, c.name, got, c.want)
		}
	}
}
