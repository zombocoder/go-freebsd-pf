//go:build freebsd && cgo && integration

package pf

import (
	"errors"
	"testing"
)

// SetLimit changes only the limit it names: the other limits and the skip
// flag on interfaces stay (pfctl -O -f - resets both).
func TestLimitRoundTrip(t *testing.T) {
	c := openClient(t)
	defer c.Close()

	saved, err := c.Limit(LimitStates)
	if err != nil {
		t.Fatalf("Limit: %v", err)
	}
	skipped := func() map[string]bool {
		ifs, err := c.ListInterfaces()
		if err != nil {
			t.Fatalf("ListInterfaces: %v", err)
		}
		m := map[string]bool{}
		for _, i := range ifs {
			m[i.Name] = i.Skip
		}
		return m
	}
	skip := skipped()
	frags, err := c.Limit(LimitFrags)
	if err != nil {
		t.Fatalf("Limit(frags): %v", err)
	}
	defer func() {
		if err := c.SetLimit(LimitStates, saved); err != nil {
			t.Errorf("restoring %d: %v", saved, err)
		}
	}()
	for _, want := range []uint32{12345, saved + 1} {
		if err := c.SetLimit(LimitStates, want); err != nil {
			t.Fatalf("SetLimit(%d): %v", want, err)
		}
		got, err := c.Limit(LimitStates)
		if err != nil || got != want {
			t.Fatalf("after SetLimit(%d): %d, %v", want, got, err)
		}
	}
	if got, err := c.Limit(LimitFrags); err != nil || got != frags {
		t.Fatalf("frags changed: %d -> %d (%v)", frags, got, err)
	}
	for n, s := range skipped() {
		if s != skip[n] {
			t.Fatalf("skip on %s changed: %v -> %v", n, skip[n], s)
		}
	}
	if _, err := c.Limit(limitMax); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("Limit(max): %v", err)
	}
}
