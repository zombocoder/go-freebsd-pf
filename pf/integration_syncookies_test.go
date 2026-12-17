//go:build freebsd && cgo && integration

package pf

import (
	"errors"
	"testing"
)

// SetSyncookies sets the mode and both watermarks, which Syncookies reads
// back; it leaves the state limit alone, and an invalid setting is
// refused before any ioctl.
func TestSyncookiesRoundTrip(t *testing.T) {
	c := openClient(t)
	defer c.Close()

	saved, err := c.Syncookies()
	if err != nil {
		t.Fatalf("Syncookies: %v", err)
	}
	limit, err := c.Limit(LimitStates)
	if err != nil {
		t.Fatalf("Limit: %v", err)
	}
	defer func() {
		saved.HalfOpenStates = 0
		if err := c.SetSyncookies(saved); err != nil {
			t.Errorf("restoring %+v: %v", saved, err)
		}
	}()
	for _, want := range []Syncookies{
		{Mode: SyncookiesAdaptive, HighWater: 2500, LowWater: 2000},
		{Mode: SyncookiesAlways, HighWater: 300, LowWater: 100},
		{Mode: SyncookiesNever, HighWater: 2500, LowWater: 2000},
	} {
		if err := c.SetSyncookies(want); err != nil {
			t.Fatalf("SetSyncookies(%+v): %v", want, err)
		}
		got, err := c.Syncookies()
		if err != nil {
			t.Fatalf("Syncookies: %v", err)
		}
		got.HalfOpenStates = 0
		if got != want {
			t.Fatalf("after SetSyncookies(%+v): %+v", want, got)
		}
	}
	if got, err := c.Limit(LimitStates); err != nil || got != limit {
		t.Fatalf("state limit changed: %d -> %d (%v)", limit, got, err)
	}
	before, _ := c.Syncookies()
	if err := c.SetSyncookies(Syncookies{Mode: SyncookiesAdaptive, HighWater: 10, LowWater: 10}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("low == high: %v, want ErrInvalidArgument", err)
	}
	if after, _ := c.Syncookies(); after.Mode != before.Mode || after.HighWater != before.HighWater || after.LowWater != before.LowWater {
		t.Fatalf("a refused setting changed syncookies: %+v -> %+v", before, after)
	}
}
