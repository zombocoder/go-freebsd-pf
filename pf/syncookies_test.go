package pf

import (
	"errors"
	"testing"
)

func TestSyncookiesModeString(t *testing.T) {
	for m, want := range map[SyncookiesMode]string{
		SyncookiesNever: "never", SyncookiesAlways: "always", SyncookiesAdaptive: "adaptive",
		SyncookiesMode(9): "SyncookiesMode(9)",
	} {
		if got := m.String(); got != want {
			t.Errorf("%d: %q, want %q", int(m), got, want)
		}
	}
}

func TestValidateSyncookies(t *testing.T) {
	for _, s := range []Syncookies{
		{Mode: SyncookiesNever, HighWater: 2500, LowWater: 2000},
		{Mode: SyncookiesAlways, HighWater: 1, LowWater: 0},
		{Mode: SyncookiesAdaptive, HighWater: 2500, LowWater: 1500, HalfOpenStates: 7},
	} {
		if err := validateSyncookies(s); err != nil {
			t.Errorf("%+v: %v", s, err)
		}
	}
	for _, s := range []Syncookies{
		{Mode: SyncookiesMode(-1), HighWater: 2, LowWater: 1},
		{Mode: syncookiesModeMax, HighWater: 2, LowWater: 1},
		{Mode: SyncookiesNever, HighWater: 5, LowWater: 5}, // the kernel wants low < high, even off
		{Mode: SyncookiesAdaptive, HighWater: 1, LowWater: 2},
		{Mode: SyncookiesAdaptive},
	} {
		if err := validateSyncookies(s); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("%+v: %v, want ErrInvalidArgument", s, err)
		}
	}
}
