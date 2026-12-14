package pf

import (
	"errors"
	"testing"
)

func TestLimitString(t *testing.T) {
	for l, want := range map[Limit]string{
		LimitStates: "states", LimitSrcNodes: "src-nodes", LimitFrags: "frags",
		LimitTableEntries: "table-entries", Limit(99): "Limit(99)",
	} {
		if got := l.String(); got != want {
			t.Errorf("%d: %q, want %q", int(l), got, want)
		}
	}
}

func TestValidateLimit(t *testing.T) {
	for _, l := range []Limit{LimitStates, LimitTableEntries} {
		if err := validateLimit(l); err != nil {
			t.Errorf("%v: %v", l, err)
		}
	}
	for _, l := range []Limit{-1, limitMax} {
		if err := validateLimit(l); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("%d: %v", int(l), err)
		}
	}
}
