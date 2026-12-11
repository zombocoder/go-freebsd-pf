//go:build freebsd && cgo && integration

package pf

import (
	"errors"
	"testing"
)

func TestReassembleRoundTrip(t *testing.T) {
	c := openClient(t)
	defer c.Close()

	saved, err := c.Reassemble()
	if err != nil {
		t.Fatalf("Reassemble: %v", err)
	}
	defer func() {
		if err := c.SetReassemble(saved); err != nil {
			t.Errorf("restoring %+v: %v", saved, err)
		}
	}()
	for _, want := range []Reassemble{{Enabled: true}, {Enabled: true, NoDF: true}, {}} {
		if err := c.SetReassemble(want); err != nil {
			t.Fatalf("SetReassemble(%+v): %v", want, err)
		}
		got, err := c.Reassemble()
		if err != nil {
			t.Fatalf("Reassemble: %v", err)
		}
		if got != want {
			t.Fatalf("after SetReassemble(%+v): Reassemble() = %+v", want, got)
		}
	}
}

func TestReassembleRefusesNoDFAlone(t *testing.T) {
	c := openClient(t)
	defer c.Close()

	saved, err := c.Reassemble()
	if err != nil {
		t.Fatalf("Reassemble: %v", err)
	}
	defer func() { _ = c.SetReassemble(saved) }()
	if err := c.SetReassemble(Reassemble{Enabled: true}); err != nil {
		t.Fatalf("SetReassemble: %v", err)
	}
	if err := c.SetReassemble(Reassemble{NoDF: true}); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("SetReassemble(NoDF only): err = %v, want ErrInvalidArgument", err)
	}
	got, err := c.Reassemble()
	if err != nil {
		t.Fatalf("Reassemble: %v", err)
	}
	if got != (Reassemble{Enabled: true}) {
		t.Fatalf("refused call changed the setting: %+v", got)
	}
}
