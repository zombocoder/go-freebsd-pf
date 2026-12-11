//go:build freebsd && cgo

package pf

import (
	"errors"
	"os"
	"testing"
)

func TestNewClientRefusesNil(t *testing.T) {
	if _, err := NewClient(nil); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("NewClient(nil): err = %v, want ErrInvalidArgument", err)
	}
}

// A descriptor that is not /dev/pf fails the probe, and the caller keeps
// ownership of it: NewClient does not close a file it refused.
func TestNewClientRefusesNonPFDescriptor(t *testing.T) {
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if c, err := NewClient(f); err == nil {
		c.Close()
		t.Fatal("NewClient(/dev/null) succeeded, want an error")
	}
	if _, err := f.Stat(); err != nil {
		t.Fatalf("NewClient closed the refused file: %v", err)
	}
}
