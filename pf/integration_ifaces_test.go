//go:build freebsd && cgo && integration

package pf

import (
	"os/exec"
	"strings"
	"testing"
)

// loadMainRuleset replaces the calling VNET's main ruleset and options
// with conf, through pfctl (the library cannot set skip flags).
func loadMainRuleset(t *testing.T, conf string) {
	t.Helper()
	cmd := exec.Command("pfctl", "-f", "-")
	cmd.Stdin = strings.NewReader(conf)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("pfctl -f - <<%q: %v: %s", conf, err, out)
	}
}

func findInterface(t *testing.T, c *Client, name string) (Interface, bool) {
	t.Helper()
	ifs, err := c.ListInterfaces()
	if err != nil {
		t.Fatalf("ListInterfaces: %v", err)
	}
	for _, i := range ifs {
		if i.Name == name {
			return i, true
		}
	}
	return Interface{}, false
}

func TestListInterfacesSkip(t *testing.T) {
	c := openClient(t)
	defer c.Close()
	defer loadMainRuleset(t, "\n")

	loadMainRuleset(t, "set skip on lo0\n")
	i, ok := findInterface(t, c, "lo0")
	if !ok || !i.Skip {
		t.Fatalf("after set skip on lo0: lo0 = %+v (found %v), want Skip", i, ok)
	}
	loadMainRuleset(t, "\n")
	i, ok = findInterface(t, c, "lo0")
	if !ok || i.Skip {
		t.Fatalf("after an empty ruleset: lo0 = %+v (found %v), want no Skip", i, ok)
	}
}

func TestListInterfacesAll(t *testing.T) {
	c := openClient(t)
	defer c.Close()

	ifs, err := c.ListInterfaces()
	if err != nil {
		t.Fatalf("ListInterfaces: %v", err)
	}
	names := map[string]bool{}
	for _, i := range ifs {
		if i.Name == "" {
			t.Errorf("entry with an empty name: %+v", i)
		}
		names[i.Name] = true
	}
	for _, want := range []string{"all", "lo0"} {
		if !names[want] {
			t.Errorf("%q missing from %d interfaces: %v", want, len(ifs), names)
		}
	}
}
