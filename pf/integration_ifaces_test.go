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

// The skip flag is set on a cloned loopback made for the test, never on
// lo0: pfctl on 14.x cannot clear it again (its pfctl_adjust_skip_ifaces
// skips entries whose pfik_ifp is NULL, and the 14.x kernel always
// reports NULL there), and a skipped lo0 would break the other tests.
func TestListInterfacesSkip(t *testing.T) {
	c := openClient(t)
	defer c.Close()

	out, err := exec.Command("ifconfig", "lo", "create").Output()
	if err != nil {
		t.Fatalf("ifconfig lo create: %v", err)
	}
	lo := strings.TrimSpace(string(out))
	defer func() { _ = exec.Command("ifconfig", lo, "destroy").Run() }()
	defer loadMainRuleset(t, "\n")

	loadMainRuleset(t, "set skip on "+lo+"\n")
	i, ok := findInterface(t, c, lo)
	if !ok || !i.Skip {
		t.Fatalf("after set skip on %s: %+v (found %v), want Skip", lo, i, ok)
	}
	i, ok = findInterface(t, c, "lo0")
	if !ok || i.Skip {
		t.Fatalf("lo0 = %+v (found %v), want listed without Skip", i, ok)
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
