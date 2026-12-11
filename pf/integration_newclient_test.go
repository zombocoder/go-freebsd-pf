//go:build freebsd && cgo && integration

package pf

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
)

const (
	newClientAnchor   = "go-freebsd-pf-test/newclient"
	newClientChildEnv = "GOPF_NEWCLIENT_CHILD"
)

// TestNewClientActsInCallingVNET opens /dev/pf in this VNET, hands the
// descriptor to a child attached to a fresh VNET jail, and has the child
// load a rule through NewClient. pf ioctls act in the calling thread's
// VNET, so the rule must land in the jail's PF and not in this one.
func TestNewClientActsInCallingVNET(t *testing.T) {
	c := openClient(t)
	defer c.Close()

	name := fmt.Sprintf("gopf-nc%d", os.Getpid())
	if out, err := exec.Command("jail", "-c", "name="+name, "path=/", "vnet", "persist").CombinedOutput(); err != nil {
		t.Skipf("cannot create a VNET jail here: %v: %s", err, out)
	}
	defer exec.Command("jail", "-r", name).Run()
	jidOut, err := exec.Command("jls", "-j", name, "jid").Output()
	if err != nil {
		t.Fatalf("jls: %v", err)
	}
	var jid int
	if _, err := fmt.Sscan(string(jidOut), &jid); err != nil {
		t.Fatalf("jail id %q: %v", jidOut, err)
	}

	dev, err := os.OpenFile("/dev/pf", os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("open /dev/pf: %v", err)
	}
	child := exec.Command(os.Args[0], "-test.run=^TestNewClientChild$", "-test.v")
	child.Env = append(os.Environ(), newClientChildEnv+"=1")
	child.ExtraFiles = []*os.File{dev}
	child.SysProcAttr = &syscall.SysProcAttr{Jail: jid}
	out, err := child.CombinedOutput()
	dev.Close()
	if err != nil {
		t.Fatalf("child in jail %s: %v\n%s", name, err, out)
	}

	// Not in this VNET.
	if rules, err := c.ListRules(RuleQuery{Anchor: newClientAnchor, RuleSet: RuleSetFilter}); err == nil && len(rules) > 0 {
		_ = c.ClearRules(newClientAnchor, RuleSetFilter)
		t.Fatalf("the child's rule landed in the parent's VNET: %+v", rules)
	}
	// In the jail's, read independently with pfctl run inside the jail.
	sr, err := exec.Command("jexec", name, "pfctl", "-a", newClientAnchor, "-sr").CombinedOutput()
	if err != nil {
		t.Fatalf("pfctl in jail: %v: %s", err, sr)
	}
	if !strings.Contains(string(sr), "newclient-marker") {
		t.Fatalf("rule not in the jail's PF; pfctl -sr in jail:\n%s", sr)
	}
}

// TestNewClientChild is the child half of TestNewClientActsInCallingVNET;
// it does nothing unless that test started it.
func TestNewClientChild(t *testing.T) {
	if os.Getenv(newClientChildEnv) != "1" {
		t.Skip("child half of TestNewClientActsInCallingVNET")
	}
	c, err := NewClient(os.NewFile(3, "/dev/pf"))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer c.Close()
	tx, err := c.Begin(newClientAnchor, RuleSetFilter)
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	if err := tx.AddRule(Rule{Action: ActionPass, Direction: DirectionIn, Label: "newclient-marker"}); err != nil {
		_ = tx.Rollback()
		t.Fatalf("AddRule: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
}
