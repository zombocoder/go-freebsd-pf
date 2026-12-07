//go:build freebsd && cgo && integration

package pf

import (
	"errors"
	"net"
	"os/exec"
	"strings"
	"testing"
)

// Ethernet (layer 2) rules are only read by the library, so these tests
// load them with pfctl from a ruleset on stdin, inside the test anchors.
const (
	etherAnchor      = testAnchor + "/ether"
	etherCountAnchor = testAnchor + "/ethercount"
)

// etherRuleset is loaded into etherAnchor. It exercises the fields
// EtherRule decodes; it uses lo0, which exists everywhere, and PF need not
// be enabled for the kernel to store it.
const etherRuleset = `ether pass in quick on lo0 proto 0x0800 from 00:11:22:33:44:55 to ff:ff:ff:ff:ff:ff l3 from 198.18.0.0/15 to 198.18.254.2 label "gopf-ether" label "second" ridentifier 4242
ether block out on ! lo0 from ! 02:00:00:00:00:00/8 label "gopf-block"
ether anchor "child" in on lo0
`

// flushEther removes the Ethernet rules of an anchor ("" = main); the
// kernel then drops anchors nothing references.
func flushEther(anchor string) {
	args := []string{"-F", "ethernet"}
	if anchor != "" {
		args = append([]string{"-a", anchor}, args...)
	}
	_ = exec.Command("pfctl", args...).Run()
}

func loadEther(t *testing.T, anchor, ruleset string) {
	t.Helper()
	args := []string{"-f", "-"}
	if anchor != "" {
		args = append([]string{"-a", anchor}, args...)
	}
	runCmd(t, ruleset, "pfctl", args...)
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func TestListEtherRulesAndAnchors(t *testing.T) {
	c := openClient(t)
	defer c.Close()
	flushEther(etherAnchor)
	t.Cleanup(func() { flushEther(etherAnchor) })

	loadEther(t, etherAnchor, etherRuleset)
	t.Logf("pfctl -a %s -s ether:\n%s", etherAnchor, runCmd(t, "", "pfctl", "-a", etherAnchor, "-s", "ether"))

	rules, err := c.ListEtherRules(etherAnchor)
	if err != nil {
		t.Fatalf("ListEtherRules(%s): %v", etherAnchor, err)
	}
	if len(rules) != 3 {
		t.Fatalf("got %d rules, want 3: %+v", len(rules), rules)
	}
	for i, r := range rules {
		t.Logf("rule %d: %+v", i, r)
		if r.Nr != uint32(i) || r.Anchor != etherAnchor {
			t.Errorf("rule %d: Nr %d, Anchor %q", i, r.Nr, r.Anchor)
		}
	}

	r := rules[0]
	if r.Action != ActionPass || r.Direction != DirectionIn || !r.Quick ||
		r.Interface != "lo0" || r.InterfaceNot || r.EtherType != 0x0800 || r.AnchorCall != "" {
		t.Errorf("rule 0 match fields: %+v", r)
	}
	if r.Source.MAC.String() != "00:11:22:33:44:55" || r.Source.Mask.String() != "ff:ff:ff:ff:ff:ff" ||
		r.Source.Negate || r.Destination.MAC.String() != "ff:ff:ff:ff:ff:ff" {
		t.Errorf("rule 0 MAC addresses: %+v / %+v", r.Source, r.Destination)
	}
	if r.IPSource.Network == nil || r.IPSource.Network.String() != "198.18.0.0/15" ||
		!r.IPDestination.IP.Equal(net.ParseIP("198.18.254.2")) {
		t.Errorf("rule 0 l3 addresses: %+v / %+v", r.IPSource, r.IPDestination)
	}
	if len(r.Labels) != 2 || r.Labels[0] != "gopf-ether" || r.Labels[1] != "second" || r.Ridentifier != 4242 {
		t.Errorf("rule 0 labels %q, ridentifier %d", r.Labels, r.Ridentifier)
	}

	r = rules[1]
	if r.Action != ActionBlock || r.Direction != DirectionOut || r.Quick ||
		r.Interface != "lo0" || !r.InterfaceNot || r.EtherType != 0 {
		t.Errorf("rule 1 match fields: %+v", r)
	}
	if r.Source.MAC.String() != "02:00:00:00:00:00" || r.Source.Mask.String() != "ff:00:00:00:00:00" ||
		!r.Source.Negate || !r.Destination.IsAny() || !r.IPSource.Any || !r.IPDestination.Any {
		t.Errorf("rule 1 addresses: %+v / %+v", r.Source, r.Destination)
	}
	if len(r.Labels) != 1 || r.Labels[0] != "gopf-block" {
		t.Errorf("rule 1 labels %q", r.Labels)
	}

	r = rules[2]
	if r.AnchorCall != "child" || r.Direction != DirectionIn || r.Interface != "lo0" || r.Labels != nil {
		t.Errorf("rule 2 (anchor rule): %+v", r)
	}

	// The Ethernet anchor tree: test anchor -> ether -> child.
	top, err := c.ListEtherAnchors("")
	if err != nil {
		t.Fatalf("ListEtherAnchors(\"\"): %v", err)
	}
	if !contains(top, testAnchor) {
		t.Errorf("top-level Ethernet anchors %q lack %q", top, testAnchor)
	}
	sub, err := c.ListEtherAnchors(testAnchor)
	if err != nil || !contains(sub, etherAnchor) {
		t.Errorf("ListEtherAnchors(%s) = %q, %v; want it to contain %q", testAnchor, sub, err, etherAnchor)
	}
	child, err := c.ListEtherAnchors(etherAnchor)
	if err != nil || len(child) != 1 || child[0] != etherAnchor+"/child" {
		t.Errorf("ListEtherAnchors(%s) = %q, %v; want [%s/child]", etherAnchor, child, err, etherAnchor)
	}
	// A leading "/" names the same anchor.
	if abs, err := c.ListEtherAnchors("/" + etherAnchor); err != nil || len(abs) != 1 || abs[0] != child[0] {
		t.Errorf("ListEtherAnchors(/%s) = %q, %v", etherAnchor, abs, err)
	}
	if got, err := c.ListEtherRules(etherAnchor + "/child"); err != nil || len(got) != 0 {
		t.Errorf("ListEtherRules(child) = %+v, %v; want no rules", got, err)
	}

	// Ethernet anchors are not filter anchors.
	filter, err := c.ListRules(RuleQuery{Anchor: etherAnchor, RuleSet: RuleSetFilter})
	if err != nil || len(filter) != 0 {
		t.Errorf("filter rules in %s: %d, %v", etherAnchor, len(filter), err)
	}

	// Anchors that do not exist are empty, not errors.
	missing := testAnchor + "/no-such-ether-anchor"
	if got, err := c.ListEtherRules(missing); err != nil || got != nil {
		t.Errorf("ListEtherRules(missing) = %+v, %v; want nil, nil", got, err)
	}
	if got, err := c.ListEtherAnchors(missing); err != nil || got != nil {
		t.Errorf("ListEtherAnchors(missing) = %q, %v; want nil, nil", got, err)
	}

	// After the flush the rules are gone.
	flushEther(etherAnchor)
	if got, err := c.ListEtherRules(etherAnchor); err != nil || len(got) != 0 {
		t.Errorf("after flush: %+v, %v", got, err)
	}
	after, err := c.ListEtherAnchors(testAnchor)
	t.Logf("Ethernet anchors under %s after the flush: %q, %v", testAnchor, after, err)
}

func TestListEtherRulesMain(t *testing.T) {
	c := openClient(t)
	defer c.Close()
	// The main Ethernet ruleset always exists; it may hold rules on a
	// host, so only check that it can be read.
	rules, err := c.ListEtherRules("")
	if err != nil {
		t.Fatalf("ListEtherRules(main): %v", err)
	}
	t.Logf("main Ethernet ruleset: %d rules", len(rules))
	if _, err := c.ListEtherAnchors(""); err != nil {
		t.Fatalf("ListEtherAnchors(main): %v", err)
	}
	t.Logf("ioctls in this build: %v", ioctlMechanisms())
}

func TestListEtherClosed(t *testing.T) {
	c := openClient(t)
	c.Close()
	if _, err := c.ListEtherRules(""); err == nil {
		t.Error("ListEtherRules on a closed client succeeded")
	}
	if _, err := c.ListEtherAnchors(""); err == nil {
		t.Error("ListEtherAnchors on a closed client succeeded")
	}
	if _, err := c.ListEtherRules(strings.Repeat("a", anchorPathSize)); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("over-long anchor: %v", err)
	}
}

// TestEtherRuleCounters enables PF with a main Ethernet ruleset that calls
// go-freebsd-pf-test/*, puts a pass rule for the test tap into
// go-freebsd-pf-test/ethercount and checks that the counters read back
// grow when frames leave the tap. Needs GOPF_TEST_ENABLE_PF=1 and PF
// disabled with empty main rulesets (see enableSafePF).
func TestEtherRuleCounters(t *testing.T) {
	c := openClient(t)
	defer c.Close()
	if main, err := c.ListEtherRules(""); err != nil {
		t.Fatalf("ListEtherRules(main): %v", err)
	} else if len(main) != 0 {
		t.Skipf("main Ethernet ruleset has %d rules; not touching it", len(main))
	}
	enableSafePF(t, c) // restores "disabled, no ruleset" on cleanup
	tap := createTap(t)
	// Runs before enableSafePF's cleanup: drop the Ethernet rules first.
	t.Cleanup(func() {
		flushEther("")
		flushEther(etherCountAnchor)
	})

	loadEther(t, etherCountAnchor, `ether pass out quick on `+tap+` label "gopf-count"`+"\n")
	// Ethernet rules come before filter rules in pfctl's ruleset order.
	loadEther(t, "", `ether anchor "`+testAnchor+`/*"`+"\n"+safeRuleset)
	t.Logf("pfctl -s ether:\n%s", runCmd(t, "", "pfctl", "-s", "ether"))

	sendUDP(t, 9) // ARP and the datagram leave through the tap

	rules, err := c.ListEtherRules(etherCountAnchor)
	if err != nil || len(rules) != 1 {
		t.Fatalf("ListEtherRules(%s) = %+v, %v; want 1 rule", etherCountAnchor, rules, err)
	}
	r := rules[0]
	t.Logf("tap rule: %+v", r)
	if r.Interface != tap || r.Direction != DirectionOut || len(r.Labels) != 1 || r.Labels[0] != "gopf-count" {
		t.Errorf("tap rule fields: %+v", r)
	}
	if r.Evaluations == 0 || r.Packets[1] == 0 || r.Bytes[1] == 0 || r.LastActive.IsZero() {
		t.Errorf("tap rule counters did not grow: evaluations %d, packets %v, bytes %v, last active %v",
			r.Evaluations, r.Packets, r.Bytes, r.LastActive)
	}

	main, err := c.ListEtherRules("")
	if err != nil || len(main) != 1 {
		t.Fatalf("ListEtherRules(main) = %+v, %v; want 1 rule", main, err)
	}
	if main[0].AnchorCall != testAnchor+"/*" || main[0].Evaluations == 0 {
		t.Errorf("main anchor rule: %+v", main[0])
	}
	top, err := c.ListEtherAnchors("")
	if err != nil || !contains(top, testAnchor) {
		t.Errorf("ListEtherAnchors(\"\") = %q, %v", top, err)
	}
}
