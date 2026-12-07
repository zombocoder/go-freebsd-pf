//go:build freebsd && cgo && integration

package pf

import (
	"errors"
	"net"
	"strings"
	"testing"
)

// anchorCallAnchor holds the block rule that TestAnchorCallTakesEffect
// reaches through an anchor rule the library wrote.
const anchorCallAnchor = testAnchor + "/anchorcall"

// TestTransactionAnchorCall writes anchor rules into the test anchor (not
// the main ruleset, and without enabling PF) and reads them back.
func TestTransactionAnchorCall(t *testing.T) {
	c := openClient(t)
	defer c.Close()
	cleanupAnchor(t, c)
	defer cleanupAnchor(t, c)

	tx, err := c.Begin(testAnchor, RuleSetFilter)
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	rules := []Rule{
		// Relative: go-freebsd-pf-test/call-rel/*.
		{AnchorCall: "call-rel/*"},
		// Absolute, with the match fields pfctl allows on an anchor rule.
		{AnchorCall: "/" + testAnchor + "/call-abs", Direction: DirectionIn, Quick: true,
			Interface: "lo0", AF: AddressFamilyIPv4, Protocol: ProtocolTCP,
			DestinationPort: PortMatcher{Operator: PortOpEq, From: 65534}, Label: "hook"},
	}
	for _, r := range rules {
		if err := tx.AddRule(r); err != nil {
			tx.Rollback()
			t.Fatalf("AddRule(%q): %v", r.AnchorCall, err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	got, err := c.ListRules(RuleQuery{Anchor: testAnchor, RuleSet: RuleSetFilter})
	if err != nil {
		t.Fatalf("ListRules: %v", err)
	}
	if len(got) != len(rules) {
		t.Fatalf("got %d rules, want %d", len(got), len(rules))
	}
	for i, r := range rules {
		if got[i].AnchorCall != r.AnchorCall {
			t.Errorf("rule %d: AnchorCall %q, want %q", i, got[i].AnchorCall, r.AnchorCall)
		}
		if got[i].Action != ActionPass || got[i].KeepState || got[i].Log {
			t.Errorf("rule %d: %+v", i, got[i])
		}
	}
	if g := got[1]; g.Direction != DirectionIn || !g.Quick || g.Interface != "lo0" ||
		g.Protocol != ProtocolTCP || g.DestinationPort.From != 65534 || g.Label != "hook" {
		t.Errorf("rule 1 match fields: %+v", g)
	}

	// The lookup MainRulesetHasAnchor does, on this anchor's rules.
	for path, want := range map[string]bool{
		"call-rel/*":                     true,
		"call-rel":                       false,
		testAnchor + "/call-abs":         true,
		"/" + testAnchor + "/call-abs":   true,
		"/" + testAnchor + "/call-abs/*": false,
	} {
		found := false
		for _, r := range got {
			found = found || sameAnchorCall(r.AnchorCall, path)
		}
		if found != want {
			t.Errorf("lookup %q = %v, want %v", path, found, want)
		}
	}

	// pfctl is the reference rendering.
	lines := pfctlRules(t)
	t.Logf("pfctl -a %s -sr:\n%s", testAnchor, strings.Join(lines, "\n"))
	wantPrefix := []string{
		`anchor "call-rel/*" all`,
		`anchor "/` + testAnchor + `/call-abs" in quick on lo0 inet proto tcp from any to any port = 65534 label "hook"`,
	}
	if len(lines) != len(wantPrefix) {
		t.Fatalf("pfctl printed %d rules, want %d", len(lines), len(wantPrefix))
	}
	for i, w := range wantPrefix {
		if !strings.HasPrefix(lines[i], w) {
			t.Errorf("rule %d: %q does not start with %q", i, lines[i], w)
		}
	}

	// The kernel created the called anchors.
	anchors, err := c.ListAnchors(testAnchor)
	if err != nil {
		t.Fatalf("ListAnchors: %v", err)
	}
	names := map[string]bool{}
	for _, a := range anchors {
		names[a.Name] = true
	}
	if !names["call-rel"] || !names["call-abs"] {
		t.Errorf("anchors under %s: %+v", testAnchor, anchors)
	}
}

// TestAnchorCallRejected checks that ValidateRule's refusals reach
// Transaction.AddRule before the kernel does.
func TestAnchorCallRejected(t *testing.T) {
	c := openClient(t)
	defer c.Close()
	cleanupAnchor(t, c)
	defer cleanupAnchor(t, c)

	tx, err := c.Begin(testAnchor, RuleSetFilter)
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	defer tx.Rollback()
	for _, r := range []Rule{
		{AnchorCall: "x/*", Action: ActionBlock},
		{AnchorCall: "x/*", KeepState: true},
		{AnchorCall: "_x"},
		{AnchorCall: "x/*/y"},
	} {
		if err := tx.AddRule(r); !errors.Is(err, ErrInvalidRule) {
			t.Errorf("AddRule(%+v) = %v; want ErrInvalidRule", r, err)
		}
	}
}

// TestAnchorCallTakesEffect writes the main ruleset vnetlab-style through
// the library, `pass all no state` + `anchor "go-freebsd-pf-test/*"`, puts
// a block rule into go-freebsd-pf-test/anchorcall and checks that the
// kernel evaluates it. Needs GOPF_TEST_ENABLE_PF=1 and PF disabled with an
// empty main ruleset (see enableSafePF); the block rule only matches UDP to
// the test tap's peer, and the main ruleset passes everything else.
func TestAnchorCallTakesEffect(t *testing.T) {
	c := openClient(t)
	defer c.Close()
	enableSafePF(t, c) // restores "disabled, no ruleset" on cleanup
	tap := createTap(t)
	defer func() { _ = c.ClearRules(anchorCallAnchor, RuleSetFilter) }()

	const port = 9
	if err := c.ReplaceRules(anchorCallAnchor, []Rule{{
		Action: ActionBlock, Direction: DirectionOut, Quick: true, Interface: tap,
		Protocol: ProtocolUDP, Destination: Address{IP: net.ParseIP(tapPeer)},
		DestinationPort: PortMatcher{Operator: PortOpEq, From: port},
	}}); err != nil {
		t.Fatalf("ReplaceRules(%s): %v", anchorCallAnchor, err)
	}

	// Without the anchor rule the block rule is never reached.
	pass := Rule{Action: ActionPass} // pass all no state
	if err := c.ReplaceRules("", []Rule{pass}); err != nil {
		t.Fatalf("main ruleset without the anchor: %v", err)
	}
	if has, err := c.MainRulesetHasAnchor(testAnchor + "/*"); err != nil || has {
		t.Fatalf("MainRulesetHasAnchor before = %v, %v; want false", has, err)
	}
	sendUDP(t, port)
	if n := blockOutPackets(t, c); n != 0 {
		t.Fatalf("block rule matched %d packets without the anchor rule", n)
	}

	call := Rule{AnchorCall: testAnchor + "/*"}
	if err := c.ReplaceRules("", []Rule{pass, call}); err != nil {
		t.Fatalf("main ruleset with the anchor: %v", err)
	}
	if has, err := c.MainRulesetHasAnchor(testAnchor + "/*"); err != nil || !has {
		t.Fatalf("MainRulesetHasAnchor after = %v, %v; want true", has, err)
	}
	main := runCmd(t, "", "pfctl", "-sr")
	t.Logf("pfctl -sr:\n%s", main)
	if !strings.Contains(main, "pass all no state\n") || !strings.Contains(main, `anchor "`+testAnchor+`/*" all`) {
		t.Errorf("main ruleset is not pass-all plus the anchor:\n%s", main)
	}

	sendUDP(t, port)
	n := blockOutPackets(t, c)
	if n == 0 {
		t.Fatalf("block rule in %s matched no packet through the anchor rule", anchorCallAnchor)
	}
	t.Logf("block rule in %s: %d outbound packets", anchorCallAnchor, n)
	rules, err := c.ListRules(RuleQuery{RuleSet: RuleSetFilter})
	if err != nil || len(rules) != 2 {
		t.Fatalf("ListRules(main): %v (%d rules)", err, len(rules))
	}
	if rules[1].AnchorCall != testAnchor+"/*" || rules[1].Evaluations == 0 {
		t.Errorf("anchor rule read back as %+v", rules[1])
	}
	t.Logf("anchor rule: AnchorCall %q, %d evaluations", rules[1].AnchorCall, rules[1].Evaluations)
}

// blockOutPackets returns the outbound packet count of the block rule in
// anchorCallAnchor.
func blockOutPackets(t *testing.T, c *Client) uint64 {
	t.Helper()
	rules, err := c.ListRules(RuleQuery{Anchor: anchorCallAnchor, RuleSet: RuleSetFilter})
	if err != nil || len(rules) != 1 {
		t.Fatalf("ListRules(%s): %v (%d rules)", anchorCallAnchor, err, len(rules))
	}
	return rules[0].Packets[1]
}
