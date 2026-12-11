package pf

import (
	"errors"
	"net"
	"strings"
	"testing"
)

func TestValidateRule(t *testing.T) {
	t.Run("valid minimal rule", func(t *testing.T) {
		r := Rule{Action: ActionPass}
		if err := ValidateRule(r); err != nil {
			t.Fatalf("expected no error, got %v", err)
		}
	})

	t.Run("valid full rule", func(t *testing.T) {
		_, net4, _ := net.ParseCIDR("10.0.0.0/24")
		r := Rule{
			Action:    ActionBlock,
			Direction: DirectionIn,
			Interface: "em0",
			Protocol:  ProtocolTCP,
			Source:    Address{Network: net4},
			Destination: Address{
				IP: net.ParseIP("192.168.1.1"),
			},
			DestinationPort: PortMatcher{Operator: PortOpEq, From: 80},
			Quick:           true,
			Log:             true,
			KeepState:       true,
			Label:           "web_traffic",
		}
		if err := ValidateRule(r); err != nil {
			t.Fatalf("expected no error, got %v", err)
		}
	})

	t.Run("invalid action", func(t *testing.T) {
		r := Rule{Action: Action(99)}
		err := ValidateRule(r)
		if err == nil {
			t.Fatal("expected error for invalid action")
		}
		if !errors.Is(err, ErrInvalidRule) {
			t.Fatalf("expected ErrInvalidRule, got %v", err)
		}
	})

	t.Run("label too long", func(t *testing.T) {
		r := Rule{
			Action: ActionPass,
			Label:  strings.Repeat("x", 64),
		}
		err := ValidateRule(r)
		if err == nil {
			t.Fatal("expected error for long label")
		}
		if !errors.Is(err, ErrInvalidRule) {
			t.Fatalf("expected ErrInvalidRule, got %v", err)
		}
	})

	t.Run("label at max length passes", func(t *testing.T) {
		r := Rule{
			Action: ActionPass,
			Label:  strings.Repeat("a", 63),
		}
		if err := ValidateRule(r); err != nil {
			t.Fatalf("expected no error for 63-char label, got %v", err)
		}
	})

	t.Run("invalid interface chars", func(t *testing.T) {
		r := Rule{Action: ActionPass, Interface: "em.0"}
		err := ValidateRule(r)
		if err == nil {
			t.Fatal("expected error for dot in interface name")
		}
		if !errors.Is(err, ErrInvalidRule) {
			t.Fatalf("expected ErrInvalidRule, got %v", err)
		}
	})

	t.Run("interface too long", func(t *testing.T) {
		r := Rule{Action: ActionPass, Interface: strings.Repeat("a", 16)}
		err := ValidateRule(r)
		if err == nil {
			t.Fatal("expected error for interface name >= 16 chars")
		}
	})

	t.Run("invalid port range from > to", func(t *testing.T) {
		r := Rule{
			Action:          ActionPass,
			DestinationPort: PortMatcher{Operator: PortOpIRG, From: 8080, To: 80},
		}
		err := ValidateRule(r)
		if err == nil {
			t.Fatal("expected error for port range with From > To")
		}
		if !errors.Is(err, ErrInvalidRule) {
			t.Fatalf("expected ErrInvalidRule, got %v", err)
		}
	})

	t.Run("port operator with no port", func(t *testing.T) {
		r := Rule{
			Action:     ActionBlock,
			SourcePort: PortMatcher{Operator: PortOpEq, From: 0, To: 0},
		}
		err := ValidateRule(r)
		if err == nil {
			t.Fatal("expected error for port operator with no port specified")
		}
	})

	t.Run("invalid source table", func(t *testing.T) {
		r := Rule{
			Action: ActionPass,
			Source: Address{Table: "bad table"},
		}
		err := ValidateRule(r)
		if err == nil {
			t.Fatal("expected error for table name with spaces")
		}
	})

	t.Run("valid anchor name", func(t *testing.T) {
		r := Rule{
			Action: ActionPass,
			Anchor: "my/anchor",
		}
		if err := ValidateRule(r); err != nil {
			t.Fatalf("expected no error, got %v", err)
		}
	})

	t.Run("anchor with whitespace", func(t *testing.T) {
		r := Rule{
			Action: ActionPass,
			Anchor: "bad anchor",
		}
		err := ValidateRule(r)
		if err == nil {
			t.Fatal("expected error for anchor with whitespace")
		}
	})
}

func TestValidateTableName(t *testing.T) {
	t.Run("empty name", func(t *testing.T) {
		err := ValidateTableName("")
		if err == nil {
			t.Fatal("expected error for empty table name")
		}
		if !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("expected ErrInvalidArgument, got %v", err)
		}
	})

	t.Run("too long", func(t *testing.T) {
		err := ValidateTableName(strings.Repeat("x", 32))
		if err == nil {
			t.Fatal("expected error for table name >= 32 chars")
		}
		if !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("expected ErrInvalidArgument, got %v", err)
		}
	})

	t.Run("name with spaces", func(t *testing.T) {
		err := ValidateTableName("bad name")
		if err == nil {
			t.Fatal("expected error for table name with spaces")
		}
		if !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("expected ErrInvalidArgument, got %v", err)
		}
	})

	t.Run("name with angle brackets", func(t *testing.T) {
		err := ValidateTableName("<badtable>")
		if err == nil {
			t.Fatal("expected error for table name with angle brackets")
		}
	})

	t.Run("valid name", func(t *testing.T) {
		if err := ValidateTableName("blocked_hosts"); err != nil {
			t.Fatalf("expected no error, got %v", err)
		}
	})

	t.Run("max valid length", func(t *testing.T) {
		name := strings.Repeat("a", 31)
		if err := ValidateTableName(name); err != nil {
			t.Fatalf("expected no error for 31-char name, got %v", err)
		}
	})
}

func TestValidateAddress(t *testing.T) {
	t.Run("valid table ref", func(t *testing.T) {
		addr := Address{Table: "blocked_hosts"}
		if err := validateAddress(addr); err != nil {
			t.Fatalf("expected no error, got %v", err)
		}
	})

	t.Run("invalid table with spaces", func(t *testing.T) {
		addr := Address{Table: "bad table"}
		if err := validateAddress(addr); err == nil {
			t.Fatal("expected error for table name with spaces")
		}
	})

	t.Run("table name too long", func(t *testing.T) {
		addr := Address{Table: strings.Repeat("x", 32)}
		if err := validateAddress(addr); err == nil {
			t.Fatal("expected error for table name >= 32 chars")
		}
	})

	t.Run("valid network", func(t *testing.T) {
		_, cidr, _ := net.ParseCIDR("192.168.0.0/16")
		addr := Address{Network: cidr}
		if err := validateAddress(addr); err != nil {
			t.Fatalf("expected no error, got %v", err)
		}
	})

	t.Run("any address", func(t *testing.T) {
		addr := Address{Any: true}
		if err := validateAddress(addr); err != nil {
			t.Fatalf("expected no error for any address, got %v", err)
		}
	})

	t.Run("valid IPv4", func(t *testing.T) {
		addr := Address{IP: net.ParseIP("10.0.0.1")}
		if err := validateAddress(addr); err != nil {
			t.Fatalf("expected no error, got %v", err)
		}
	})

	t.Run("valid IPv6", func(t *testing.T) {
		addr := Address{IP: net.ParseIP("::1")}
		if err := validateAddress(addr); err != nil {
			t.Fatalf("expected no error, got %v", err)
		}
	})

	t.Run("zero-value address passes", func(t *testing.T) {
		addr := Address{}
		if err := validateAddress(addr); err != nil {
			t.Fatalf("expected no error for zero-value address, got %v", err)
		}
	})
}

func TestValidatePort(t *testing.T) {
	t.Run("range from > to", func(t *testing.T) {
		pm := PortMatcher{Operator: PortOpIRG, From: 9000, To: 80}
		if err := validatePort(pm); err == nil {
			t.Fatal("expected error for port range From > To")
		}
	})

	t.Run("valid eq port", func(t *testing.T) {
		pm := PortMatcher{Operator: PortOpEq, From: 443}
		if err := validatePort(pm); err != nil {
			t.Fatalf("expected no error, got %v", err)
		}
	})

	t.Run("no operator passes", func(t *testing.T) {
		pm := PortMatcher{}
		if err := validatePort(pm); err != nil {
			t.Fatalf("expected no error for PortOpNone, got %v", err)
		}
	})

	t.Run("valid inclusive range", func(t *testing.T) {
		pm := PortMatcher{Operator: PortOpIRG, From: 1024, To: 65535}
		if err := validatePort(pm); err != nil {
			t.Fatalf("expected no error, got %v", err)
		}
	})

	t.Run("exclusive range from > to", func(t *testing.T) {
		pm := PortMatcher{Operator: PortOpXRG, From: 500, To: 100}
		if err := validatePort(pm); err == nil {
			t.Fatal("expected error for XRG range From > To")
		}
	})
}

func TestRuleSetAction(t *testing.T) {
	// DIOCGETRULES/DIOCGETRULE select the ruleset through a rule action
	// (pf_get_ruleset_number): pass->filter, scrub->scrub, nat, binat, rdr.
	want := map[RuleSet]uint8{
		RuleSetScrub:  pfActScrub,
		RuleSetFilter: pfActPass,
		RuleSetNAT:    pfActNAT,
		RuleSetBINAT:  pfActBINAT,
		RuleSetRDR:    pfActRDR,
	}
	for rs, act := range want {
		got, err := ruleSetAction(rs)
		if err != nil || got != act {
			t.Errorf("ruleSetAction(%d) = %d, %v; want %d", rs, got, err, act)
		}
	}
	for _, rs := range []RuleSet{-1, 5, 100} {
		if _, err := ruleSetAction(rs); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("ruleSetAction(%d) err = %v; want ErrInvalidArgument", rs, err)
		}
	}
}

func TestCheckCString(t *testing.T) {
	if err := checkCString("interface", "tap0", 16); err != nil {
		t.Fatalf("short name: %v", err)
	}
	if err := checkCString("interface", strings.Repeat("a", 15), 16); err != nil {
		t.Fatalf("15 chars fit IFNAMSIZ 16 with the NUL: %v", err)
	}
	err := checkCString("interface", strings.Repeat("a", 16), 16)
	if !errors.Is(err, ErrInvalidArgument) || !strings.Contains(err.Error(), "interface") {
		t.Fatalf("16 chars: err = %v; want ErrInvalidArgument naming the field", err)
	}
	if err := checkCString("label", strings.Repeat("l", 64), 64); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("64-char label: err = %v; want ErrInvalidArgument", err)
	}
}

func TestValidateStateFilter(t *testing.T) {
	if err := validateStateFilter(StateFilter{Interface: "tap0", Label: "x"}); err != nil {
		t.Fatalf("valid filter: %v", err)
	}
	for _, f := range []StateFilter{
		{Interface: strings.Repeat("t", 16)},
		{Label: strings.Repeat("l", 64)},
	} {
		if err := validateStateFilter(f); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("validateStateFilter(%+v) = %v; want ErrInvalidArgument", f, err)
		}
	}
}

func TestCheckKillFlags(t *testing.T) {
	nat, match := StateFilter{NAT: true}, StateFilter{KillMatch: true}
	if err := checkKillFlags(nat, true, true); err != nil {
		t.Errorf("NAT supported: %v", err)
	}
	if err := checkKillFlags(StateFilter{}, false, false); err != nil {
		t.Errorf("no flags must pass on any kernel: %v", err)
	}
	// 13.x/14.x have no NAT matching and the fixed-struct ioctls no
	// kill-match: a request they would silently run without the flag
	// (killing the wrong states or none) must be refused instead.
	if err := checkKillFlags(nat, false, true); !errors.Is(err, ErrNotSupported) {
		t.Errorf("NAT unsupported = %v; want ErrNotSupported", err)
	}
	if err := checkKillFlags(match, true, false); !errors.Is(err, ErrNotSupported) {
		t.Errorf("KillMatch unsupported = %v; want ErrNotSupported", err)
	}
	if err := checkKillFlags(match, false, true); err != nil {
		t.Errorf("KillMatch supported: %v", err)
	}
}

func TestValidateAnchorCall(t *testing.T) {
	zero, echo := 0, uint8(8)
	valid := []Rule{
		{AnchorCall: "vnetlab/*"},
		{AnchorCall: "/vnetlab/*"},
		{AnchorCall: "vnetlab"},
		{AnchorCall: "vnetlab/underlay"},
		{AnchorCall: "a-b.c_d/e"},
		{AnchorCall: strings.Repeat("a", 63)},
		// Parent part 958 bytes, the most PF_ANCHOR_MAXPATH (959) allows.
		{AnchorCall: strings.Repeat(strings.Repeat("a", 63)+"/", 14) + strings.Repeat("a", 62) + "/" + strings.Repeat("b", 63)}, // 1022 bytes
		// The match fields pfctl allows on `anchor "x" ...`.
		{AnchorCall: "x/*", Direction: DirectionIn, Quick: true, Interface: "em0",
			AF: AddressFamilyIPv4, Protocol: ProtocolTCP, TCPFlags: FlagsSA(),
			Source:          Address{Network: &net.IPNet{IP: net.IPv4(10, 0, 0, 0), Mask: net.CIDRMask(8, 32)}},
			DestinationPort: PortMatcher{Operator: PortOpEq, From: 443},
			Label:           "hook", Rtable: &zero},
		{AnchorCall: "x", Protocol: ProtocolICMP, ICMPType: &echo},
	}
	for _, r := range valid {
		if err := ValidateRule(r); err != nil {
			t.Errorf("ValidateRule(AnchorCall %q): %v", r.AnchorCall, err)
		}
	}

	invalid := map[string]Rule{
		"block action":                {AnchorCall: "x/*", Action: ActionBlock},
		"match action":                {AnchorCall: "x/*", Action: ActionMatch},
		"block policy":                {AnchorCall: "x/*", BlockPolicy: BlockPolicyReturn},
		"log":                         {AnchorCall: "x/*", Log: true},
		"keep state":                  {AnchorCall: "x/*", KeepState: true},
		"slash only":                  {AnchorCall: "/"},
		"wildcard of main":            {AnchorCall: "/*"},
		"bare wildcard":               {AnchorCall: "*"},
		"wildcard mid path":           {AnchorCall: "x/*/y"},
		"star in name":                {AnchorCall: "x*"},
		"double wildcard":             {AnchorCall: "x/*/*"},
		"double leading /":            {AnchorCall: "//x"},
		"empty component":             {AnchorCall: "x//y"},
		"trailing slash":              {AnchorCall: "x/"},
		"dot":                         {AnchorCall: "./x"},
		"dotdot":                      {AnchorCall: "../x"},
		"reserved":                    {AnchorCall: "_pf"},
		"reserved nested":             {AnchorCall: "x/_y"},
		"reserved absolute":           {AnchorCall: "/_y/*"},
		"space":                       {AnchorCall: "x y"},
		"tab":                         {AnchorCall: "x\ty"},
		"newline":                     {AnchorCall: "x\n"},
		"NUL":                         {AnchorCall: "x\x00y"},
		"component too long":          {AnchorCall: strings.Repeat("a", 64)},
		"path at MAXPATHLEN":          {AnchorCall: "/" + strings.Repeat(strings.Repeat("a", 63)+"/", 15) + strings.Repeat("b", 63)},        // 1024 bytes
		"parent at PF_ANCHOR_MAXPATH": {AnchorCall: "/" + strings.Repeat(strings.Repeat("a", 63)+"/", 14) + strings.Repeat("a", 63) + "/b"}, // parent 959 bytes
		"bad interface still":         {AnchorCall: "x", Interface: "em 0"},
	}
	for name, r := range invalid {
		if err := ValidateRule(r); !errors.Is(err, ErrInvalidRule) {
			t.Errorf("%s: ValidateRule(AnchorCall %q) = %v; want ErrInvalidRule", name, r.AnchorCall, err)
		}
	}
}

// Every path ValidateRule accepts must be one sameAnchorCall (and so
// MainRulesetHasAnchor) can find again in the kernel's spelling.
func TestAnchorCallLookupSpelling(t *testing.T) {
	for _, c := range []struct{ written, kernel string }{
		{"vnetlab/*", "vnetlab/*"},   // relative, main ruleset
		{"/vnetlab/*", "/vnetlab/*"}, // absolute
	} {
		if err := validateAnchorCallPath(c.written); err != nil {
			t.Fatalf("%q: %v", c.written, err)
		}
		for _, q := range []string{"vnetlab/*", "/vnetlab/*"} {
			if !sameAnchorCall(c.kernel, q) {
				t.Errorf("sameAnchorCall(%q, %q) = false", c.kernel, q)
			}
		}
	}
}

func TestValidateDefineTable(t *testing.T) {
	const txAnchor = "vnetfabric/x"
	_, n4, _ := net.ParseCIDR("198.51.100.0/24")
	_, n6, _ := net.ParseCIDR("2001:db8::/64")
	ok := Table{Name: "sg_web"}
	host := []TableAddress{{IP: net.ParseIP("192.0.2.1")}}
	cases := []struct {
		name     string
		hasTable bool
		t        Table
		addrs    []TableAddress
		wantErr  bool
	}{
		{"no table element", false, ok, host, true},
		{"bad name", true, Table{Name: "a b"}, host, true},
		{"other anchor", true, Table{Name: "sg_web", Anchor: "other"}, host, true},
		{"empty anchor", true, ok, host, false},
		{"same anchor", true, Table{Name: "sg_web", Anchor: txAnchor}, host, false},
		{"active flag", true, Table{Name: "sg_web", Flags: TableFlagActive}, host, true},
		{"user flags", true, Table{Name: "sg_web", Flags: TableFlagPersist | TableFlagConst | TableFlagCounters}, host, false},
		{"empty address", true, ok, []TableAddress{{}}, true},
		{"non-canonical mask", true, ok, []TableAddress{{Network: &net.IPNet{IP: net.ParseIP("192.0.2.0").To4(), Mask: net.IPMask{255, 0, 255, 0}}}}, true},
		{"networks", true, ok, []TableAddress{{Network: n4}, {Network: n6}}, false},
		{"no addresses", true, ok, nil, false},
	}
	for _, c := range cases {
		err := validateDefineTable(txAnchor, c.hasTable, c.t, c.addrs)
		if c.wantErr {
			if !errors.Is(err, ErrInvalidArgument) {
				t.Errorf("%s: err = %v, want ErrInvalidArgument", c.name, err)
			}
		} else if err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestValidateReassemble(t *testing.T) {
	for _, r := range []Reassemble{{}, {Enabled: true}, {Enabled: true, NoDF: true}} {
		if err := validateReassemble(r); err != nil {
			t.Errorf("%+v: %v", r, err)
		}
	}
	if err := validateReassemble(Reassemble{NoDF: true}); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("NoDF without Enabled: err = %v, want ErrInvalidArgument", err)
	}
}
