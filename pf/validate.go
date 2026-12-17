package pf

import (
	"fmt"
	"net"
	"strings"
	"unicode"
)

// ValidateRule checks that a rule has valid fields.
func ValidateRule(r Rule) error {
	if r.Action != ActionPass && r.Action != ActionBlock && r.Action != ActionMatch {
		return fmt.Errorf("%w: invalid action %d", ErrInvalidRule, r.Action)
	}

	if r.Interface != "" {
		if err := validateInterfaceName(r.Interface); err != nil {
			return err
		}
	}

	if err := validateAddress(r.Source); err != nil {
		return fmt.Errorf("%w: source: %v", ErrInvalidRule, err)
	}
	if err := validateAddress(r.Destination); err != nil {
		return fmt.Errorf("%w: destination: %v", ErrInvalidRule, err)
	}

	if err := validatePort(r.SourcePort); err != nil {
		return fmt.Errorf("%w: source port: %v", ErrInvalidRule, err)
	}
	if err := validatePort(r.DestinationPort); err != nil {
		return fmt.Errorf("%w: destination port: %v", ErrInvalidRule, err)
	}

	if err := validateBlockPolicy(r); err != nil {
		return err
	}
	if err := validateRtable(r.Rtable); err != nil {
		return err
	}

	if _, err := effectiveAF(r); err != nil {
		return err
	}
	if err := validateTCPFlags(r); err != nil {
		return err
	}
	if err := validateICMP(r); err != nil {
		return err
	}

	if r.Label != "" && len(r.Label) >= 64 {
		return fmt.Errorf("%w: label too long (max 63 chars)", ErrInvalidRule)
	}

	if r.Anchor != "" {
		if err := validateAnchorName(r.Anchor); err != nil {
			return err
		}
	}

	return validateAnchorCall(r)
}

// validateAnchorCall checks Rule.AnchorCall and the fields an anchor rule
// may carry. pfctl's grammar is `anchor "path" [in|out] [quick] [on if]
// [af] [proto] [from ... to ...] [filter options]`: no action, no log, and
// "cannot specify state handling on anchors".
func validateAnchorCall(r Rule) error {
	if r.AnchorCall == "" {
		return nil
	}
	if err := validateAnchorCallPath(r.AnchorCall); err != nil {
		return err
	}
	if r.Action != ActionPass {
		return fmt.Errorf("%w: an anchor rule has no action of its own (use ActionPass, not %v)", ErrInvalidRule, r.Action)
	}
	if r.Log {
		return fmt.Errorf("%w: an anchor rule cannot log", ErrInvalidRule)
	}
	if r.KeepState {
		return fmt.Errorf("%w: cannot specify state handling on an anchor rule", ErrInvalidRule)
	}
	return nil
}

// validateAnchorCallPath checks an anchor-call path (see Rule.AnchorCall):
// one optional leading "/" (absolute, the spelling sameAnchorCall ignores),
// components of 1-63 bytes without whitespace, control characters, "*" or a
// leading "_", no "." or ".." components, an optional trailing "/*", and
// less than MAXPATHLEN bytes in all.
func validateAnchorCallPath(path string) error {
	if path == "" {
		return fmt.Errorf("%w: empty anchor call", ErrInvalidRule)
	}
	if len(path) >= anchorPathSize {
		return fmt.Errorf("%w: anchor call is too long (max %d bytes)", ErrInvalidRule, anchorPathSize-1)
	}
	if strings.IndexByte(path, 0) >= 0 {
		return fmt.Errorf("%w: anchor call %q contains a NUL byte", ErrInvalidRule, path)
	}
	p := strings.TrimPrefix(path, "/")
	p = strings.TrimSuffix(p, "/*")
	// pf_create_kanchor refuses a child of a parent whose path is not
	// shorter than PF_ANCHOR_MAXPATH (MAXPATHLEN - PF_ANCHOR_NAME_SIZE - 1
	// = 959), so the part before the last component must be shorter.
	if i := strings.LastIndexByte(p, '/'); i >= anchorMaxPath {
		return fmt.Errorf("%w: anchor call %q: parent path is too long (max %d bytes)", ErrInvalidRule, path, anchorMaxPath-1)
	}
	for _, comp := range strings.Split(p, "/") {
		switch {
		case comp == "":
			return fmt.Errorf("%w: anchor call %q has an empty path component", ErrInvalidRule, path)
		case len(comp) >= anchorNameSize:
			return fmt.Errorf("%w: anchor call %q: component %q is too long (max %d bytes)", ErrInvalidRule, path, comp, anchorNameSize-1)
		case comp == "." || comp == "..":
			return fmt.Errorf("%w: anchor call %q: %q components are not supported", ErrInvalidRule, path, comp)
		case comp[0] == '_':
			return fmt.Errorf("%w: anchor call %q: names beginning with '_' are reserved", ErrInvalidRule, path)
		case strings.Contains(comp, "*"):
			return fmt.Errorf("%w: anchor call %q: '*' is only allowed as a trailing \"/*\"", ErrInvalidRule, path)
		}
		for _, c := range comp {
			if c <= ' ' || c == 0x7f || unicode.IsSpace(c) {
				return fmt.Errorf("%w: anchor call %q contains whitespace or a control character", ErrInvalidRule, path)
			}
		}
	}
	return nil
}

func validateInterfaceName(name string) error {
	if len(name) == 0 || len(name) >= 16 {
		return fmt.Errorf("%w: interface name must be 1-15 chars", ErrInvalidRule)
	}
	for _, c := range name {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
			return fmt.Errorf("%w: invalid character in interface name: %c", ErrInvalidRule, c)
		}
	}
	return nil
}

func validateAddress(addr Address) error {
	if addr.Interface != "" || addr.IfaceFlags != 0 {
		return validateDynAddress(addr)
	}
	if addr.Any {
		return nil
	}
	if addr.Table != "" {
		if strings.ContainsAny(addr.Table, " \t\n<>") {
			return fmt.Errorf("invalid table name: %q", addr.Table)
		}
		if len(addr.Table) >= 32 {
			return fmt.Errorf("table name too long (max 31 chars)")
		}
		return nil
	}
	if addr.Network != nil {
		ones, bits := addr.Network.Mask.Size()
		if ones == 0 && bits == 0 {
			return fmt.Errorf("invalid CIDR mask")
		}
		return nil
	}
	if addr.IP != nil {
		if ip4 := addr.IP.To4(); ip4 != nil {
			return nil
		}
		if len(addr.IP) == net.IPv6len {
			return nil
		}
		return fmt.Errorf("invalid IP address")
	}
	return nil
}

func validatePort(pm PortMatcher) error {
	if pm.Operator == PortOpNone {
		return nil
	}
	if pm.From == 0 && pm.To == 0 {
		return fmt.Errorf("port operator set but no port specified")
	}
	if pm.Operator == PortOpIRG || pm.Operator == PortOpXRG || pm.Operator == PortOpRRG {
		if pm.From > pm.To {
			return fmt.Errorf("port range start %d > end %d", pm.From, pm.To)
		}
	}
	return nil
}

func validateAnchorName(name string) error {
	if len(name) >= 1024 {
		return fmt.Errorf("%w: anchor name too long", ErrInvalidRule)
	}
	if strings.ContainsAny(name, " \t\n") {
		return fmt.Errorf("%w: anchor name contains whitespace", ErrInvalidRule)
	}
	return nil
}

// tableUserFlags are the table flags a caller may set (PFR_TFLAG_USRMASK).
const tableUserFlags = TableFlagPersist | TableFlagConst | TableFlagCounters

// validateDefineTable checks Transaction.DefineTable's arguments: the
// transaction must have a RuleSetTable element, t must belong to the
// transaction's anchor (empty means that anchor), carry only user flags,
// and every address must be a host or a network with a canonical mask.
func validateDefineTable(txAnchor string, hasTable bool, t Table, addrs []TableAddress) error {
	if !hasTable {
		return fmt.Errorf("%w: transaction has no RuleSetTable element", ErrInvalidArgument)
	}
	if err := ValidateTableName(t.Name); err != nil {
		return err
	}
	if t.Anchor != "" && t.Anchor != txAnchor {
		return fmt.Errorf("%w: table anchor %q is not the transaction's anchor %q", ErrInvalidArgument, t.Anchor, txAnchor)
	}
	if t.Flags&^tableUserFlags != 0 {
		return fmt.Errorf("%w: table flags %#x: only persist, const and counters may be set", ErrInvalidArgument, uint32(t.Flags))
	}
	for i, a := range addrs {
		if err := validateTableAddress(a); err != nil {
			return fmt.Errorf("address %d: %w", i, err)
		}
	}
	return nil
}

// validateTableAddress checks that a is a host address or a network with
// a canonical mask of its own family.
func validateTableAddress(a TableAddress) error {
	if a.Network != nil {
		_, bits := a.Network.Mask.Size()
		ip4 := a.Network.IP.To4()
		switch {
		case bits == 0:
			return fmt.Errorf("%w: network %v has a non-canonical mask", ErrInvalidArgument, a.Network)
		case ip4 != nil && bits != 32:
			return fmt.Errorf("%w: IPv4 network %v has a %d-bit mask", ErrInvalidArgument, a.Network, bits)
		case ip4 == nil && (a.Network.IP.To16() == nil || bits != 128):
			return fmt.Errorf("%w: network %v is not IPv4 or IPv6", ErrInvalidArgument, a.Network)
		}
		return nil
	}
	if a.IP == nil || a.IP.To16() == nil {
		return fmt.Errorf("%w: table address has neither IP nor Network", ErrInvalidArgument)
	}
	return nil
}

// validateReassemble refuses NoDF without Enabled, which the kernel would
// silently store as "reassembly off".
func validateReassemble(r Reassemble) error {
	if r.NoDF && !r.Enabled {
		return fmt.Errorf("%w: reassemble NoDF requires Enabled", ErrInvalidArgument)
	}
	return nil
}

func validateSyncookies(s Syncookies) error {
	if s.Mode < 0 || s.Mode >= syncookiesModeMax {
		return fmt.Errorf("%w: unknown syncookies mode %d", ErrInvalidArgument, int(s.Mode))
	}
	if s.LowWater >= s.HighWater {
		return fmt.Errorf("%w: syncookies low water %d not below high water %d", ErrInvalidArgument, s.LowWater, s.HighWater)
	}
	return nil
}

func validateLimit(l Limit) error {
	if l < 0 || l >= limitMax {
		return fmt.Errorf("%w: unknown limit %d", ErrInvalidArgument, int(l))
	}
	return nil
}

// ValidateTableName checks a table name.
func ValidateTableName(name string) error {
	if name == "" {
		return fmt.Errorf("%w: empty table name", ErrInvalidArgument)
	}
	if len(name) >= 32 {
		return fmt.Errorf("%w: table name too long (max 31 chars)", ErrInvalidArgument)
	}
	if strings.ContainsAny(name, " \t\n<>") {
		return fmt.Errorf("%w: invalid character in table name", ErrInvalidArgument)
	}
	return nil
}

// Rule actions from <netpfil/pf/pf.h> used to select a ruleset in
// DIOCGETRULES/DIOCGETRULE (the kernel's pf_get_ruleset_number). They have
// not changed since PF was imported; convert.go checks them against the
// header at compile time.
const (
	pfActPass  = 0 // PF_PASS  -> PF_RULESET_FILTER
	pfActScrub = 2 // PF_SCRUB -> PF_RULESET_SCRUB
	pfActNAT   = 4 // PF_NAT   -> PF_RULESET_NAT
	pfActBINAT = 6 // PF_BINAT -> PF_RULESET_BINAT
	pfActRDR   = 8 // PF_RDR   -> PF_RULESET_RDR
)

// ruleSetAction returns the rule action that selects rs in DIOCGETRULES.
// An unknown RuleSet is rejected here, so an EINVAL from the kernel can
// only mean a missing anchor.
func ruleSetAction(rs RuleSet) (uint8, error) {
	switch rs {
	case RuleSetScrub:
		return pfActScrub, nil
	case RuleSetFilter:
		return pfActPass, nil
	case RuleSetNAT:
		return pfActNAT, nil
	case RuleSetBINAT:
		return pfActBINAT, nil
	case RuleSetRDR:
		return pfActRDR, nil
	}
	return 0, fmt.Errorf("%w: unknown rule set %d", ErrInvalidArgument, rs)
}

// Sizes of the C char arrays strings are copied into (including the NUL),
// from <net/if.h> and <netpfil/pf/pf.h>; convert.go checks them against
// the headers at compile time.
const (
	ifNameSize     = 16   // IFNAMSIZ
	ruleLabelSize  = 64   // PF_RULE_LABEL_SIZE
	tableNameSize  = 32   // PF_TABLE_NAME_SIZE
	anchorPathSize = 1024 // MAXPATHLEN
	anchorNameSize = 64   // PF_ANCHOR_NAME_SIZE
	anchorMaxPath  = 959  // PF_ANCHOR_MAXPATH (15.x name): MAXPATHLEN - PF_ANCHOR_NAME_SIZE - 1
)

// checkCString reports whether s fits a C char[size] including its NUL.
// Strings are never truncated: a cut interface name, label or anchor would
// make the kernel act on a different object than the caller named.
func checkCString(field, s string, size int) error {
	if len(s) >= size {
		return fmt.Errorf("%w: %s %q is too long (max %d bytes)", ErrInvalidArgument, field, s, size-1)
	}
	return nil
}

// validateStateFilter checks the string fields of a StateFilter.
func validateStateFilter(f StateFilter) error {
	if err := checkCString("interface", f.Interface, ifNameSize); err != nil {
		return err
	}
	return checkCString("label", f.Label, ruleLabelSize)
}

// checkKillFlags refuses the StateFilter flags the kernel path in use
// cannot honor, instead of silently ignoring them. NAT needs FreeBSD 15
// (13.x/14.x have no psk_nat and their nvlist parser ignores "nat"); the
// fixed-struct DIOCKILLSTATES/DIOCCLRSTATES carry no kill-match flag, so
// KillMatch needs the nvlist ioctls.
func checkKillFlags(f StateFilter, natOK, killMatchOK bool) error {
	if f.NAT && !natOK {
		return fmt.Errorf("%w: matching the NAT key when killing states needs FreeBSD 15", ErrNotSupported)
	}
	if f.KillMatch && !killMatchOK {
		return fmt.Errorf("%w: kill-match needs the nvlist state ioctls (FreeBSD 15, or a build with GOPF_FORCE_NV)", ErrNotSupported)
	}
	return nil
}
