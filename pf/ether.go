//go:build freebsd && cgo

package pf

import (
	"fmt"
	"strings"
	"syscall"
)

// ListEtherRules returns the Ethernet (layer 2) rules of an anchor, pfctl's
// `pfctl -a anchor -s ether`; anchor "" is the main Ethernet ruleset. The
// Ethernet rulesets and anchors are separate from the filter ones: an
// anchor that only has filter rules has no Ethernet rules. An anchor that
// does not exist has no rules (nil, nil), as for ListRules.
//
// It uses the nvlist ioctls DIOCGETETHRULES and DIOCGETETHRULE on every
// release; a kernel or build without them returns an error matching
// ErrNotSupported.
//
// The listing is not atomic. If the ruleset is replaced while it is being
// read, the kernel answers EBUSY (stale ticket); if the anchor is removed
// meanwhile, ENOENT, which, like every ENOENT from this package, carries
// the sentinel ErrAlreadyDisabled (check the *OpError's Errno instead).
// On any error after the first ioctl, the rules read so far are returned
// with the error: the slice is then incomplete and must not be taken as
// the ruleset. Both cases are transient; retry.
func (c *Client) ListEtherRules(anchor string) ([]EtherRule, error) {
	if err := checkEtherAnchor(anchor); err != nil {
		return nil, err
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.checkClosed(); err != nil {
		return nil, err
	}

	ticket, count, err := ioctlGetEthRules(c.fd, anchor)
	if err != nil {
		// pf_find_keth_ruleset found no such anchor; an anchor goes away
		// when its last rule and reference do.
		if strings.Trim(anchor, "/") != "" && isErrno(err, syscall.ENOENT) {
			return nil, nil
		}
		return nil, err
	}

	rules := make([]EtherRule, 0, count)
	for i := uint32(0); i < count; i++ {
		r, err := ioctlGetEthRule(c.fd, anchor, ticket, i)
		if err != nil {
			return rules, err
		}
		r.Anchor = anchor
		rules = append(rules, r)
	}
	return rules, nil
}

// ListEtherAnchors returns the paths of the child anchors of an Ethernet
// anchor ("" = the top-level Ethernet anchors): the Ethernet counterpart of
// ListAnchors (pfctl shows Ethernet anchors only within `pfctl -s ether`,
// not with `-s Anchors`). Unlike ListAnchors it returns full paths and
// treats a missing anchor as empty. The paths are full
// paths ("parent/child", no leading "/"), usable with ListEtherRules and
// ListEtherAnchors again to walk the tree. Inline anchors have names
// starting with "_". An anchor that does not exist has no children
// (nil, nil).
//
// It uses DIOCGETETHRULESETS and DIOCGETETHRULESET (nvlist); a kernel or
// build without them returns an error matching ErrNotSupported. The
// Ethernet anchor tree is separate from the one ListAnchors walks.
//
// The listing is not atomic: if the anchor tree changes while it is read,
// the kernel answers EBUSY (no child with that number) or ENOENT (anchor
// removed; sentinel ErrAlreadyDisabled, as everywhere in this package),
// and the paths read so far are returned with the error. Such a slice is
// incomplete; retry.
func (c *Client) ListEtherAnchors(anchor string) ([]string, error) {
	if err := checkEtherAnchor(anchor); err != nil {
		return nil, err
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.checkClosed(); err != nil {
		return nil, err
	}

	count, err := ioctlGetEthRulesets(c.fd, anchor)
	if err != nil {
		if strings.Trim(anchor, "/") != "" && isErrno(err, syscall.ENOENT) {
			return nil, nil
		}
		return nil, err
	}

	paths := make([]string, 0, count)
	for i := uint32(0); i < count; i++ {
		name, parent, err := ioctlGetEthRuleset(c.fd, anchor, i)
		if err != nil {
			return paths, err
		}
		paths = append(paths, etherAnchorPath(parent, name))
	}
	return paths, nil
}

// checkEtherAnchor rejects anchor paths the kernel cannot take: too long
// for MAXPATHLEN or with a NUL byte (which would cut the C string short
// and select another anchor).
func checkEtherAnchor(anchor string) error {
	if strings.IndexByte(anchor, 0) >= 0 {
		return fmt.Errorf("%w: anchor %q contains a NUL byte", ErrInvalidArgument, anchor)
	}
	return checkCString("anchor", anchor, anchorPathSize)
}
