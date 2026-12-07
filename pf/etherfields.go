package pf

import (
	"bytes"
	"net"
	"time"
)

// Kernel values of the Ethernet rule fields decoded from DIOCGETETHRULE,
// from <netpfil/pf/pf.h>; cgo_freebsd.go checks them against the header
// at compile time.
const (
	pfEthPass  = 0    // PF_PASS
	pfEthDrop  = 1    // PF_DROP
	pfEthMatch = 12   // PF_MATCH
	pfEthInOut = 0    // PF_INOUT
	pfEthIn    = 1    // PF_IN
	pfEthOut   = 2    // PF_OUT
	pfDNIsPipe = 0x40 // PFRULE_DN_IS_PIPE
	pfDNQueue  = 0x80 // PFRULE_DN_IS_QUEUE
)

// etherActionFromKernel maps an Ethernet rule action. The kernel only
// accepts pass, drop and match (pf_nveth_rule_to_keth_rule); anything else
// is ActionUnknown, so a future action is never shown as pass.
func etherActionFromKernel(a uint64) Action {
	switch a {
	case pfEthPass:
		return ActionPass
	case pfEthDrop:
		return ActionBlock
	case pfEthMatch:
		return ActionMatch
	default:
		return ActionUnknown
	}
}

func etherDirectionFromKernel(d uint8) Direction {
	switch d {
	case pfEthIn:
		return DirectionIn
	case pfEthOut:
		return DirectionOut
	default:
		return DirectionAny
	}
}

// etherAddrFromKernel converts a pf_keth_rule_addr. As the kernel's
// isset, an all-zero address means "not set", whatever the mask.
func etherAddrFromKernel(addr, mask []byte, neg bool) EtherAddress {
	a := EtherAddress{Negate: neg}
	if len(addr) != 6 || bytes.Equal(addr, make([]byte, 6)) {
		return a
	}
	a.MAC = append(net.HardwareAddr(nil), addr...)
	a.Mask = append(net.HardwareAddr(nil), mask...)
	if len(a.Mask) != 6 {
		a.Mask = net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	}
	return a
}

// etherLabels drops the empty entries of the kernel's fixed label array;
// labels are filled from the first, so the first empty one ends the list.
func etherLabels(raw []string) []string {
	var out []string
	for _, l := range raw {
		if l == "" {
			break
		}
		out = append(out, l)
	}
	return out
}

// etherDummynet splits the kernel's dnpipe/dnflags.
func etherDummynet(pipe uint16, flags uint32) (uint16, bool) {
	if pipe == 0 {
		return 0, false
	}
	return pipe, flags&pfDNQueue != 0
}

// etherTimestamp converts the kernel's last-match time (time_second, 0 =
// never) to a time.Time.
func etherTimestamp(ts uint64) time.Time {
	if ts == 0 {
		return time.Time{}
	}
	return time.Unix(int64(ts), 0)
}

// etherAnchorPath joins the parent path DIOCGETETHRULESET reports with a
// child anchor's name.
func etherAnchorPath(parent, name string) string {
	if parent == "" {
		return name
	}
	return parent + "/" + name
}
