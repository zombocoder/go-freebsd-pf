//go:build freebsd && cgo

package pf

// PF_REASS_* from <netpfil/pf/pf.h>; cgo_freebsd.go checks them against
// the header at compile time.
const (
	pfReassEnabled = 0x01
	pfReassNoDF    = 0x02
)

// SetReassemble sets "set reassemble" in the calling thread's VNET
// (DIOCSETREASS). With no scrub rule in the main ruleset, IPv4 fragments
// are reassembled before rule evaluation exactly when r.Enabled is set.
// NoDF without Enabled is refused with ErrInvalidArgument. On a kernel
// without the ioctl (before 14.0) it returns ErrNotSupported.
func (c *Client) SetReassemble(r Reassemble) error {
	if err := validateReassemble(r); err != nil {
		return err
	}
	var v uint32
	if r.Enabled {
		v |= pfReassEnabled
	}
	if r.NoDF {
		v |= pfReassNoDF
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.checkClosed(); err != nil {
		return err
	}
	return ioctlSetReass(c.fd, v)
}

// Reassemble reads "set reassemble" from the status nvlist
// (DIOCGETSTATUSNV "reass"), on every release, because the fixed
// struct pf_status has no such field. ErrNotSupported where the kernel
// does not report it (before 14.0).
func (c *Client) Reassemble() (Reassemble, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.checkClosed(); err != nil {
		return Reassemble{}, err
	}
	v, err := ioctlGetReass(c.fd)
	if err != nil {
		return Reassemble{}, err
	}
	return Reassemble{Enabled: v&pfReassEnabled != 0, NoDF: v&pfReassNoDF != 0}, nil
}
