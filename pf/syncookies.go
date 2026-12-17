//go:build freebsd && cgo

package pf

// Syncookies reads "set syncookies" in the calling thread's VNET
// (DIOCGETSYNCOOKIES): the mode, both watermarks and the current count of
// half-open states. On a kernel without the ioctl (before 13.0) it
// returns ErrNotSupported.
func (c *Client) Syncookies() (Syncookies, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.checkClosed(); err != nil {
		return Syncookies{}, err
	}
	return ioctlGetSyncookies(c.fd)
}

// SetSyncookies sets "set syncookies" in the calling thread's VNET
// (DIOCSETSYNCOOKIES): the mode and both watermarks, as numbers of
// half-open states; HalfOpenStates is ignored. It leaves every other
// option alone. An unknown mode, or a LowWater not below HighWater (which
// the kernel refuses in every mode), is refused with ErrInvalidArgument
// before any ioctl. On a kernel without the ioctl (before 13.0) it
// returns ErrNotSupported.
func (c *Client) SetSyncookies(s Syncookies) error {
	if err := validateSyncookies(s); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.checkClosed(); err != nil {
		return err
	}
	return ioctlSetSyncookies(c.fd, s)
}
