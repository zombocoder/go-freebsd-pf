//go:build freebsd && cgo

package pf

// ListInterfaces lists PF's interfaces and interface groups in the calling
// thread's VNET, in the kernel's order, with their "set skip" flag
// (DIOCIGETIFACES). Read-only: skip flags are set with pfctl.
func (c *Client) ListInterfaces() ([]Interface, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.checkClosed(); err != nil {
		return nil, err
	}
	return ioctlGetIfaces(c.fd)
}
