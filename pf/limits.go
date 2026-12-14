//go:build freebsd && cgo

package pf

// Limit reads one of PF's memory limits in the calling thread's VNET
// (DIOCGETLIMIT), as pfctl -s memory shows it.
func (c *Client) Limit(l Limit) (uint32, error) {
	if err := validateLimit(l); err != nil {
		return 0, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.checkClosed(); err != nil {
		return 0, err
	}
	return ioctlGetLimit(c.fd, l)
}

// SetLimit sets one of PF's memory limits in the calling thread's VNET
// (DIOCSETLIMIT), like "set limit". Unlike loading "set limit" with
// pfctl -O, it leaves every other option alone: the other limits, the
// timeouts and the skip flag on interfaces.
func (c *Client) SetLimit(l Limit, n uint32) error {
	if err := validateLimit(l); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.checkClosed(); err != nil {
		return err
	}
	return ioctlSetLimit(c.fd, l, n)
}
