//go:build freebsd && cgo

package pf

import (
	"fmt"
	"os"
	"sync"
)

const defaultDevice = "/dev/pf"

// Options configures the PF client.
type Options struct {
	Device string // default: /dev/pf
}

// Client provides access to the FreeBSD PF firewall via /dev/pf.
// A Client must not be used concurrently from multiple goroutines
// without external synchronization.
type Client struct {
	mu     sync.Mutex
	fd     int
	file   *os.File
	closed bool
}

// Open opens the PF device with the given options.
func Open(opts Options) (*Client, error) {
	device := opts.Device
	if device == "" {
		device = defaultDevice
	}

	f, err := os.OpenFile(device, os.O_RDWR, 0)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("%w: %v", ErrDeviceNotFound, err)
		}
		if os.IsPermission(err) {
			return nil, fmt.Errorf("%w: %v", ErrPermissionDenied, err)
		}
		return nil, fmt.Errorf("pf: open %s: %w", device, err)
	}

	return &Client{
		fd:   int(f.Fd()),
		file: f,
	}, nil
}

// NewClient returns a Client over f, an already open /dev/pf descriptor,
// for a process that cannot open the device itself: one attached to a
// jail with no devfs, say, that was handed the descriptor at spawn. pf
// ioctls act in the VNET of the thread that makes them, not of the
// process that opened the device, so such a Client acts on the PF of the
// caller's own VNET.
//
// f must be open for reading and writing. NewClient checks that it
// answers a read-only status ioctl; nil, or a descriptor that is not
// /dev/pf, is refused (nil with ErrInvalidArgument) and f is left open
// for the caller. On success the Client owns f: Close closes it.
func NewClient(f *os.File) (*Client, error) {
	if f == nil {
		return nil, fmt.Errorf("%w: nil file", ErrInvalidArgument)
	}
	fd := int(f.Fd())
	if _, err := ioctlGetStatus(fd); err != nil {
		return nil, fmt.Errorf("pf: %s is not a usable /dev/pf descriptor: %w", f.Name(), err)
	}
	return &Client{fd: fd, file: f}, nil
}

// OpenDefault opens /dev/pf with default options.
func OpenDefault() (*Client, error) {
	return Open(Options{})
}

// Close closes the PF device.
func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.closed {
		return nil
	}
	c.closed = true
	return c.file.Close()
}

// FD returns the underlying file descriptor.
func (c *Client) FD() uintptr {
	return uintptr(c.fd)
}

func (c *Client) checkClosed() error {
	if c.closed {
		return fmt.Errorf("pf: client is closed")
	}
	return nil
}
