//go:build !freebsd || !cgo

package pf

import (
	"net"
	"os"
)

// Options configures the PF client.
type Options struct {
	Device string
}

// Client provides access to the FreeBSD PF firewall.
type Client struct{}

// NewClient is unsupported on this platform.
func NewClient(_ *os.File) (*Client, error) {
	return nil, ErrUnsupportedPlatform
}

func Open(_ Options) (*Client, error)      { return nil, ErrUnsupportedPlatform }
func OpenDefault() (*Client, error)        { return nil, ErrUnsupportedPlatform }
func (c *Client) Close() error             { return ErrUnsupportedPlatform }
func (c *Client) FD() uintptr              { return 0 }
func (c *Client) Enable() error            { return ErrUnsupportedPlatform }
func (c *Client) Disable() error           { return ErrUnsupportedPlatform }
func (c *Client) IsEnabled() (bool, error) { return false, ErrUnsupportedPlatform }
func (c *Client) Status() (*Status, error) { return nil, ErrUnsupportedPlatform }
func (c *Client) ClearStatus() error       { return ErrUnsupportedPlatform }

func (c *Client) ListInterfaces() ([]Interface, error) { return nil, ErrUnsupportedPlatform }
func (c *Client) SetReassemble(_ Reassemble) error     { return ErrUnsupportedPlatform }
func (c *Client) Reassemble() (Reassemble, error)      { return Reassemble{}, ErrUnsupportedPlatform }
func (c *Client) Limit(_ Limit) (uint32, error)        { return 0, ErrUnsupportedPlatform }
func (c *Client) SetLimit(_ Limit, _ uint32) error     { return ErrUnsupportedPlatform }
func (c *Client) Syncookies() (Syncookies, error)      { return Syncookies{}, ErrUnsupportedPlatform }
func (c *Client) SetSyncookies(_ Syncookies) error     { return ErrUnsupportedPlatform }

func (c *Client) ListRules(_ RuleQuery) ([]Rule, error) { return nil, ErrUnsupportedPlatform }

func (c *Client) MainRulesetHasAnchor(_ string) (bool, error) { return false, ErrUnsupportedPlatform }

func (c *Client) ListEtherRules(_ string) ([]EtherRule, error) { return nil, ErrUnsupportedPlatform }
func (c *Client) ListEtherAnchors(_ string) ([]string, error)  { return nil, ErrUnsupportedPlatform }

// Deprecated: see the FreeBSD implementation; use Begin/Transaction.AddRule.
func (c *Client) AddRule(_ Rule) error                  { return ErrUnsupportedPlatform }
func (c *Client) ReplaceRules(_ string, _ []Rule) error { return ErrUnsupportedPlatform }
func (c *Client) ClearRules(_ string, _ RuleSet) error  { return ErrUnsupportedPlatform }

func (c *Client) Begin(_ string, _ ...RuleSet) (*Transaction, error) {
	return nil, ErrUnsupportedPlatform
}

func (c *Client) CreateTable(_ Table) error                            { return ErrUnsupportedPlatform }
func (c *Client) DeleteTable(_ Table) error                            { return ErrUnsupportedPlatform }
func (c *Client) ListTables(_ string) ([]Table, error)                 { return nil, ErrUnsupportedPlatform }
func (c *Client) AddTableAddresses(_ Table, _ []TableAddress) error    { return ErrUnsupportedPlatform }
func (c *Client) DeleteTableAddresses(_ Table, _ []TableAddress) error { return ErrUnsupportedPlatform }
func (c *Client) ReplaceTableAddresses(_ Table, _ []TableAddress) error {
	return ErrUnsupportedPlatform
}
func (c *Client) ListTableAddresses(_ Table) ([]TableAddress, error) {
	return nil, ErrUnsupportedPlatform
}
func (c *Client) TestTableAddress(_ Table, _ net.IP) (bool, error) {
	return false, ErrUnsupportedPlatform
}
func (c *Client) FlushTable(_ Table) error { return ErrUnsupportedPlatform }

func (c *Client) ListStates(_ StateFilter) ([]State, error) { return nil, ErrUnsupportedPlatform }
func (c *Client) ClearStates(_ StateFilter) (int, error)    { return 0, ErrUnsupportedPlatform }
func (c *Client) KillStates(_ StateFilter) (int, error)     { return 0, ErrUnsupportedPlatform }

// Transaction is a PF ruleset transaction.
type Transaction struct{}

func (tx *Transaction) AddRule(_ Rule) error { return ErrUnsupportedPlatform }
func (tx *Transaction) DefineTable(_ Table, _ []TableAddress) error {
	return ErrUnsupportedPlatform
}
func (tx *Transaction) Commit() error   { return ErrUnsupportedPlatform }
func (tx *Transaction) Rollback() error { return ErrUnsupportedPlatform }
