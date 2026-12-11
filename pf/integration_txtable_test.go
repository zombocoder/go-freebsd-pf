//go:build freebsd && cgo && integration

package pf

import (
	"errors"
	"net"
	"sort"
	"testing"
)

const (
	txAnchor = testAnchor + "/tx"
	txTable  = "test_gofreebsdpf_tx"
	txTable2 = "test_gofreebsdpf_tx2"
	// Never referenced by a rule: the kernel frees replaced rules (and so
	// drops their table references) some time after a commit, so a table
	// another test referenced can stay "referenced" for a while.
	txTableFree  = "test_gofreebsdpf_tx3"
	txTableFree2 = "test_gofreebsdpf_tx4"
)

func txCleanup(t *testing.T, c *Client) {
	t.Helper()
	_ = c.ClearRules(txAnchor, RuleSetFilter)
	for _, n := range []string{txTable, txTable2, txTableFree, txTableFree2} {
		_ = c.DeleteTable(Table{Name: n, Anchor: txAnchor})
	}
}

func hostAddr(s string) TableAddress { return TableAddress{IP: net.ParseIP(s)} }

func netAddr(s string) TableAddress {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	return TableAddress{Network: n}
}

func blockFromTable(name string) Rule {
	return Rule{Action: ActionBlock, Direction: DirectionIn, Quick: true,
		Source: Address{Table: name}, Destination: Address{Any: true}}
}

// commitTables begins a transaction with rulesets in the given order,
// defines tables, adds one block rule per table and commits.
func commitTables(t *testing.T, c *Client, order []RuleSet, tables map[string][]TableAddress, ruleTables ...string) {
	t.Helper()
	tx, err := c.Begin(txAnchor, order...)
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	names := make([]string, 0, len(tables))
	for n := range tables {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if err := tx.DefineTable(Table{Name: n}, tables[n]); err != nil {
			_ = tx.Rollback()
			t.Fatalf("DefineTable(%s): %v", n, err)
		}
	}
	for _, n := range ruleTables {
		if err := tx.AddRule(blockFromTable(n)); err != nil {
			_ = tx.Rollback()
			t.Fatalf("AddRule(<%s>): %v", n, err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
}

func tableAddrs(t *testing.T, c *Client, name string) []string {
	t.Helper()
	as, err := c.ListTableAddresses(Table{Name: name, Anchor: txAnchor})
	if err != nil {
		t.Fatalf("ListTableAddresses(%s): %v", name, err)
	}
	out := make([]string, 0, len(as))
	for _, a := range as {
		if a.Network != nil {
			out = append(out, a.Network.String())
		} else {
			out = append(out, a.IP.String())
		}
	}
	sort.Strings(out)
	return out
}

func wantAddrs(t *testing.T, c *Client, name string, want ...string) {
	t.Helper()
	got := tableAddrs(t, c, name)
	sort.Strings(want)
	if len(got) != len(want) {
		t.Fatalf("table %s = %v, want %v", name, got, want)
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("table %s = %v, want %v", name, got, want)
		}
	}
}

func wantActive(t *testing.T, c *Client, name string) {
	t.Helper()
	ts, err := c.ListTables(txAnchor)
	if err != nil {
		t.Fatalf("ListTables: %v", err)
	}
	for _, tb := range ts {
		if tb.Name == name {
			if tb.Flags&TableFlagActive == 0 {
				t.Fatalf("table %s flags %#x: not active", name, uint32(tb.Flags))
			}
			return
		}
	}
	t.Fatalf("table %s not in anchor %s: %+v", name, txAnchor, ts)
}

func wantTableRule(t *testing.T, c *Client, name string) {
	t.Helper()
	rs, err := c.ListRules(RuleQuery{Anchor: txAnchor, RuleSet: RuleSetFilter})
	if err != nil {
		t.Fatalf("ListRules: %v", err)
	}
	for _, r := range rs {
		if r.Source.Table == name {
			return
		}
	}
	t.Fatalf("no rule from <%s> in %s: %+v", name, txAnchor, rs)
}

func testDefineTableWithRules(t *testing.T, order []RuleSet) {
	c := openClient(t)
	defer c.Close()
	txCleanup(t, c)
	defer txCleanup(t, c)

	commitTables(t, c, order, map[string][]TableAddress{
		txTable: {hostAddr("192.0.2.1"), netAddr("198.51.100.0/24")},
	}, txTable)
	wantActive(t, c, txTable)
	wantAddrs(t, c, txTable, "192.0.2.1", "198.51.100.0/24")
	wantTableRule(t, c, txTable)
}

func TestTxDefineTableWithRules(t *testing.T) {
	testDefineTableWithRules(t, []RuleSet{RuleSetFilter, RuleSetTable})
}

// The table element first: AddRule must still use the filter element's
// ticket.
func TestTxTableFirstThenFilter(t *testing.T) {
	testDefineTableWithRules(t, []RuleSet{RuleSetTable, RuleSetFilter})
}

var filterAndTable = []RuleSet{RuleSetFilter, RuleSetTable}

func TestTxDefineReplacesAddresses(t *testing.T) {
	c := openClient(t)
	defer c.Close()
	txCleanup(t, c)
	defer txCleanup(t, c)

	commitTables(t, c, filterAndTable, map[string][]TableAddress{txTable: {hostAddr("192.0.2.1")}}, txTable)
	commitTables(t, c, filterAndTable, map[string][]TableAddress{txTable: {hostAddr("203.0.113.5")}}, txTable)
	wantAddrs(t, c, txTable, "203.0.113.5")
}

func TestTxDefineEmptyTable(t *testing.T) {
	c := openClient(t)
	defer c.Close()
	txCleanup(t, c)
	defer txCleanup(t, c)

	commitTables(t, c, filterAndTable, map[string][]TableAddress{txTable: {hostAddr("192.0.2.1")}}, txTable)
	commitTables(t, c, filterAndTable, map[string][]TableAddress{txTable: nil}, txTable)
	wantActive(t, c, txTable)
	wantAddrs(t, c, txTable)
}

func TestTxUndefinedTableUntouched(t *testing.T) {
	c := openClient(t)
	defer c.Close()
	txCleanup(t, c)
	defer txCleanup(t, c)

	commitTables(t, c, filterAndTable, map[string][]TableAddress{
		txTable:  {hostAddr("192.0.2.1")},
		txTable2: {hostAddr("192.0.2.2")},
	}, txTable, txTable2)
	commitTables(t, c, filterAndTable, map[string][]TableAddress{txTable: {hostAddr("203.0.113.5")}}, txTable, txTable2)
	wantAddrs(t, c, txTable, "203.0.113.5")
	wantActive(t, c, txTable2)
	wantAddrs(t, c, txTable2, "192.0.2.2")
}

func TestTxRollbackKeepsOldTable(t *testing.T) {
	c := openClient(t)
	defer c.Close()
	txCleanup(t, c)
	defer txCleanup(t, c)

	commitTables(t, c, filterAndTable, map[string][]TableAddress{txTable: {hostAddr("192.0.2.1")}}, txTable)
	tx, err := c.Begin(txAnchor, filterAndTable...)
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	if err := tx.DefineTable(Table{Name: txTable}, []TableAddress{hostAddr("203.0.113.5")}); err != nil {
		t.Fatalf("DefineTable: %v", err)
	}
	if err := tx.DefineTable(Table{Name: txTable2}, []TableAddress{hostAddr("203.0.113.6")}); err != nil {
		t.Fatalf("DefineTable: %v", err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	wantAddrs(t, c, txTable, "192.0.2.1")
	ts, err := c.ListTables(txAnchor)
	if err != nil {
		t.Fatalf("ListTables: %v", err)
	}
	for _, tb := range ts {
		if tb.Name == txTable2 && tb.Flags&TableFlagActive != 0 {
			t.Fatalf("rolled-back table %s is active: %+v", txTable2, tb)
		}
	}
}

func TestTxDefineWithoutTableElement(t *testing.T) {
	c := openClient(t)
	defer c.Close()
	txCleanup(t, c)
	defer txCleanup(t, c)

	tx, err := c.Begin(txAnchor)
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	err = tx.DefineTable(Table{Name: txTable}, []TableAddress{hostAddr("192.0.2.1")})
	if !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("DefineTable without RuleSetTable: err = %v, want ErrInvalidArgument", err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatalf("Rollback: %v", err)
	}
}

// A table no rule references survives Commit only with TableFlagPersist:
// DefineTable's flags replace the table's user flags, and the kernel drops
// an unreferenced table that is not persistent.
func TestTxUnreferencedTableNeedsPersist(t *testing.T) {
	c := openClient(t)
	defer c.Close()
	txCleanup(t, c)
	defer txCleanup(t, c)

	tx, err := c.Begin(txAnchor, filterAndTable...)
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	if err := tx.DefineTable(Table{Name: txTableFree}, []TableAddress{hostAddr("192.0.2.1")}); err != nil {
		t.Fatalf("DefineTable: %v", err)
	}
	if err := tx.DefineTable(Table{Name: txTableFree2, Flags: TableFlagPersist}, []TableAddress{hostAddr("192.0.2.2")}); err != nil {
		t.Fatalf("DefineTable: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	ts, err := c.ListTables(txAnchor)
	if err != nil {
		t.Fatalf("ListTables: %v", err)
	}
	active := map[string]bool{}
	for _, tb := range ts {
		active[tb.Name] = tb.Flags&TableFlagActive != 0
	}
	if active[txTableFree] {
		t.Errorf("unreferenced table %s without persist is still active: %+v", txTableFree, ts)
	}
	if !active[txTableFree2] {
		t.Errorf("persistent table %s is not active: %+v", txTableFree2, ts)
	}
	wantAddrs(t, c, txTableFree2, "192.0.2.2")
}
