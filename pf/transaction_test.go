//go:build freebsd && cgo

package pf

import "testing"

// RuleSetTable must be the kernel's PF_RULESET_TABLE: DIOCXBEGIN opens a
// table transaction only for that rs_num.
func TestRuleSetTableMatchesKernel(t *testing.T) {
	if RuleSetTable != kernelRuleSetTable() {
		t.Fatalf("RuleSetTable = %d, kernel PF_RULESET_TABLE = %d", RuleSetTable, kernelRuleSetTable())
	}
}
