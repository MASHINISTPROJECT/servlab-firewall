package xdp

import (
	"testing"
	"unsafe"
)

func TestSourceKeyHasContiguousLPMData(t *testing.T) {
	var k sourceKey
	if unsafe.Offsetof(k.Group) != 4 || unsafe.Offsetof(k.Addr) != 5 || unsafe.Sizeof(k) != 12 {
		t.Fatalf("unexpected source_key layout: group=%d addr=%d size=%d", unsafe.Offsetof(k.Group), unsafe.Offsetof(k.Addr), unsafe.Sizeof(k))
	}
}
func TestRuleValueMatchesBPFValueLayout(t *testing.T) {
	var v ruleValue
	if unsafe.Offsetof(v.RuleID) != 4 || unsafe.Offsetof(v.RateCount) != 8 || unsafe.Offsetof(v.SourcePrefixBits) != 16 || unsafe.Offsetof(v.SourceIP) != 20 || unsafe.Sizeof(v) != 24 {
		t.Fatalf("unexpected rule_value layout: size=%d", unsafe.Sizeof(v))
	}
}
