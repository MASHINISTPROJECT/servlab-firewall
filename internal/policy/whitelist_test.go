package policy

import "testing"

func TestWhitelistNormalize(t *testing.T) {
	got, err := (WhitelistEntry{CIDR: "192.0.2.129/24", Comment: "office"}).Normalize()
	if err != nil || got.CIDR != "192.0.2.0/24" {
		t.Fatalf("got %+v, err=%v", got, err)
	}
	got, err = (WhitelistEntry{CIDR: "192.0.2.7"}).Normalize()
	if err != nil || got.CIDR != "192.0.2.7/32" {
		t.Fatalf("got %+v, err=%v", got, err)
	}
}

func TestWhitelistRejectsIPv6AndLongComment(t *testing.T) {
	for _, entry := range []WhitelistEntry{{CIDR: "2001:db8::1"}, {CIDR: "192.0.2.1", Comment: string(make([]byte, 121))}} {
		if _, err := entry.Normalize(); err == nil {
			t.Fatalf("expected rejection: %+v", entry)
		}
	}
}
