package store

import (
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/MASHINISTPROJECT/servlab-firewall/internal/policy"
)

func TestWhitelistCRUDAndMatching(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "whitelist.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	entry, err := s.AddWhitelist(policy.WhitelistEntry{CIDR: "192.0.2.129/24", Comment: "office"})
	if err != nil {
		t.Fatal(err)
	}
	if entry.CIDR != "192.0.2.0/24" {
		t.Fatalf("not normalized: %+v", entry)
	}
	ok, err := s.IsWhitelisted(netip.MustParseAddr("192.0.2.8"))
	if err != nil || !ok {
		t.Fatalf("expected match: %v %v", ok, err)
	}
	ok, err = s.IsWhitelisted(netip.MustParseAddr("198.51.100.8"))
	if err != nil || ok {
		t.Fatalf("unexpected match: %v %v", ok, err)
	}
	if err = s.DeleteWhitelist(entry.ID); err != nil {
		t.Fatal(err)
	}
	entries, err := s.ListWhitelist()
	if err != nil || len(entries) != 0 {
		t.Fatalf("expected empty list: %+v %v", entries, err)
	}
}
