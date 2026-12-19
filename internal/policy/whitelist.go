package policy

import (
	"fmt"
	"net/netip"
	"strings"
)

type WhitelistEntry struct {
	ID      int64  `json:"id"`
	CIDR    string `json:"cidr"`
	Comment string `json:"comment,omitempty"`
}

func (w WhitelistEntry) Normalize() (WhitelistEntry, error) {
	raw := strings.TrimSpace(w.CIDR)
	if addr, err := netip.ParseAddr(raw); err == nil {
		if !addr.Is4() {
			return w, fmt.Errorf("whitelist currently supports IPv4 only")
		}
		w.CIDR = netip.PrefixFrom(addr, 32).String()
	} else {
		p, err := netip.ParsePrefix(raw)
		if err != nil || !p.Addr().Is4() {
			return w, fmt.Errorf("cidr must be an IPv4 address or IPv4 CIDR")
		}
		w.CIDR = p.Masked().String()
	}
	if len(w.Comment) > 120 {
		return w, fmt.Errorf("comment must be at most 120 bytes")
	}
	return w, nil
}
