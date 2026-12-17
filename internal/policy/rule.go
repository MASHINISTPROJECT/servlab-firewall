package policy

import (
	"fmt"
	"net/netip"
	"strings"
)

type Group string
type Action string

const (
	Input      Group  = "input"
	Output     Group  = "output"
	Forwarding Group  = "forwarding"
	Allow      Action = "allow"
	Drop       Action = "drop"
)

type Rule struct {
	ID        int64  `json:"id"`
	Group     Group  `json:"group"`
	Action    Action `json:"action"`
	Port      *int   `json:"port,omitempty"`
	Protocol  string `json:"protocol,omitempty"`
	SourceIP  string `json:"source_ip,omitempty"`
	RateLimit string `json:"rate_limit,omitempty"`
}
type Defaults struct {
	Input      Action `json:"input"`
	Output     Action `json:"output"`
	Forwarding Action `json:"forwarding"`
}

func (r Rule) Validate() error {
	if r.Group != Input && r.Group != Output && r.Group != Forwarding {
		return fmt.Errorf("group must be input, output, or forwarding")
	}
	if r.Action != Allow && r.Action != Drop {
		return fmt.Errorf("action must be allow or drop")
	}
	if r.Port != nil && (*r.Port < 1 || *r.Port > 65535) {
		return fmt.Errorf("port must be 1..65535")
	}
	if r.Protocol != "" && r.Protocol != "tcp" && r.Protocol != "udp" {
		return fmt.Errorf("protocol must be tcp or udp")
	}
	if r.SourceIP != "" {
		p, e := netip.ParsePrefix(r.SourceIP)
		if e != nil || !p.Addr().Is4() {
			return fmt.Errorf("source_ip must be an IPv4 CIDR")
		}
	}
	if r.RateLimit != "" && !validRate(r.RateLimit) {
		return fmt.Errorf("rate_limit must look like 10/min or 5/sec")
	}
	// In the XDP MVP selector and source-CIDR rules are maintained in separate maps;
	// combining selectors is deliberately rejected to avoid misleading enforcement.
	if r.SourceIP != "" && (r.Port != nil || r.Protocol != "") {
		return fmt.Errorf("MVP limitation: source_ip cannot be combined with port/protocol yet")
	}
	if r.RateLimit != "" {
		return fmt.Errorf("rate_limit is modeled in the API but enforcement is not implemented yet")
	}
	return nil
}
func validRate(s string) bool {
	p := strings.Split(s, "/")
	if len(p) != 2 {
		return false
	}
	switch p[1] {
	case "sec", "min", "hour":
	default:
		return false
	}
	var n int
	_, e := fmt.Sscanf(p[0], "%d", &n)
	return e == nil && n > 0
}
