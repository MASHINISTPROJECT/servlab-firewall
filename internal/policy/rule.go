package policy

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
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

type Fail2BanSettings struct {
	Enabled       bool   `json:"enabled"`
	Threshold     int    `json:"threshold"`
	WindowSeconds int    `json:"window_seconds"`
	BanSeconds    int    `json:"ban_seconds"`
	SSHLog        string `json:"ssh_log"`
	NginxLog      string `json:"nginx_log"`
	NginxStatuses []int  `json:"nginx_statuses"`
}

func DefaultFail2BanSettings() Fail2BanSettings {
	return Fail2BanSettings{Enabled: true, Threshold: 5, WindowSeconds: 600, BanSeconds: 3600, SSHLog: "/var/log/auth.log", NginxLog: "/var/log/nginx/access.log", NginxStatuses: []int{401, 403}}
}
func (s Fail2BanSettings) Validate() error {
	if s.Threshold < 1 || s.Threshold > 100000 {
		return fmt.Errorf("threshold must be 1..100000")
	}
	if s.WindowSeconds < 1 || s.WindowSeconds > 604800 {
		return fmt.Errorf("window_seconds must be 1..604800")
	}
	if s.BanSeconds < 1 || s.BanSeconds > 2592000 {
		return fmt.Errorf("ban_seconds must be 1..2592000")
	}
	for _, code := range s.NginxStatuses {
		if code < 400 || code > 499 {
			return fmt.Errorf("nginx_statuses must contain 4xx HTTP codes")
		}
	}
	return nil
}

type Ban struct {
	IP        string    `json:"ip"`
	ExpiresAt time.Time `json:"expires_at"`
	Source    string    `json:"source"`
	Reason    string    `json:"reason"`
}

// ParseRateLimit parses a per-source packet limit such as 10/sec, 20/min or 100/hour.
func ParseRateLimit(s string) (uint32, uint32, error) {
	parts := strings.Split(strings.TrimSpace(s), "/")
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("rate_limit must look like 10/min or 5/sec")
	}
	n, err := strconv.ParseUint(parts[0], 10, 32)
	if err != nil || n == 0 || n > 1000000 {
		return 0, 0, fmt.Errorf("rate limit count must be 1..1000000")
	}
	var seconds uint32
	switch parts[1] {
	case "sec":
		seconds = 1
	case "min":
		seconds = 60
	case "hour":
		seconds = 3600
	default:
		return 0, 0, fmt.Errorf("rate period must be sec, min, or hour")
	}
	return uint32(n), seconds, nil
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
	if r.RateLimit != "" {
		if r.Action != Allow {
			return fmt.Errorf("rate_limit is supported only on allow rules; excess packets are dropped")
		}
		if _, _, err := ParseRateLimit(r.RateLimit); err != nil {
			return err
		}
	}
	return nil
}
