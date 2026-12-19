package xdp

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"time"

	"github.com/MASHINISTPROJECT/servlab-firewall/internal/policy"
	"github.com/MASHINISTPROJECT/servlab-firewall/internal/store"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

type Manager struct {
	coll                             *ebpf.Collection
	xdpLinks                         []link.Link
	tcLinks                          []tcAttachment
	iface, object, pin, tcInterfaces string
}
type tcAttachment struct {
	link   netlink.Link
	filter *netlink.BpfFilter
}
type selectorKey struct {
	Group, Proto uint8
	Pad          [2]byte
	Port         uint16
	Tail         [2]byte
}
type sourceKey struct {
	PrefixLen uint32
	Group     uint8
	Addr      [4]byte
	Pad       [3]byte
}
type ruleValue struct {
	Action           uint8
	HasSource        uint8
	Pad              [2]byte
	RuleID           uint32
	RateCount        uint32
	WindowSeconds    uint32
	SourcePrefixBits uint32
	SourceIP         [4]byte
}

func New(iface, object, pin, tcInterfaces string) *Manager {
	if tcInterfaces == "" {
		tcInterfaces = "all"
	}
	return &Manager{iface: iface, object: object, pin: pin, tcInterfaces: tcInterfaces}
}
func (m *Manager) Start(s *store.Store) error {
	if m.coll != nil {
		return nil
	}
	spec, err := ebpf.LoadCollectionSpec(m.object)
	if err != nil {
		return fmt.Errorf("load BPF object: %w (compile with make bpf)", err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return fmt.Errorf("load BPF collection (root/CAP_BPF and CAP_NET_ADMIN required): %w", err)
	}
	m.coll = coll
	if err = m.Sync(s); err != nil {
		m.Stop()
		return err
	}
	interfaces, err := net.InterfaceByName(m.iface)
	if err != nil {
		m.Stop()
		return fmt.Errorf("XDP interface %q: %w", m.iface, err)
	}
	l, err := link.AttachXDP(link.XDPOptions{Program: coll.Programs["servlab_firewall"], Interface: interfaces.Index, Flags: link.XDPGenericMode})
	if err != nil {
		m.Stop()
		return fmt.Errorf("attach XDP to %s: %w", m.iface, err)
	}
	m.xdpLinks = append(m.xdpLinks, l)
	if err = m.attachTC(); err != nil {
		m.Stop()
		return err
	}
	return nil
}
func (m *Manager) attachTC() error {
	prog := m.coll.Programs["servlab_tc_egress"]
	if prog == nil {
		return fmt.Errorf("TC egress program servlab_tc_egress missing from BPF object")
	}
	names := []string{}
	if strings.TrimSpace(m.tcInterfaces) == "all" {
		ifs, err := net.Interfaces()
		if err != nil {
			return err
		}
		for _, i := range ifs {
			if i.Flags&net.FlagUp != 0 && i.Flags&net.FlagLoopback == 0 {
				names = append(names, i.Name)
			}
		}
	} else {
		for _, name := range strings.Split(m.tcInterfaces, ",") {
			if name = strings.TrimSpace(name); name != "" {
				names = append(names, name)
			}
		}
	}
	if len(names) == 0 {
		return fmt.Errorf("no active interfaces selected for TC egress")
	}
	for _, name := range names {
		l, err := netlink.LinkByName(name)
		if err != nil {
			return fmt.Errorf("TC interface %s: %w", name, err)
		}
		q := &netlink.Clsact{QdiscAttrs: netlink.QdiscAttrs{LinkIndex: l.Attrs().Index, Handle: netlink.MakeHandle(0xffff, 0), Parent: netlink.HANDLE_CLSACT}}
		if err = netlink.QdiscAdd(q); err != nil && !errors.Is(err, syscall.EEXIST) {
			return fmt.Errorf("create clsact qdisc on %s: %w", name, err)
		}
		attrs := netlink.FilterAttrs{LinkIndex: l.Attrs().Index, Parent: netlink.HANDLE_MIN_EGRESS, Handle: netlink.MakeHandle(0, 1), Protocol: unix.ETH_P_ALL, Priority: 1}
		f := &netlink.BpfFilter{FilterAttrs: attrs, Fd: prog.FD(), Name: "servlab-fw", DirectAction: true}
		if err = netlink.FilterAdd(f); err != nil {
			return fmt.Errorf("attach TC egress on %s: %w", name, err)
		}
		m.tcLinks = append(m.tcLinks, tcAttachment{link: l, filter: f})
	}
	return nil
}
func (m *Manager) Stop() error {
	var first error
	for i := len(m.tcLinks) - 1; i >= 0; i-- {
		if err := netlink.FilterDel(m.tcLinks[i].filter); err != nil && first == nil {
			first = err
		}
	}
	m.tcLinks = nil
	for i := len(m.xdpLinks) - 1; i >= 0; i-- {
		if err := m.xdpLinks[i].Close(); err != nil && first == nil {
			first = err
		}
	}
	m.xdpLinks = nil
	if m.coll != nil {
		m.coll.Close()
		m.coll = nil
	}
	return first
}
func (m *Manager) Loaded() bool         { return m.coll != nil && len(m.xdpLinks) > 0 }
func (m *Manager) Interface() string    { return m.iface }
func (m *Manager) TCInterfaces() string { return m.tcInterfaces }
func (m *Manager) Sync(s *store.Store) error {
	if m.coll == nil {
		return nil
	}
	rules, err := s.List()
	if err != nil {
		return err
	}
	sm, im, dm, wm := m.coll.Maps["selector_rules"], m.coll.Maps["source_rules"], m.coll.Maps["group_defaults"], m.coll.Maps["whitelist_sources"]
	var sk selectorKey
	var rv ruleValue
	it := sm.Iterate()
	for it.Next(&sk, &rv) {
		if err = sm.Delete(&sk); err != nil {
			return err
		}
	}
	if err = it.Err(); err != nil {
		return err
	}
	var ik sourceKey
	it2 := im.Iterate()
	for it2.Next(&ik, &rv) {
		if err = im.Delete(&ik); err != nil {
			return err
		}
	}
	if err = it2.Err(); err != nil {
		return err
	}
	var wk sourceKey
	var wv uint8
	var oldWhitelist []sourceKey
	wit := wm.Iterate()
	for wit.Next(&wk, &wv) {
		oldWhitelist = append(oldWhitelist, wk)
	}
	if err = wit.Err(); err != nil {
		return err
	}
	for _, key := range oldWhitelist {
		if err = wm.Delete(&key); err != nil {
			return err
		}
	}
	for _, r := range rules {
		count, window := uint32(0), uint32(0)
		if r.RateLimit != "" {
			count, window, err = policy.ParseRateLimit(r.RateLimit)
			if err != nil {
				return fmt.Errorf("rule %d: %w", r.ID, err)
			}
		}
		value := ruleValue{Action: actionCode(r.Action), RuleID: uint32(r.ID), RateCount: count, WindowSeconds: window}
		group := groupCode(r.Group)
		if r.SourceIP != "" {
			p, e := netip.ParsePrefix(r.SourceIP)
			if e != nil {
				return e
			}
			p = p.Masked()
			if r.Port == nil && r.Protocol == "" {
				a := p.Addr().As4()
				key := sourceKey{PrefixLen: uint32(8 + p.Bits()), Group: group, Addr: a}
				if err = im.Put(key, value); err != nil {
					return err
				}
				continue
			}
			value.HasSource = 1
			value.SourcePrefixBits = uint32(p.Bits())
			value.SourceIP = p.Addr().As4()
		}
		proto := uint8(0)
		if r.Protocol == "tcp" {
			proto = 6
		} else if r.Protocol == "udp" {
			proto = 17
		}
		port := uint16(0)
		if r.Port != nil {
			port = uint16(*r.Port)
		}
		key := selectorKey{Group: group, Proto: proto, Port: port}
		if err = sm.Put(key, value); err != nil {
			return err
		}
	}
	d, err := s.Defaults()
	if err != nil {
		return err
	}
	for i, a := range []policy.Action{policy.Allow, d.Input, d.Output, d.Forwarding} {
		v := actionCode(a)
		k := uint32(i)
		if err = dm.Put(k, v); err != nil {
			return err
		}
	}
	whitelist, err := s.ListWhitelist()
	if err != nil {
		return err
	}
	for _, entry := range whitelist {
		p, e := netip.ParsePrefix(entry.CIDR)
		if e != nil {
			return e
		}
		p = p.Masked()
		addr := p.Addr().As4()
		key := sourceKey{PrefixLen: uint32(8 + p.Bits()), Group: 0, Addr: addr}
		v := uint8(1)
		if err = wm.Put(key, v); err != nil {
			return fmt.Errorf("whitelist %s: %w", entry.CIDR, err)
		}
	}
	return nil
}
func (m *Manager) BanIP(ip netip.Addr, expires time.Time) error {
	if m.coll == nil {
		return fmt.Errorf("firewall is not loaded")
	}
	if !ip.Is4() {
		return fmt.Errorf("only IPv4 bans are supported by the current BPF program")
	}
	now, err := monotonicNS()
	if err != nil {
		return err
	}
	remaining := time.Until(expires)
	if remaining <= 0 {
		return nil
	}
	until := uint64(now + remaining.Nanoseconds())
	a := ip.As4()
	mp := m.coll.Maps["banned_sources"]
	for _, g := range []uint8{1, 2, 3} {
		k := sourceKey{PrefixLen: 40, Group: g, Addr: a}
		if err = mp.Put(k, until); err != nil {
			return err
		}
	}
	return nil
}
func (m *Manager) UnbanIP(ip netip.Addr) error {
	if m.coll == nil || !ip.Is4() {
		return nil
	}
	a := ip.As4()
	mp := m.coll.Maps["banned_sources"]
	for _, g := range []uint8{1, 2, 3} {
		k := sourceKey{PrefixLen: 40, Group: g, Addr: a}
		if err := mp.Delete(k); err != nil && err != ebpf.ErrKeyNotExist {
			return err
		}
	}
	return nil
}
func monotonicNS() (int64, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0, err
	}
	return ts.Sec*1e9 + ts.Nsec, nil
}
func groupCode(g policy.Group) uint8 {
	switch g {
	case policy.Input:
		return 1
	case policy.Output:
		return 2
	case policy.Forwarding:
		return 3
	}
	return 0
}
func actionCode(a policy.Action) uint8 {
	if a == policy.Drop {
		return 2
	}
	return 1
}
