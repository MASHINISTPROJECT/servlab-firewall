package xdp

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/MASHINISTPROJECT/servlab-firewall/internal/policy"
	"github.com/MASHINISTPROJECT/servlab-firewall/internal/store"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

type Manager struct {
	coll               *ebpf.Collection
	l                  link.Link
	iface, object, pin string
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
	Pad       [3]byte
	Addr      [4]byte
}

func New(iface, object, pin string) *Manager { return &Manager{iface: iface, object: object, pin: pin} }
func (m *Manager) Start(s *store.Store) error {
	if m.l != nil {
		return nil
	}
	spec, e := ebpf.LoadCollectionSpec(m.object)
	if e != nil {
		return fmt.Errorf("load BPF object: %w (compile with make bpf)", e)
	}
	coll, e := ebpf.NewCollection(spec)
	if e != nil {
		return fmt.Errorf("load BPF collection (root/CAP_BPF and kernel support required): %w", e)
	}
	iface, e := net.InterfaceByName(m.iface)
	if e != nil {
		coll.Close()
		return e
	}
	l, e := link.AttachXDP(link.XDPOptions{Program: coll.Programs["servlab_firewall"], Interface: iface.Index, Flags: link.XDPGenericMode})
	if e != nil {
		coll.Close()
		return fmt.Errorf("attach XDP to %s: %w", m.iface, e)
	}
	m.coll, m.l = coll, l
	if e = m.Sync(s); e != nil {
		m.Stop()
		return e
	}
	return nil
}
func (m *Manager) Stop() error {
	var first error
	if m.l != nil {
		first = m.l.Close()
		m.l = nil
	}
	if m.coll != nil {
		m.coll.Close()
		m.coll = nil
	}
	return first
}
func (m *Manager) Loaded() bool      { return m.l != nil }
func (m *Manager) Interface() string { return m.iface }
func (m *Manager) Sync(s *store.Store) error {
	if m.coll == nil {
		return nil
	}
	rules, e := s.List()
	if e != nil {
		return e
	}
	sm := m.coll.Maps["selector_rules"]
	im := m.coll.Maps["source_rules"]
	dm := m.coll.Maps["group_defaults"]
	var sk selectorKey
	var av uint8
	it := sm.Iterate()
	for it.Next(&sk, &av) {
		if e = sm.Delete(&sk); e != nil {
			return e
		}
	}
	if e = it.Err(); e != nil {
		return e
	}
	var ik sourceKey
	it2 := im.Iterate()
	for it2.Next(&ik, &av) {
		if e = im.Delete(&ik); e != nil {
			return e
		}
	}
	if e = it2.Err(); e != nil {
		return e
	}
	for _, r := range rules {
		group := groupCode(r.Group)
		action := actionCode(r.Action)
		if r.SourceIP != "" {
			p, _ := netip.ParsePrefix(r.SourceIP)
			p = p.Masked()
			a := p.Addr().As4()
			key := sourceKey{PrefixLen: uint32(8 + p.Bits()), Group: group, Addr: a}
			if e = im.Put(key, action); e != nil {
				return e
			}
			continue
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
		if e = sm.Put(key, action); e != nil {
			return e
		}
	}
	d, e := s.Defaults()
	if e != nil {
		return e
	}
	for i, a := range []policy.Action{policy.Allow, d.Input, d.Output, d.Forwarding} {
		v := actionCode(a)
		k := uint32(i)
		if e = dm.Put(k, v); e != nil {
			return e
		}
	}
	return nil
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
func _unused() {
	_ = binary.BigEndian
	_ = strings.TrimSpace
	_ = os.ErrNotExist
	_ = filepath.Separator
}
