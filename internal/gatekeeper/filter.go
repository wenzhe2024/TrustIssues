package gatekeeper

import (
	"encoding/binary"
	"fmt"
	"net/netip"

	"trustissues/internal/audit"
)

type rule struct {
	prefix netip.Prefix
	reason string
}

type Filter struct {
	rules []rule
	log   *audit.Logger
}

func NewFilter(log *audit.Logger) *Filter {
	specs := []struct {
		cidr   string
		reason string
	}{
		{"10.0.0.0/8", "rfc1918-private"},
		{"172.16.0.0/12", "rfc1918-private"},
		{"192.168.0.0/16", "rfc1918-private"},
		{"127.0.0.0/8", "loopback"},
		{"169.254.0.0/16", "link-local"},
		{"100.64.0.0/10", "cgnat-shared"},
		{"0.0.0.0/8", "unspecified"},
		{"224.0.0.0/4", "multicast"},
		{"240.0.0.0/4", "reserved"},
		{"::1/128", "loopback"},
		{"fc00::/7", "ula-private"},
		{"fe80::/10", "link-local"},
		{"::/128", "unspecified"},
		{"ff00::/8", "multicast"},
	}
	rules := make([]rule, 0, len(specs))
	for _, s := range specs {
		rules = append(rules, rule{
			prefix: netip.MustParsePrefix(s.cidr),
			reason: s.reason,
		})
	}
	return &Filter{rules: rules, log: log}
}

func (f *Filter) CheckAddr(addr netip.Addr) (bool, string) {
	if !addr.IsValid() {
		return true, "invalid-address"
	}
	a := addr.Unmap()
	for _, r := range f.rules {
		if r.prefix.Contains(a) {
			return true, r.reason
		}
	}
	return false, ""
}

func (f *Filter) InspectPacket(pkt []byte) (bool, netip.Addr, uint8, uint16, string) {
	if len(pkt) < 20 {
		return true, netip.Addr{}, 0, 0, "truncated-packet"
	}
	ver := pkt[0] >> 4
	switch ver {
	case 4:
		ihl := int(pkt[0]&0x0f) * 4
		if ihl < 20 || len(pkt) < ihl {
			return true, netip.Addr{}, 0, 0, "malformed-ipv4"
		}
		proto := pkt[9]
		dst := netip.AddrFrom4([4]byte{pkt[16], pkt[17], pkt[18], pkt[19]})
		var dport uint16
		if (proto == 6 || proto == 17) && len(pkt) >= ihl+4 {
			dport = binary.BigEndian.Uint16(pkt[ihl+2 : ihl+4])
		}
		blocked, reason := f.CheckAddr(dst)
		if blocked && f.log != nil {
			_ = f.log.Log("NET_BLOCK", fmt.Sprintf("dst=%s port=%d proto=%d reason=%s", dst, dport, proto, reason))
		}
		return blocked, dst, proto, dport, reason
	case 6:
		if len(pkt) < 40 {
			return true, netip.Addr{}, 0, 0, "malformed-ipv6"
		}
		proto := pkt[6]
		var raw [16]byte
		copy(raw[:], pkt[24:40])
		dst := netip.AddrFrom16(raw)
		var dport uint16
		if (proto == 6 || proto == 17) && len(pkt) >= 44 {
			dport = binary.BigEndian.Uint16(pkt[42:44])
		}
		blocked, reason := f.CheckAddr(dst)
		if blocked && f.log != nil {
			_ = f.log.Log("NET_BLOCK", fmt.Sprintf("dst=%s port=%d proto=%d reason=%s", dst, dport, proto, reason))
		}
		return blocked, dst, proto, dport, reason
	default:
		return true, netip.Addr{}, 0, 0, "unsupported-ip-version"
	}
}
