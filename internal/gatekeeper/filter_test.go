package gatekeeper

import (
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"trustissues/internal/audit"
)

func TestFilterBlocksPrivateAndLogs(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "audit.log")
	f := NewFilter(audit.New(logPath))

	blockedCases := []string{
		"10.0.0.1",
		"172.16.5.4",
		"192.168.1.1",
		"127.0.0.1",
		"169.254.169.254",
		"100.64.0.1",
		"::1",
		"fc00::1",
		"fe80::1",
		"::ffff:127.0.0.1",
		"::ffff:10.0.0.1",
	}
	for _, s := range blockedCases {
		addr := netip.MustParseAddr(s)
		if blocked, reason := f.CheckAddr(addr); !blocked || reason == "" {
			t.Fatalf("expected %s to be blocked, got blocked=%v reason=%q", s, blocked, reason)
		}
	}

	allowedCases := []string{
		"1.1.1.1",
		"8.8.8.8",
		"93.184.216.34",
		"2606:4700:4700::1111",
	}
	for _, s := range allowedCases {
		addr := netip.MustParseAddr(s)
		if blocked, reason := f.CheckAddr(addr); blocked {
			t.Fatalf("expected %s to be allowed, got blocked reason=%q", s, reason)
		}
	}

	pkt := make([]byte, 24)
	pkt[0] = 0x45
	pkt[9] = 6
	copy(pkt[16:20], []byte{192, 168, 1, 10})
	binary.BigEndian.PutUint16(pkt[22:24], 443)
	blocked, dst, proto, dport, reason := f.InspectPacket(pkt)
	if !blocked || dst.String() != "192.168.1.10" || proto != 6 || dport != 443 || reason != "rfc1918-private" {
		t.Fatalf("unexpected packet inspection: blocked=%v dst=%v proto=%d dport=%d reason=%q", blocked, dst, proto, dport, reason)
	}

	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	if !strings.Contains(string(data), "NET_BLOCK") || !strings.Contains(string(data), "192.168.1.10") || !strings.Contains(string(data), "rfc1918-private") {
		t.Fatalf("audit log missing expected entry: %s", string(data))
	}
}
