package fail2ban

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/MASHINISTPROJECT/servlab-firewall/internal/policy"
	"github.com/MASHINISTPROJECT/servlab-firewall/internal/store"
)

type mockSink struct{ banned map[string]time.Time }

func (m *mockSink) BanIP(ip netip.Addr, until time.Time) error {
	if m.banned == nil {
		m.banned = map[string]time.Time{}
	}
	m.banned[ip.String()] = until
	return nil
}
func (m *mockSink) UnbanIP(ip netip.Addr) error { delete(m.banned, ip.String()); return nil }

func TestParseSSHFailures(t *testing.T) {
	line := "Dec 17 10:00:00 host sshd[42]: Failed password for invalid user admin from 192.0.2.15 port 54122 ssh2"
	ip, ok := sshFailureIP(line)
	if !ok || ip.String() != "192.0.2.15" {
		t.Fatalf("unexpected parse: %v %v", ip, ok)
	}
}
func TestParseNginxAccessLog(t *testing.T) {
	line := `198.51.100.7 - - [17/Dec/2026:10:00:00 +0000] "POST /login HTTP/1.1" 403 162 "-" "curl/8"`
	ip, status, ok := nginxFailure(line)
	if !ok || ip != netip.MustParseAddr("198.51.100.7") || status != 403 {
		t.Fatalf("unexpected parse: %v %d %v", ip, status, ok)
	}
}
func TestLogThresholdCreatesPersistentBan(t *testing.T) {
	dir := t.TempDir()
	sshPath := filepath.Join(dir, "auth.log")
	nginxPath := filepath.Join(dir, "access.log")
	if err := os.WriteFile(sshPath, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(nginxPath, nil, 0600); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	settings := policy.DefaultFail2BanSettings()
	settings.Threshold = 2
	settings.WindowSeconds = 60
	settings.BanSeconds = 30
	settings.SSHLog = sshPath
	settings.NginxLog = nginxPath
	if err = db.SetFail2BanSettings(settings); err != nil {
		t.Fatal(err)
	}
	sink := &mockSink{}
	engine := New(db, sink)
	engine.tick() // start tailing at end of current files
	lines := "Failed password for root from 203.0.113.9 port 40001 ssh2\nFailed password for admin from 203.0.113.9 port 40002 ssh2\n"
	if err = os.WriteFile(sshPath, []byte(lines), 0600); err != nil {
		t.Fatal(err)
	}
	engine.tick()
	if _, ok := sink.banned["203.0.113.9"]; !ok {
		t.Fatal("expected source to be banned")
	}
	bans, err := db.ActiveBans(time.Now())
	if err != nil || len(bans) != 1 {
		t.Fatalf("expected persisted ban, got %d (%v)", len(bans), err)
	}
}
