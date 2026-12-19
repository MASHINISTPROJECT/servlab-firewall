package store

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/MASHINISTPROJECT/servlab-firewall/internal/policy"
)

func TestFail2BanSettingsAndBanPersistence(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	settings, err := s.Fail2BanSettings()
	if err != nil {
		t.Fatal(err)
	}
	if settings.Threshold != 5 || settings.WindowSeconds != 600 || settings.BanSeconds != 3600 {
		t.Fatalf("unexpected defaults: %+v", settings)
	}
	settings.Threshold = 7
	if err = s.SetFail2BanSettings(settings); err != nil {
		t.Fatal(err)
	}
	got, err := s.Fail2BanSettings()
	if err != nil || got.Threshold != 7 {
		t.Fatalf("settings not persisted: %+v %v", got, err)
	}
	ban := policy.Ban{IP: "192.0.2.20", ExpiresAt: time.Now().Add(time.Hour), Source: "ssh", Reason: "test"}
	if err = s.SaveBan(ban); err != nil {
		t.Fatal(err)
	}
	bans, err := s.ActiveBans(time.Now())
	if err != nil || len(bans) != 1 || bans[0].IP != ban.IP {
		t.Fatalf("ban not persisted: %+v %v", bans, err)
	}
}
