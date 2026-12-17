package main

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

func TestDropSanity(t *testing.T) {
	valid := `{"cidr":"192.0.2.0/24"}` + "\n" + `{"timestamp":100,"copyright":"example"}`
	entries, err := parseFeed(valid, 4, 1, 8)
	if err != nil || len(entries) != 1 {
		t.Fatal(entries, err)
	}
	if _, err = parseFeed(valid+"\n"+valid, 4, 2, 8); err == nil {
		t.Fatal("duplicate rows counted toward minimum")
	}
	for _, bad := range []string{"0.0.0.0/0", "16.0.0.0/7", "10.0.0.0/8", "224.0.0.0/8", "192.0.2.6/24", "2001:db8::/32", "bad"} {
		if _, err = parseFeed(fmt.Sprintf(`{"cidr":%q}`, bad), 4, 1, 8); err == nil {
			t.Error(bad)
		}
	}
	if _, err = parseFeed(`{"cidr":"2001::/18"}`, 6, 1, 19); err == nil {
		t.Fatal("broad IPv6 prefix accepted")
	}
	if _, err = parseFeed(`{"cidr":"2001:db8::/32"}`, 6, 1, 19); err != nil {
		t.Fatal(err)
	}
}

func TestDropSchedule(t *testing.T) {
	now := time.Now()
	if delay := dropDelay(nil, time.Time{}); delay > 0 {
		t.Fatal(delay)
	}
	data := &dropData{Updated: now}
	if delay := dropDelay(data, now.Add(-time.Minute)); delay < 24*time.Hour-time.Second || delay > 25*time.Hour {
		t.Fatal(delay)
	}
	for _, cache := range []*dropData{nil, {Updated: now.Add(-26 * time.Hour)}} {
		delay := dropDelay(cache, now.Add(-20*time.Minute))
		if delay < 40*time.Minute-time.Second || delay > 40*time.Minute {
			t.Fatal(delay)
		}
	}
}

func TestTrapSettings(t *testing.T) {
	old, err := configure(map[string]string{"SCAN_MODE": "off"})
	if err != nil || old.watching() || old.spamhaus || old.trapBan != 24*time.Hour {
		t.Fatal(old, err)
	}
	cfg, err := configure(map[string]string{"SCAN_MODE": "off", "TRAP_PORTS": "23, 22,22", "SPAMHAUS": "true", "TRAP_BAN": "5m"})
	if err != nil || !cfg.watching() || !cfg.spamhaus || !slices.Equal(cfg.trapPorts, []uint16{22, 23}) || cfg.trapBan != 5*time.Minute {
		t.Fatal(cfg, err)
	}
	for _, bad := range []string{"0", "65536", "22,", "22-80", "tcp"} {
		if _, err = configure(map[string]string{"TRAP_PORTS": bad}); err == nil {
			t.Error(bad)
		}
	}
}
