package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	if err := language("en"); err != nil {
		panic(err)
	}
	os.Exit(m.Run())
}

func TestTranslations(t *testing.T) {
	files, err := locales.ReadDir("locales")
	if err != nil {
		t.Fatal(err)
	}
	placeholder := regexp.MustCompile(`%(?:\[(\d+)\])?([a-zA-Z])`)
	format := func(text string) []string {
		var verbs []string
		i := 1
		for _, m := range placeholder.FindAllStringSubmatch(text, -1) {
			if m[1] != "" {
				i, _ = strconv.Atoi(m[1])
			}
			verbs = append(verbs, fmt.Sprintf("%d%s", i, m[2]))
			i++
		}
		slices.Sort(verbs)
		return verbs
	}
	for _, f := range files {
		data, err := locales.ReadFile("locales/" + f.Name())
		if err != nil {
			t.Fatal(err)
		}
		var translations map[string]string
		if err = json.Unmarshal(data, &translations); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(slices.Sorted(maps.Keys(messages)), slices.Sorted(maps.Keys(translations))) {
			t.Errorf("%s: translation keys differ", f.Name())
		}
		for key, en := range messages {
			text := translations[key]
			if text == "" || !slices.Equal(format(text), format(en)) || strings.Count(text, "\t") != strings.Count(en, "\t") {
				t.Errorf("%s: %s = %q", f.Name(), key, text)
			}
		}
	}
}

func TestCommands(t *testing.T) {
	for _, line := range []string{"ban 192.0.2.9 24x", "ban 192.0.2.9 24hours", "ban 192.0.2.9 -1h", "ban 192.0.2.9 0s", "ban 192.0.2.9/24", "allow ::ffff:192.0.2.9/64", "ban 2001:db8::7%eth0", "unban 192.0.2.3 10h"} {
		if _, err := parse(strings.Fields(line)); err == nil {
			t.Errorf("accepted %q", line)
		}
	}
	now := time.Now()
	s := state{Bans: map[netip.Addr]ban{}}
	edit := func(line string) error {
		r, err := parse(strings.Fields(line))
		if err != nil {
			t.Fatal(err)
		}
		return r.edit(&s, now)
	}
	ip := netip.MustParseAddr("192.0.2.9")
	if err := edit("ban ::ffff:192.0.2.9 2d test ban"); err != nil {
		t.Fatal(err)
	}
	b := s.Bans[ip]
	if b.Expires != now.Unix()+172800 || b.Reason != "test ban" {
		t.Fatal(b)
	}
	if err := edit("allow ::ffff:192.0.2.1/120"); err != nil || len(s.Bans) != 0 {
		t.Fatal(err, s)
	}
	if err := edit("ban 192.0.2.9"); err == nil {
		t.Fatal("allowlist ignored")
	}
	if err := edit("disallow 192.0.2.0/24"); err != nil {
		t.Fatal(err)
	}
	if err := edit("ban 192.0.2.9"); err != nil || s.Bans[ip].Expires != 0 {
		t.Fatal(err, s)
	}
	if err := edit("unban 192.0.2.9"); err != nil || len(s.Bans) != 0 {
		t.Fatal(err, s)
	}
}

func TestPublicIP(t *testing.T) {
	for _, ip := range []string{"0.0.0.0", "127.0.0.2", "10.0.0.1", "172.16.0.1", "192.168.1.1", "100.100.1.1", "198.18.2.3", "169.254.1.1", "224.0.1.1", "255.255.255.255", "::1", "fe80::1", "fc00::1", "ff02::1", "2001:2::1"} {
		if publicIP(netip.MustParseAddr(ip)) {
			t.Error(ip)
		}
	}
	p := protections{internal: []netip.Prefix{netip.MustParsePrefix("198.51.100.1/24")}}
	if p.reason(netip.MustParseAddr("198.51.100.10")) != "internal_net" || p.reason(netip.MustParseAddr("192.0.2.11")) != "" {
		t.Fatal(p)
	}
}

func TestConfig(t *testing.T) {
	for k, v := range map[string]string{"SSH_ENABLED": "nope", "SCAN_PORTS": "0", "SCAN_MODE": "yes", "SSH_FAILURES": "-1", "SSH_BAN": "24hours", "UNKNOWN": "true"} {
		if _, err := configure(map[string]string{k: v}); err == nil {
			t.Error(k)
		}
	}
	cfg, err := configure(map[string]string{"SCAN_MODE": "enforce", "SCAN_BAN": "1d", "SSH_ENABLED": "false"})
	if err != nil || cfg.sshEnabled || cfg.scanBan != 24*time.Hour || cfg.scanMode != "enforce" {
		t.Fatal(cfg, err)
	}
}

func TestSocketAddress(t *testing.T) {
	for input, want := range map[string]string{
		"192.0.2.1%eth0:443":    "192.0.2.1:443",
		"127.0.0.53%lo:53":      "127.0.0.53:53",
		"[fe80::1]%eth0:22":     "[fe80::1]:22",
		"[fe80::1%eth0]:22":     "[fe80::1]:22",
		"[::ffff:192.0.2.9]:77": "192.0.2.9:77",
		"*:80":                  "[::]:80",
	} {
		got, err := socketAddress(input)
		if err != nil || got.String() != want {
			t.Errorf("%q: %s %v", input, got, err)
		}
	}
}
