package main

import (
	"net/netip"
	"testing"
	"time"
)

func TestLogAddresses(t *testing.T) {
	for _, line := range []string{
		"Invalid user test from 203.0.113.1 port 22 from 192.0.2.8 port 45678",
		"Failed publickey for invalid user user from 203.0.113.1 port 22 ssh2 from 192.0.2.8 port 45678 ssh2: ED25519 SHA256:abcd",
		"Failed password for user from 203.0.113.1 port 22 from ::ffff:192.0.2.8 port 45678 ssh2",
		"Connection closed by invalid user foo 203.0.113.1 port 22 [preauth] 192.0.2.8 port 45678 [preauth]",
		"Disconnected from authenticating user admin 192.0.2.8 port 45678 [preauth]",
		"Accepted publickey for root from 192.0.2.8 port 45678 ssh2: ED25519 SHA256:abcd",
	} {
		e, ok := parseSSH(line, time.Now())
		if !ok || e.peer.String() != "192.0.2.8:45678" {
			t.Errorf("%q -> %v", line, e)
		}
	}
	for _, line := range []string{
		"Accepted password for user from 203.0.113.1 port 22 ssh2 debug",
		"Failed password for foo from 203.0.113.1 port 22 ssh2 extra",
		"Connection closed by 203.0.113.1 port 22 [preauth]",
		"Invalid user a from 127.0.0.1 port 22",
		"banner exchange: Invalid user a from 203.0.113.1 port 22",
	} {
		if _, ok := parseSSH(line, time.Now()); ok {
			t.Error(line)
		}
	}
}

func TestSSHWindow(t *testing.T) {
	cfg, _ := configure(nil)
	tracker := newTracker()
	now := time.Now()
	ip := netip.MustParseAddr("2001:db8::1")
	for i, line := range []string{
		"Invalid user a from 2001:db8::1 port 42",
		"Failed password for invalid user a from 2001:db8::1 port 42 ssh2",
		"Failed password for invalid user a from 2001:db8::1 port 42 ssh2",
		"Connection closed by invalid user a 2001:db8::1 port 42 [preauth]",
		"Connection reset by authenticating user a 2001:db8::1 port 43 [preauth]",
		"Failed publickey for a from 2001:db8::1 port 44 ssh2",
		"Failed keyboard-interactive/pam for a from 2001:db8::1 port 44 ssh2",
	} {
		event, ok := parseSSH(line, now)
		if !ok || tracker.record(event, cfg) != (i == 6) {
			t.Fatal(i, line, tracker.failures)
		}
	}
	tracker.prune(now.Add(cfg.sshWindow+time.Second), cfg)
	if len(tracker.failures) != 0 || len(tracker.sessions) != 0 {
		t.Fatal(tracker)
	}
	e, _ := parseSSH("Accepted password for root from 2001:db8::1 port 50 ssh2", now)
	tracker.record(e, cfg)
	if tracker.logins[ip] != now {
		t.Fatal(tracker)
	}
	tracker.prune(now.Add(31*24*time.Hour), cfg)
	if len(tracker.logins) != 0 {
		t.Fatal(tracker)
	}
}

func TestSessionTitles(t *testing.T) {
	for title, want := range map[string]bool{
		"sshd-session: root@notty": false, "sshd: user@pts/0": false, "sshd-session: user": false,
		"sshd: user [priv]": true, "sshd-session: [accepted]": true, "sshd: fake@notty [net]": true,
		"sshd-session\x00-D\x00-R": true,
	} {
		if preauth(title) != want {
			t.Error(title)
		}
	}
}
