package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestSyslogSSH(t *testing.T) {
	now := time.Date(2027, 1, 1, 1, 2, 3, 0, time.FixedZone("UTC+8", 8*3600))
	const prefix = "Dec 31 23:59:55 host "
	const fail = "Failed password for invalid user a from 203.0.113.7 port 50 ssh2 from 192.0.2.8 port 2180 ssh2"
	for _, tag := range []string{"auth.info sshd", "auth.info sshd-session", "authpriv.info sshd-auth", "auth.info sshd-session.pam"} {
		e, ok := parseSyslog(prefix+tag+"[456]: "+fail, now, false)
		if !ok || e.peer.String() != "192.0.2.8:2180" || e.kind != "failed" || e.at.Year() != 2026 || e.at.Location() != now.Location() {
			t.Errorf("%s -> %+v", tag, e)
		}
	}
	const body = "auth.info sshd-session[456]: " + fail
	for _, line := range []string{
		prefix + "auth.info sudo[4]: " + body,
		prefix + "user.notice logger: " + prefix + body,
		prefix + "user.info sshd[1]: " + fail,
		prefix + "auth.info sshd-session[456]: banner exchange: " + fail,
		prefix + "auth.info sshd-session[456]: Connection reset by 192.0.2.8 port 2180 [preauth]",
		prefix + body + " trailing data",
		"Nov 30 01:02:03 host " + body,
		"Jan  1 01:02:04 host " + body,
	} {
		if _, ok := parseSyslog(line, now, false); ok {
			t.Error(line)
		}
	}
	if e, ok := parseSyslog("Jan  1 09:02:03 host "+body, now, true); !ok || e.at != now {
		t.Fatalf("live record across time zones: %+v", e)
	}
	if !sshOwner.MatchString(`("sshd-session.pa",pid=22,fd=4)`) {
		t.Error("missing Alpine PAM SSH socket")
	}
}

func TestSyslogRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "messages")
	r := &syslogReader{path: path}
	var got []uint16
	poll := func() {
		t.Helper()
		if err := r.poll(func(e sshEvent) { got = append(got, e.peer.Port()) }); err != nil {
			t.Fatal(err)
		}
	}
	line := func(port int) string {
		return fmt.Sprintf("%s host auth.info sshd-session[1]: Accepted publickey for root from 192.0.2.8 port %d ssh2\n", time.Now().Format(time.Stamp), port)
	}
	write := func(p, text string) {
		t.Helper()
		f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err := f.WriteString(text); err != nil {
			t.Fatal(err)
		}
	}
	rotate := func() {
		if err := os.Rename(path, path+".0"); err != nil {
			t.Fatal(err)
		}
	}
	write(path+".0", line(1))
	write(path, line(2))
	poll()
	defer func() { r.file.Close() }()
	partial := line(3)
	write(path, partial[:40])
	poll()
	write(path, partial[40:])
	rotate()
	poll() // messages is temporarily absent.
	write(path, line(4))
	poll()
	write(path, line(5))
	rotate()
	write(path, line(6))
	rotate()
	write(path, line(7))
	poll()
	poll()
	if !slices.Equal(got, []uint16{1, 2, 3, 4, 5, 6, 7}) {
		t.Fatal(got)
	}
}
