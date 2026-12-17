package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"time"
)

// Match the complete OpenSSH suffix. A username can itself contain "from ... port ...".
var (
	failed   = regexp.MustCompile(`^Failed (?:password|publickey|keyboard-interactive(?:/pam)?) for .* from ([0-9a-fA-F:.]+) port ([0-9]+) ssh2(?:: [^ ]+ (?:SHA256|MD5):[a-zA-Z0-9+/=:]+)?(?: \[preauth\])?$`)
	invalid  = regexp.MustCompile(`^Invalid user .* from ([0-9a-fA-F:.]+) port ([0-9]+)(?: \[preauth\])?$`)
	closed   = regexp.MustCompile(`^(?:Connection (?:closed|reset) by|Disconnected from) (?:authenticating|invalid) user .* ([0-9a-fA-F:.]+) port ([0-9]+) \[preauth\]$`)
	accepted = regexp.MustCompile(`^Accepted \S+ for \S+ from ([0-9a-fA-F:.]+) port ([0-9]+) ssh2(?:$|: )`)
)

type sshEvent struct {
	kind string
	peer netip.AddrPort
	at   time.Time
}

func parseSSH(line string, at time.Time) (sshEvent, bool) {
	for _, pattern := range []struct {
		kind string
		re   *regexp.Regexp
	}{
		{"accepted", accepted}, {"failed", failed}, {"invalid", invalid}, {"closed", closed},
	} {
		m := pattern.re.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		ip, err := netip.ParseAddr(m[1])
		if err != nil || !publicIP(ip.Unmap()) {
			break
		}
		port, err := strconv.ParseUint(m[2], 10, 16)
		if err != nil || port == 0 {
			break
		}
		return sshEvent{pattern.kind, netip.AddrPortFrom(ip.Unmap(), uint16(port)), at}, true
	}
	return sshEvent{}, false
}

const loginHistory = 30 * 24 * time.Hour

type sshTracker struct {
	sessions map[netip.AddrPort]sshEvent
	failures map[netip.Addr][]time.Time
	logins   map[netip.Addr]time.Time
}

func newTracker() *sshTracker {
	return &sshTracker{map[netip.AddrPort]sshEvent{}, map[netip.Addr][]time.Time{}, map[netip.Addr]time.Time{}}
}

func recent(times []time.Time, cutoff time.Time) []time.Time {
	for len(times) > 0 && times[0].Before(cutoff) {
		times = times[1:]
	}
	return times
}

// Invalid user and a preauth close are useful on key-only hosts. They must
// not add to the failures already logged for the same connection.
func (t *sshTracker) record(e sshEvent, c config) bool {
	ip := e.peer.Addr()
	previous, seen := t.sessions[e.peer]
	switch e.kind {
	case "accepted":
		t.logins[ip] = e.at
		delete(t.sessions, e.peer)
		delete(t.failures, ip)
		return false
	case "closed":
		delete(t.sessions, e.peer)
		if seen {
			return false
		}
	case "invalid", "failed":
		t.sessions[e.peer] = e
		if seen && (e.kind == "invalid" || previous.kind == "invalid") {
			return false
		}
	}
	times := recent(t.failures[ip], e.at.Add(-c.sshWindow))
	if len(times) >= c.sshFailures {
		times = times[1:]
	}
	t.failures[ip] = append(times, e.at)
	return len(t.failures[ip]) >= c.sshFailures
}

func (t *sshTracker) prune(now time.Time, c config) {
	for ip, at := range t.logins {
		if now.Sub(at) > loginHistory {
			delete(t.logins, ip)
		}
	}
	for k, e := range t.sessions {
		if now.Sub(e.at) > c.sshWindow {
			delete(t.sessions, k)
		}
	}
	for ip, times := range t.failures {
		if len(recent(times, now.Add(-c.sshWindow))) == 0 {
			delete(t.failures, ip)
		}
	}
}

func watchSSH(history func(sshEvent), events chan<- sshEvent, failures chan<- error) error {
	if _, err := os.Stat("/etc/alpine-release"); err == nil {
		reader := &syslogReader{path: "/var/log/messages"}
		if err := reader.poll(history); err != nil {
			return err
		}
		go func() {
			failures <- reader.follow(func(e sshEvent) { events <- e })
		}()
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	start := time.Now()
	if err := journal("30 days ago", false, history); err != nil {
		return err
	}
	go func() {
		failures <- journal("@"+strconv.FormatInt(start.Unix(), 10), true, func(e sshEvent) {
			if !e.at.Before(start) {
				events <- e
			}
		})
	}()
	return nil
}

func journal(since string, follow bool, onEvent func(sshEvent)) error {
	args := []string{"-q", "--no-pager", "--since", since, "-o", "json", "--output-fields=MESSAGE",
		"_UID=0", "_COMM=sshd", "_COMM=sshd-session", "_COMM=sshd-auth"}
	if follow {
		args = append(args, "--follow", "--no-tail")
	}
	cmd := exec.Command("journalctl", args...)
	cmd.Stderr = os.Stderr
	stream, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err = cmd.Start(); err != nil {
		return err
	}
	scanner := bufio.NewScanner(stream)
	for scanner.Scan() {
		var entry struct {
			Message json.RawMessage `json:"MESSAGE"`
			Usec    int64           `json:"__REALTIME_TIMESTAMP,string"`
		}
		if err = json.Unmarshal(scanner.Bytes(), &entry); err != nil {
			break
		}
		// Journald represents non-text fields as byte arrays.
		if len(entry.Message) == 0 || entry.Message[0] != '"' {
			continue
		}
		var line string
		if err = json.Unmarshal(entry.Message, &line); err != nil {
			break
		}
		if event, ok := parseSSH(line, time.UnixMicro(entry.Usec)); ok {
			onEvent(event)
		}
	}
	if err == nil {
		err = scanner.Err()
	}
	if err != nil {
		stream.Close()
		cmd.Process.Kill()
		cmd.Wait()
		return fmt.Errorf("journalctl: %w", err)
	}
	if err = cmd.Wait(); err != nil {
		return fmt.Errorf("journalctl: %w", err)
	}
	if follow {
		return errors.New(msg("journal_exit"))
	}
	return nil
}
