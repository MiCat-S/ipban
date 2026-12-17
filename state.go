package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/netip"
	"os"
	"slices"
	"syscall"
	"time"
)

const stateDir = "/var/lib/ipban"
const statePath = stateDir + "/state.json"

type ban struct {
	Expires int64  `json:"expires"`
	Source  string `json:"source"`
	Count   int    `json:"count,omitempty"`
	Window  string `json:"window,omitempty"`
	Reason  string `json:"reason"`
}

func newBan(now time.Time, d time.Duration, source, reason string) ban {
	b := ban{Source: source, Reason: reason}
	if d > 0 {
		b.Expires = now.Add(d).Unix()
	}
	return b
}

func (b ban) reason() string {
	if b.Source == "trap" {
		return msg("trap_reason", b.Count)
	}
	if b.Source == "manual" {
		return b.Reason
	}
	return msg(b.Source+"_reason", b.Count, b.Window)
}

func (b ban) until() string {
	if b.Expires == 0 {
		return msg("permanent")
	}
	return time.Unix(b.Expires, 0).Format(time.RFC3339)
}

type state struct {
	Bans  map[netip.Addr]ban `json:"bans"`
	Allow []netip.Prefix     `json:"allow"`
}

func (s state) allowed(ip netip.Addr) bool {
	for _, p := range s.Allow {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func sortedIPs[T any](m map[netip.Addr]T) []netip.Addr {
	ips := slices.Collect(maps.Keys(m))
	slices.SortFunc(ips, netip.Addr.Compare)
	return ips
}

func readState() (state, error) {
	var s state
	data, err := os.ReadFile(statePath)
	if errors.Is(err, os.ErrNotExist) {
		return state{Bans: make(map[netip.Addr]ban), Allow: []netip.Prefix{}}, nil
	}
	if err != nil {
		return s, err
	}
	if err = json.Unmarshal(data, &s); err != nil {
		return s, fmt.Errorf("%s: %w", statePath, err)
	}
	if s.Bans == nil || s.Allow == nil {
		return s, fmt.Errorf(msg("missing_state"), statePath)
	}
	for ip, b := range s.Bans {
		if !publicIP(ip) || b.Expires < 0 || (b.Source != "manual" && b.Source != "ssh" && b.Source != "scan" && b.Source != "trap") || s.allowed(ip) {
			return s, fmt.Errorf(msg("bad_record"), statePath, ip)
		}
	}
	return s, nil
}

func lockState() (*os.File, error) {
	dir, err := os.Open(stateDir)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(dir.Fd()), syscall.LOCK_EX); err != nil {
		dir.Close()
		return nil, err
	}
	return dir, nil
}

type editFunc func(*state, time.Time) error

// Serialize CLI and service transactions on the directory, since state.json is replaced.
func update(edit editFunc) (state, map[netip.Addr]counter, error) {
	var s state
	dir, err := lockState()
	if err != nil {
		return s, nil, err
	}
	defer dir.Close()
	old, err := readState()
	if err != nil {
		return s, nil, err
	}
	s = state{maps.Clone(old.Bans), slices.Clone(old.Allow)}
	now := time.Now()
	for ip, b := range s.Bans {
		if b.Expires > 0 && b.Expires <= now.Unix() {
			delete(s.Bans, ip)
		}
	}
	if edit != nil {
		if err = edit(&s, now); err != nil {
			return s, nil, err
		}
	}
	live, err := firewall()
	if err != nil {
		return s, nil, err
	}
	// Recheck restored addresses too. SSH may have connected during a firewall reload.
	var protected *protections
	for ip, b := range s.Bans {
		_, present := live.hits[ip]
		if present && old.Bans[ip] == b {
			continue
		}
		if protected == nil {
			protected, err = localAndSSH()
			if err != nil {
				return s, nil, err
			}
		}
		if reason := protected.reason(ip); reason != "" {
			if b.Source == "manual" && old.Bans[ip] != b {
				return s, nil, fmt.Errorf(msg(reason), ip)
			}
			log.Printf(msg(reason), ip)
			delete(s.Bans, ip)
		}
	}
	changed := !maps.Equal(old.Bans, s.Bans) || !slices.Equal(old.Allow, s.Allow)
	if changed {
		data, err := json.MarshalIndent(s, "", "  ")
		if err != nil {
			return s, nil, err
		}
		f, err := os.OpenFile(statePath+".new", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
		if err != nil {
			return s, nil, err
		}
		if _, err = f.Write(data); err == nil {
			err = f.Sync()
		}
		if err = errors.Join(err, f.Close()); err != nil {
			return s, nil, errors.Join(err, os.Remove(statePath+".new"))
		}
	}
	if err = live.apply(s, old, now); err != nil {
		if changed {
			err = errors.Join(err, os.Remove(statePath+".new"))
		}
		return s, nil, err
	}
	if changed {
		if err = os.Rename(statePath+".new", statePath); err != nil {
			// The nft transaction succeeded. Undo it before handing the lock back.
			current, rollback := firewall()
			if rollback == nil {
				rollback = current.apply(old, s, time.Now())
			}
			return s, nil, errors.Join(err, rollback, os.Remove(statePath+".new"))
		}
	}
	return s, live.hits, nil
}
