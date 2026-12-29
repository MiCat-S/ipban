package main

import (
	"encoding/json"
	"fmt"
	"log"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

const scanSize = 16384

func (cfg config) watching() bool { return cfg.scanMode != "off" || len(cfg.trapPorts) > 0 }

func portList(ports []uint16) string {
	values := make([]string, len(ports))
	for i, p := range ports {
		values[i] = strconv.Itoa(int(p))
	}
	return strings.Join(values, ",")
}

func createScanner(cfg config) string {
	filter := ""
	if cfg.scanMode == "off" {
		filter = "tcp dport { " + portList(cfg.trapPorts) + " } "
	}
	var script strings.Builder
	script.WriteString(`create table inet ipban_scan
add set inet ipban_scan uplinks { type ifname; }
add set inet ipban_scan ports { type inet_service; }
add chain inet ipban_scan ipban_post { type filter hook postrouting priority -5; policy accept; }
add chain inet ipban_scan ipban_watch { type filter hook input priority -10; policy accept; }
`)
	for _, f := range []struct{ family, proto string }{{"4", "ip"}, {"6", "ip6"}} {
		fmt.Fprintf(&script, "add set inet ipban_scan out%s { type ipv%s_addr; flags dynamic,timeout; timeout 5m; size %d; }\n", f.family, f.family, scanSize)
		fmt.Fprintf(&script, "add rule inet ipban_scan ipban_post tcp flags & (fin|syn|rst|ack) == syn update @out%s { %s daddr }\n", f.family, f.proto)
		fmt.Fprintf(&script, "add set inet ipban_scan syn%s { type ipv%s_addr . inet_service; flags dynamic,timeout; timeout %ds; size %d; }\n", f.family, f.family, int64(cfg.scanWindow/time.Second), scanSize)
		fmt.Fprintf(&script, "add rule inet ipban_scan ipban_watch iifname @uplinks tcp flags & (fin|syn|rst|psh|ack|urg) == syn tcp dport != @ports %supdate @syn%s { %s saddr . tcp dport }\n", filter, f.family, f.proto)
	}
	return script.String()
}

type scanner struct {
	started int64
	// Keep ports exempt through short service restarts.
	open         map[uint16]time.Time
	probes       scanHistory
	destinations map[netip.Addr]bool
	reported     map[netip.Addr]bool
	traps        map[netip.Addr]int
	trapped      map[netip.Addr]bool
	ignored      map[uint16]bool
	warnings     map[string]time.Time
}

func newScanner(started time.Time) scanner {
	return scanner{
		started: started.Unix(), open: map[uint16]time.Time{}, probes: scanHistory{},
		reported: map[netip.Addr]bool{}, trapped: map[netip.Addr]bool{},
		ignored: map[uint16]bool{}, warnings: map[string]time.Time{},
	}
}

func (s *scanner) warn(key, text string) {
	if time.Since(s.warnings[key]) >= time.Minute {
		log.Print(text)
		s.warnings[key] = time.Now()
	}
}

func (s *scanner) poll(cfg config, listeners map[uint16]bool, now time.Time, startup bool) (map[netip.Addr]int, error) {
	sets, err := ownedTable("ipban_scan")
	if err != nil {
		return nil, err
	}
	if !cfg.watching() {
		if sets != nil {
			return nil, batch("delete table inet ipban_scan\n")
		}
		return nil, nil
	}
	for _, port := range cfg.trapPorts {
		if listeners[port] && !s.ignored[port] {
			log.Print(msg("trap_ignored", port))
		}
		s.ignored[port] = listeners[port]
	}
	for port := range listeners {
		s.open[port] = now
	}
	for port, last := range s.open {
		if now.Sub(last) > cfg.scanWindow {
			delete(s.open, port)
		}
	}
	var script strings.Builder
	// Keep the last sample, including probes received while the daemon was
	// stopped. Rebuild rules on startup so changed filters still take effect.
	sample := sets
	if sets != nil && (startup || sets["syn4"].Timeout != int64(cfg.scanWindow/time.Second)) {
		script.WriteString("delete table inet ipban_scan\n")
		sets = nil
	}
	var previous []uint16
	if sets == nil {
		script.WriteString(createScanner(cfg))
	} else if sets["ports"].Elem != nil {
		if err = json.Unmarshal(sets["ports"].Elem, &previous); err != nil {
			return nil, err
		}
		slices.Sort(previous)
	}
	ports := slices.Sorted(maps.Keys(s.open))
	if !slices.Equal(previous, ports) {
		script.WriteString("flush set inet ipban_scan ports\n")
		if len(ports) > 0 {
			fmt.Fprintf(&script, "add element inet ipban_scan ports { %s }\n", portList(ports))
		}
	}
	wan, err := uplinks()
	if err != nil {
		return nil, err
	}
	var old []string
	if sets != nil && sets["uplinks"].Elem != nil {
		if err = json.Unmarshal(sets["uplinks"].Elem, &old); err != nil {
			return nil, err
		}
		slices.Sort(old)
	}
	names := slices.Sorted(maps.Keys(wan))
	if !slices.Equal(old, names) {
		script.WriteString("flush set inet ipban_scan uplinks\n")
		for _, name := range names {
			fmt.Fprintf(&script, "add element inet ipban_scan uplinks { %q }\n", name)
		}
	}
	if err = batch(script.String()); err != nil {
		return nil, err
	}
	return s.observe(sample, cfg, now, startup, scanLogPath)
}

func (s *scanner) observe(sets map[string]*nftSet, cfg config, now time.Time, startup bool, path string) (map[netip.Addr]int, error) {
	s.destinations = map[netip.Addr]bool{}
	for _, name := range []string{"out4", "out6"} {
		if sets[name] == nil || sets[name].Elem == nil {
			continue
		}
		var addresses []struct{ Elem struct{ Val netip.Addr } }
		if err := json.Unmarshal(sets[name].Elem, &addresses); err != nil {
			return nil, err
		}
		if len(addresses) >= scanSize {
			s.warn(name, msg("scan_full", name, scanSize))
		}
		for _, a := range addresses {
			s.destinations[a.Elem.Val] = true
		}
	}
	var changed []netip.AddrPort
	cutoff := now.Add(-cfg.scanWindow).Unix()
	previous := map[netip.Addr]int{}
	legacy := false
	if startup {
		found, err := s.probes.restore(path, now, cfg.scanWindow)
		if err != nil {
			log.Printf("ipban: %v", err)
		}
		legacy = !found || err != nil
	}
	remember := func(pair netip.AddrPort) {
		previous[pair.Addr()]++
		if slices.Contains(cfg.trapPorts, pair.Port()) {
			s.trapped[pair.Addr()] = true
		}
	}
	for pair, seen := range s.probes {
		_, open := s.open[pair.Port()]
		if seen <= cutoff || open || s.destinations[pair.Addr()] {
			delete(s.probes, pair)
		} else if startup {
			remember(pair)
		}
	}
	for _, name := range []string{"syn4", "syn6"} {
		set := sets[name]
		if set == nil || set.Elem == nil {
			continue
		}
		var pairs []struct {
			Elem struct {
				Val     struct{ Concat [2]json.RawMessage }
				Expires int64
			}
		}
		if err := json.Unmarshal(set.Elem, &pairs); err != nil {
			return nil, err
		}
		if len(pairs) >= scanSize {
			s.warn(name, msg("scan_full", name, scanSize))
		}
		for _, pair := range pairs {
			values := pair.Elem.Val.Concat
			var ip netip.Addr
			var port uint16
			if err := json.Unmarshal(values[0], &ip); err != nil {
				return nil, err
			}
			if err := json.Unmarshal(values[1], &port); err != nil {
				return nil, err
			}
			if _, open := s.open[port]; open || !publicIP(ip) || s.destinations[ip] {
				continue
			}
			// nft reports remaining lifetime in whole seconds. Reading the
			// same element at two different instants can differ by a second.
			key := netip.AddrPortFrom(ip, port)
			seen := now.Unix() - set.Timeout + max(pair.Elem.Expires, 1)
			if seen > cutoff && seen > s.probes[key]+1 {
				// On the first upgrade, only probes before process start
				// can be old. SSH history replay may take several minutes.
				if legacy && seen < s.started && s.probes[key] == 0 {
					remember(key)
				}
				s.probes[key] = seen
				changed = append(changed, key)
			}
		}
	}
	s.traps = map[netip.Addr]int{}
	counts := map[netip.Addr]int{}
	for key := range s.probes {
		ip, port := key.Addr(), key.Port()
		counts[ip]++
		if slices.Contains(cfg.trapPorts, port) {
			s.traps[ip] = int(port)
		}
	}
	if err := s.probes.appendLog(path, changed, counts); err != nil {
		s.warn("scan.log", err.Error())
	}
	for ip, n := range counts {
		if cfg.scanMode == "off" || n < cfg.scanPorts {
			delete(counts, ip)
		} else if startup && (previous[ip] >= cfg.scanPorts || s.trapped[ip]) {
			// A previous ban may have been manually lifted. Carry partial
			// counts forward, including a new port seen while stopped, but
			// never replay a completed scan or an unlogged legacy batch.
			s.reported[ip] = true
		}
	}
	for ip := range s.trapped {
		if s.traps[ip] == 0 {
			delete(s.trapped, ip)
		} else {
			delete(s.traps, ip)
		}
	}
	for ip := range s.reported {
		if counts[ip] == 0 {
			delete(s.reported, ip)
		} else {
			delete(counts, ip)
		}
	}
	return counts, nil
}
