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
	// Keep ports exempt through short service restarts.
	open         map[uint16]time.Time
	destinations map[netip.Addr]bool
	reported     map[netip.Addr]bool
	traps        map[netip.Addr]int
	trapped      map[netip.Addr]bool
	ignored      map[uint16]bool
	warnings     map[string]time.Time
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
	// Rebuild only ephemeral scan data on startup. This also replaces the
	// v0.1 watch rules and prevents stale probes undoing manual unbans.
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
	s.destinations = map[netip.Addr]bool{}
	for _, name := range []string{"out4", "out6"} {
		if sets == nil || sets[name].Elem == nil {
			continue
		}
		var addresses []struct{ Elem struct{ Val netip.Addr } }
		if err = json.Unmarshal(sets[name].Elem, &addresses); err != nil {
			return nil, err
		}
		if len(addresses) >= scanSize {
			s.warn(name, msg("scan_full", name, scanSize))
		}
		for _, a := range addresses {
			s.destinations[a.Elem.Val] = true
		}
	}
	s.traps = map[netip.Addr]int{}
	counts := map[netip.Addr]int{}
	for _, name := range []string{"syn4", "syn6"} {
		if sets == nil || sets[name].Elem == nil {
			continue
		}
		var pairs []struct {
			Elem struct {
				Val struct{ Concat [2]json.RawMessage }
			}
		}
		if err = json.Unmarshal(sets[name].Elem, &pairs); err != nil {
			return nil, err
		}
		if len(pairs) >= scanSize {
			s.warn(name, msg("scan_full", name, scanSize))
		}
		for _, pair := range pairs {
			values := pair.Elem.Val.Concat
			var ip netip.Addr
			var port uint16
			if err = json.Unmarshal(values[0], &ip); err != nil {
				return nil, err
			}
			if err = json.Unmarshal(values[1], &port); err != nil {
				return nil, err
			}
			if _, open := s.open[port]; !open && publicIP(ip) {
				if slices.Contains(cfg.trapPorts, port) {
					s.traps[ip] = int(port)
				}
				if cfg.scanMode != "off" {
					counts[ip]++
				}
			}
		}
	}
	for ip, n := range counts {
		if n < cfg.scanPorts {
			delete(counts, ip)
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
