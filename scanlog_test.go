package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func scanSample(ip string, expires int, ports ...int) map[string]*nftSet {
	var rows []string
	for _, port := range ports {
		rows = append(rows, fmt.Sprintf("{\"elem\":{\"val\":{\"concat\":[%q,%d]},\"expires\":%d}}", ip, port, expires))
	}
	name := "syn4"
	if strings.Contains(ip, ":") {
		name = "syn6"
	}
	return map[string]*nftSet{name: {Timeout: 600, Elem: json.RawMessage("[" + strings.Join(rows, ",") + "]")}}
}

func restartScanner(t *testing.T, path string, now time.Time) scanner {
	t.Helper()
	s := scanner{probes: scanHistory{}, open: map[uint16]time.Time{}, reported: map[netip.Addr]bool{}, trapped: map[netip.Addr]bool{}, warnings: map[string]time.Time{}}
	if err := s.probes.restore(path, now, 10*time.Minute); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestScanLogRestart(t *testing.T) {
	cfg := config{scanMode: "enforce", scanWindow: 10 * time.Minute, scanPorts: 5}
	for _, addr := range []string{"192.0.2.3", "2001:db8::3"} {
		t.Run(addr, func(t *testing.T) {
			ip := netip.MustParseAddr(addr)
			path := filepath.Join(t.TempDir(), "scan.log")
			now := time.Unix(1700000000, 0)
			s := restartScanner(t, path, now)
			check := func(sets map[string]*nftSet, startup bool, want int) {
				t.Helper()
				got, err := s.observe(sets, cfg, now, startup, path)
				if err != nil || got[ip] != want {
					t.Fatalf("counts %v, want %d, err %v", got, want, err)
				}
			}
			check(scanSample(addr, 580, 23, 81, 82, 83), false, 0)
			now = now.Add(5 * time.Second)
			check(scanSample(addr, 576, 23, 81, 82, 83), false, 0)
			data, err := os.ReadFile(path)
			if err != nil || strings.Count(string(data), "\n") != 4 || !strings.Contains(string(data), "\t"+addr+"\t23\t4\n") {
				t.Fatalf("duplicate or missing probes: %q (%v)", data, err)
			}
			if err := os.Rename(path, path+".1"); err != nil {
				t.Fatal(err)
			}
			s = restartScanner(t, path, now)
			check(nil, true, 0) // no kernel state after a host reboot
			check(scanSample(addr, 599, 23), false, 0)
			check(scanSample(addr, 599, 84), false, 5)
			// An unban followed by restart must not replay the old group.
			s = restartScanner(t, path, now)
			check(scanSample(addr, 599, 84), true, 0)
			check(nil, false, 0)
			now = now.Add(575 * time.Second)
			check(nil, false, 0)
			if len(s.probes) != 2 {
				t.Fatalf("restart extended expiry or lost refreshed port: %v", s.probes)
			}
			now = now.Add(24 * time.Second)
			check(nil, false, 0)
			if len(s.probes) != 0 {
				t.Fatal(s.probes)
			}
		})
	}
}

func TestScanLogStoppedAndTrap(t *testing.T) {
	cfg := config{scanMode: "enforce", scanWindow: 10 * time.Minute, scanPorts: 5, trapPorts: []uint16{22}}
	path := filepath.Join(t.TempDir(), "scan.log")
	now := time.Unix(1700000000, 0)
	ip := netip.MustParseAddr("192.0.2.4")
	s := restartScanner(t, path, now)
	// Import an unlogged pre-upgrade batch, ignoring an open listener.
	s.open[443] = now
	got, err := s.observe(scanSample(ip.String(), 580, 1, 2, 3, 4, 443), cfg, now, true, path)
	if err != nil || len(got) != 0 || len(s.probes) != 4 {
		t.Fatal(got, s.probes, err)
	}
	s = restartScanner(t, path, now)
	got, err = s.observe(scanSample(ip.String(), 600, 5), cfg, now, true, path)
	if err != nil || got[ip] != 5 {
		t.Fatal("fifth port while stopped", got, err)
	}
	cfg.scanMode = "off"
	if got, err = s.observe(scanSample(ip.String(), 600, 22), cfg, now, false, path); err != nil || len(got) != 0 || s.traps[ip] != 22 {
		t.Fatal(got, s.traps, err)
	}
	s = restartScanner(t, path, now)
	if _, err := s.observe(nil, cfg, now, true, path); err != nil || len(s.traps) != 0 {
		t.Fatal("replayed trap", s.traps, err)
	}
	sets := scanSample(ip.String(), 600, 22)
	sets["out4"] = &nftSet{Elem: json.RawMessage("[{\"elem\":{\"val\":\"192.0.2.4\"}}]")}
	if _, err := s.observe(sets, cfg, now, false, path); err != nil || len(s.probes) != 0 {
		t.Fatal("outgoing peer", s.probes, err)
	}
}

func TestScanLogRotationAndParse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scan.log")
	now := time.Unix(1700000000, 0)
	pair := netip.MustParseAddrPort("192.0.2.2:80")
	h := scanHistory{pair: now.Unix()}
	write := func() {
		t.Helper()
		if err := h.appendLog(path, []netip.AddrPort{pair}, map[netip.Addr]int{pair.Addr(): 42}); err != nil {
			t.Fatal(err)
		}
	}
	write()
	if err := os.Truncate(path, scanLogSize); err != nil {
		t.Fatal(err)
	}
	write()
	if info, err := os.Stat(path + ".1"); err != nil || info.Size() != scanLogSize {
		t.Fatal("log did not rotate", info, err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal(info, err)
	}
	if err := os.WriteFile(path+".1", []byte("broken row\n"), 0600); err != nil {
		t.Fatal(err)
	}
	restored := scanHistory{}
	if err := restored.restore(path, now, time.Minute); err == nil || len(restored) != 1 || restored[pair] != now.Unix() {
		t.Fatal("report malformed row, keep valid records", restored, err)
	}
}
