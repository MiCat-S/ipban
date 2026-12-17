package main

import (
	"fmt"
	"time"
)

func toggle(enabled bool) string {
	if enabled {
		return msg("on")
	}
	return msg("off")
}

func status(cfg config) error {
	s, err := readState()
	if err != nil {
		return err
	}
	fmt.Println(msg("status_features", toggle(cfg.sshEnabled), msg(cfg.scanMode), toggle(cfg.spamhaus)))
	sock, err := readSockets()
	if err != nil {
		return err
	}
	var ignored []uint16
	for _, port := range cfg.trapPorts {
		if sock.listeners[port] {
			ignored = append(ignored, port)
		}
	}
	display := func(ports []uint16) string {
		if len(ports) == 0 {
			return "-"
		}
		return portList(ports)
	}
	fmt.Println(msg("status_traps", display(cfg.trapPorts), display(ignored)))
	counts := map[string]int{}
	now := time.Now().Unix()
	for _, b := range s.Bans {
		if b.Expires == 0 || b.Expires > now {
			counts[b.Source]++
		}
	}
	fmt.Println(msg("status_bans"))
	for _, key := range []string{"manual", "ssh", "scan", "trap"} {
		fmt.Printf("  %s  %d\n", msg(key), counts[key])
	}
	if !cfg.spamhaus {
		return nil
	}
	data, err := cachedDrop()
	if err != nil {
		return err
	}
	attempt, err := lastAttempt()
	if err != nil {
		return err
	}
	if !attempt.IsZero() && (data == nil || attempt.After(data.Updated)) {
		fmt.Println(msg("drop_stale"))
	}
	sets, err := ownedTable("ipban_drop")
	if err != nil {
		return err
	}
	if data == nil || sets == nil {
		fmt.Println(msg("drop_unavailable"))
		return nil
	}
	items, err := nftRead("list", "chain", "inet", "ipban_drop", "ipban_in")
	if err != nil {
		return err
	}
	var packets uint64
	for _, entry := range items {
		if entry.Rule == nil {
			continue
		}
		for _, expr := range entry.Rule.Expr {
			if expr.Counter != nil {
				packets += expr.Counter.Packets
			}
		}
	}
	n4, n6 := data.counts()
	fmt.Println(msg("status_drop", n4, n6, data.Updated.Local().Format(time.RFC3339), packets))
	return nil
}
