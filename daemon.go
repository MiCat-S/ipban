package main

import (
	"log"
	"net"
	"net/netip"
	"os"
	"strconv"
	"time"
)

const autoLimit = 4096 // Per source, so spoofed scans cannot exhaust the SSH budget.

type daemon struct {
	cfg  config
	drop *dropData
	ssh  *sshTracker
	scan scanner
}

func (d *daemon) candidates(source string, counts map[netip.Addr]int, sock sockets) error {
	if len(counts) == 0 {
		return nil
	}
	if err := sock.protectResolvers(); err != nil {
		return err
	}
	protected, err := localAndSSH()
	if err != nil {
		return err
	}
	for ip := range counts {
		_, login := d.ssh.logins[ip]
		if login || protected.reason(ip) != "" || sock.outgoing[ip] || d.scan.destinations[ip] {
			delete(counts, ip)
		}
	}
	if len(counts) == 0 {
		return nil
	}
	duration, window := d.cfg.sshBan, d.cfg.sshWindow
	if source == "trap" {
		duration = d.cfg.trapBan
	}
	if source == "scan" {
		duration, window = d.cfg.scanBan, d.cfg.scanWindow
	}
	observe := source == "scan" && d.cfg.scanMode == "observe"
	selected := map[netip.Addr]ban{}
	s, _, err := update(func(s *state, now time.Time) error {
		total := 0
		for _, b := range s.Bans {
			if b.Source == source {
				total++
			}
		}
		for _, ip := range sortedIPs(counts) {
			if _, banned := s.Bans[ip]; banned || s.allowed(ip) {
				continue
			}
			if total >= autoLimit {
				d.scan.warn(source, msg("limit", msg(source), autoLimit))
				break
			}
			b := newBan(now, duration, source, "")
			b.Count = counts[ip]
			b.Window = window.String()
			selected[ip] = b
			if !observe {
				s.Bans[ip] = b
			}
			total++
		}
		return nil
	})
	if err != nil {
		return err
	}
	for ip, b := range selected {
		if observe {
			log.Print(msg("would_ban", ip, b.reason(), duration))
		} else if _, ok := s.Bans[ip]; ok {
			log.Print(msg("auto_ban", ip, b.reason(), duration))
		}
		if source == "trap" {
			d.scan.trapped[ip] = true
		} else if source == "scan" {
			d.scan.reported[ip] = true
		} else {
			delete(d.ssh.failures, ip)
		}
	}
	return nil
}

func (d *daemon) event(e sshEvent) error {
	if e.kind != "accepted" && !d.cfg.sshEnabled {
		return nil
	}
	if !d.ssh.record(e, d.cfg) {
		if e.kind == "accepted" && d.drop != nil {
			return d.syncDrop(d.drop, false)
		}
		return nil
	}
	sock, err := readSockets()
	if err != nil {
		return err
	}
	ip := e.peer.Addr()
	return d.candidates("ssh", map[netip.Addr]int{ip: d.cfg.sshFailures}, sock)
}

func (d *daemon) checkScan(now time.Time, startup bool) error {
	sock, err := readSockets()
	if err != nil {
		return err
	}
	counts, err := d.scan.poll(d.cfg, sock.listeners, now, startup)
	if err != nil {
		return err
	}
	if err = d.candidates("trap", d.scan.traps, sock); err != nil {
		return err
	}
	return d.candidates("scan", counts, sock)
}

func run(cfg config) error {
	if _, _, err := update(nil); err != nil {
		return err
	}
	d := daemon{cfg: cfg, ssh: newTracker(), scan: scanner{open: map[uint16]time.Time{}, reported: map[netip.Addr]bool{}, warnings: map[string]time.Time{}, trapped: map[netip.Addr]bool{}, ignored: map[uint16]bool{}}}
	events := make(chan sshEvent)
	journalErr := make(chan error, 1)
	if cfg.sshEnabled || cfg.watching() || cfg.spamhaus {
		start := time.Now()
		err := journal("30 days ago", false, func(e sshEvent) {
			if e.kind == "accepted" {
				d.ssh.record(e, cfg)
			}
		})
		if err != nil {
			return err
		}
		go func() {
			journalErr <- journal("@"+strconv.FormatInt(start.Unix(), 10), true, func(e sshEvent) {
				if !e.at.Before(start) {
					events <- e
				}
			})
		}()
	}
	if err := d.checkScan(time.Now(), true); err != nil {
		return err
	}
	delay, err := d.startDrop()
	if err != nil {
		return err
	}
	var refresh <-chan time.Time
	results := make(chan dropResult, 1)
	if cfg.spamhaus {
		refresh = time.After(delay)
	}
	// Type=notify makes the installer wait for both nft and the journal.
	if path := os.Getenv("NOTIFY_SOCKET"); path != "" {
		conn, err := net.Dial("unixgram", path)
		if err != nil {
			return err
		}
		_, err = conn.Write([]byte("READY=1"))
		conn.Close()
		if err != nil {
			return err
		}
	}
	log.Print(msg("started", cfg.sshEnabled, cfg.scanMode))
	scanTick := time.NewTicker(5 * time.Second)
	defer scanTick.Stop()
	syncTick := time.NewTicker(30 * time.Second)
	defer syncTick.Stop()
	for {
		var err error
		select {
		case <-refresh:
			go func() { data, err := downloadDrop(); results <- dropResult{data, err} }()
		case result := <-results:
			err = result.err
			if err == nil {
				err = d.installDrop(result.data)
			}
			if err != nil {
				log.Print(msg("drop_failed", err))
				refresh = time.After(time.Hour)
				continue
			}
			refresh = time.After(dropDelay(d.drop, time.Time{}))
		case err = <-journalErr:
			return err
		case e := <-events:
			err = d.event(e)
		case now := <-scanTick.C:
			if cfg.watching() {
				err = d.checkScan(now, false)
			}
		case now := <-syncTick.C:
			d.ssh.prune(now, cfg)
			_, _, err = update(nil)
			if err == nil && d.drop != nil {
				err = d.syncDrop(d.drop, false)
			}
		}
		if err != nil {
			log.Printf("ipban: %v", err)
		}
	}
}
