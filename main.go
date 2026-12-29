package main

import (
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

type request struct {
	action   string
	limit    int
	ip       netip.Addr
	prefix   netip.Prefix
	duration time.Duration
	reason   string
}

func duration(s string) (time.Duration, error) {
	if d, ok := strings.CutSuffix(s, "d"); ok {
		days, err := strconv.ParseUint(d, 10, 16)
		if err != nil {
			return 0, fmt.Errorf(msg("invalid_duration"), s)
		}
		s = strconv.Itoa(int(days)*24) + "h"
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < time.Second || d%time.Second != 0 {
		return 0, fmt.Errorf(msg("invalid_duration"), s)
	}
	return d, nil
}

func parse(args []string) (request, error) {
	var r request
	if len(args) == 0 {
		return request{action: "help"}, nil
	}
	r.action = args[0]
	args = args[1:]
	switch r.action {
	case "--version", "help", "-h", "--help", "list", "allowlist", "run", "cleanup", "status":
		if len(args) == 0 {
			return r, nil
		}
	case "top":
		r.limit = 10
		if len(args) > 1 {
			break
		}
		if len(args) == 1 {
			n, err := strconv.Atoi(args[0])
			if err != nil || n <= 0 {
				return r, errors.New(msg("top_limit"))
			}
			r.limit = n
		}
		return r, nil
	case "allow", "disallow":
		if len(args) != 1 {
			break
		}
		s := args[0]
		if !strings.Contains(s, "/") {
			a, err := netip.ParseAddr(s)
			if err != nil || a.Zone() != "" {
				return r, fmt.Errorf(msg("invalid_ip"), s)
			}
			s = netip.PrefixFrom(a, a.BitLen()).String()
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return r, err
		}
		if p.Addr().Is4In6() {
			if p.Bits() < 96 {
				return r, fmt.Errorf(msg("invalid_prefix"), s)
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		r.prefix = p.Masked()
		return r, nil
	case "ban", "unban":
		if len(args) == 0 || (r.action == "unban" && len(args) != 1) {
			break
		}
		ip, err := netip.ParseAddr(args[0])
		if err != nil || ip.Zone() != "" {
			return r, fmt.Errorf(msg("invalid_ip"), args[0])
		}
		r.ip = ip.Unmap()
		if len(args) > 1 && args[1] != "permanent" {
			r.duration, err = duration(args[1])
			if err != nil {
				return r, err
			}
		}
		if len(args) > 2 {
			r.reason = strings.Join(args[2:], " ")
		}
		return r, nil
	}
	return r, errors.New(msg("usage"))
}

func (r request) edit(s *state, now time.Time) error {
	switch r.action {
	case "ban":
		if !publicIP(r.ip) {
			return fmt.Errorf(msg("non_public"), r.ip)
		}
		if s.allowed(r.ip) {
			return fmt.Errorf(msg("allowlisted"), r.ip)
		}
		s.Bans[r.ip] = newBan(now, r.duration, "manual", r.reason)
	case "unban":
		delete(s.Bans, r.ip)
	case "allow":
		if !slices.Contains(s.Allow, r.prefix) {
			s.Allow = append(s.Allow, r.prefix)
		}
		for ip := range s.Bans {
			if r.prefix.Contains(ip) {
				delete(s.Bans, ip)
			}
		}
	case "disallow":
		s.Allow = slices.DeleteFunc(s.Allow, func(p netip.Prefix) bool { return p == r.prefix })
	}
	return nil
}

func (r request) show(s state, hits map[netip.Addr]counter) {
	switch r.action {
	case "allowlist":
		if len(s.Allow) == 0 {
			fmt.Println(msg("allow_empty"))
		}
		for _, p := range s.Allow {
			fmt.Println(p)
		}
	case "list":
		if len(s.Bans) == 0 {
			fmt.Println(msg("ban_empty"))
			return
		}
		rows := [][]string{strings.Split(msg("header"), "\t")}
		for _, ip := range sortedIPs(s.Bans) {
			b := s.Bans[ip]
			c := hits[ip]
			rows = append(rows, []string{ip.String(), msg(b.Source), b.until(), strconv.FormatUint(c.Packets, 10), strconv.FormatUint(c.Bytes, 10), b.reason()})
		}
		printRows(rows)
	case "ban":
		fmt.Printf(msg("banned")+"\n", r.ip, s.Bans[r.ip].until())
	case "unban":
		fmt.Printf(msg("unbanned")+"\n", r.ip)
	case "allow":
		fmt.Printf(msg("allowed")+"\n", r.prefix)
	case "disallow":
		fmt.Printf(msg("disallowed")+"\n", r.prefix)
	}
}

func cellWidth(s string) int {
	width := 0
	for _, r := range s {
		width++
		if unicode.Is(unicode.Han, r) {
			width++
		}
	}
	return width
}

func printRows(rows [][]string) {
	widths := make([]int, len(rows[0])-1)
	for _, row := range rows {
		for i := range widths {
			widths[i] = max(widths[i], cellWidth(row[i]))
		}
	}
	for _, row := range rows {
		for i, width := range widths {
			fmt.Print(row[i], strings.Repeat(" ", width-cellWidth(row[i])+2))
		}
		fmt.Println(row[len(widths)])
	}
}

func execute(args []string) error {
	settings, err := settings()
	if err != nil {
		return err
	}
	r, err := parse(args)
	if err != nil {
		return err
	}
	switch r.action {
	case "--version":
		fmt.Println("ipban v0.4.1-dev")
		return nil
	case "-h", "--help", "help":
		fmt.Print(msg("usage"))
		return nil
	}
	if os.Geteuid() != 0 {
		return errors.New(msg("root"))
	}
	switch r.action {
	case "run", "status", "top":
		cfg, err := configure(settings)
		if err != nil {
			return err
		}
		if r.action == "top" {
			return top(cfg, r.limit)
		}
		if r.action == "status" {
			return status(cfg)
		}
		return run(cfg)
	case "cleanup":
		return cleanup()
	}
	s, hits, err := update(r.edit)
	if err != nil {
		return err
	}
	r.show(s, hits)
	return nil
}

func main() {
	log.SetFlags(0)
	if err := execute(os.Args[1:]); err != nil {
		log.Fatal("ipban: ", err)
	}
}
