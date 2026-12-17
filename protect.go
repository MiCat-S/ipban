package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
)

var reserved = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001:2::/48"), netip.MustParsePrefix("2001:10::/28"),
}
var globalV6 = netip.MustParsePrefix("2000::/3")

func publicIP(ip netip.Addr) bool {
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Zone() != "" || (ip.Is6() && !globalV6.Contains(ip)) {
		return false
	}
	for _, p := range reserved {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

// Linux truncates Alpine's sshd-session.pam process name to 15 bytes.
var sshOwner = regexp.MustCompile(`\("sshd(?:\.pam|-session(?:\.pa)?)?",pid=(\d+),`)

func preauth(cmdline string) bool {
	title, _, _ := strings.Cut(cmdline, "\x00")
	// The monitor keeps [priv] even after authentication. In that case the
	// same socket also has a session owner (user, user@notty, or user@pts/...).
	return !strings.Contains(title, ": ") || strings.HasSuffix(title, " [priv]") ||
		strings.HasSuffix(title, " [net]") || strings.HasSuffix(title, ": [accepted]") ||
		strings.HasSuffix(title, ": [net]")
}

type protections struct {
	addresses map[netip.Addr]string
	internal  []netip.Prefix
}

func (p *protections) reason(ip netip.Addr) string {
	if r := p.addresses[ip]; r != "" {
		return r
	}
	for _, network := range p.internal {
		if network.Contains(ip) {
			return "internal_net"
		}
	}
	return ""
}

func uplinks() (map[string]bool, error) {
	result := map[string]bool{}
	for _, family := range []string{"-4", "-6"} {
		out, err := command("", "ip", "-j", family, "route", "show", "default")
		if err != nil {
			return nil, err
		}
		var routes []struct{ Dev string }
		if err = json.Unmarshal(out, &routes); err != nil {
			return nil, err
		}
		for _, route := range routes {
			if route.Dev != "" {
				result[route.Dev] = true
			}
		}
	}
	return result, nil
}

func localAndSSH() (*protections, error) {
	wan, err := uplinks()
	if err != nil {
		return nil, err
	}
	data, err := command("", "ip", "-j", "-d", "addr", "show")
	if err != nil {
		return nil, err
	}
	var interfaces []struct {
		Name string `json:"ifname"`
		Link struct {
			Kind string `json:"info_kind"`
		} `json:"linkinfo"`
		Addresses []struct {
			Local     netip.Addr
			Prefixlen int
		} `json:"addr_info"`
	}
	if err = json.Unmarshal(data, &interfaces); err != nil {
		return nil, err
	}
	result := &protections{addresses: map[netip.Addr]string{}}
	for _, iface := range interfaces {
		for _, addr := range iface.Addresses {
			result.addresses[addr.Local.Unmap()] = "own_ip"
			// Docker and tunnel subnets are not necessarily RFC 1918 addresses.
			if iface.Link.Kind != "" && !wan[iface.Name] {
				result.internal = append(result.internal, netip.PrefixFrom(addr.Local, addr.Prefixlen))
			}
		}
	}
	data, err = command("", "ss", "-Htnp", "state", "established")
	if err != nil {
		return nil, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		for _, match := range sshOwner.FindAllStringSubmatch(line, -1) {
			cmdline, err := os.ReadFile("/proc/" + match[1] + "/cmdline")
			if errors.Is(err, os.ErrNotExist) {
				continue
			} // Disconnected since ss.
			if err != nil {
				return nil, err
			}
			if preauth(string(cmdline)) {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 4 {
				return nil, fmt.Errorf(msg("bad_socket"), line)
			}
			peer, err := socketAddress(fields[3])
			if err != nil {
				return nil, err
			}
			result.addresses[peer.Addr().Unmap()] = "connected_ssh"
			break
		}
	}
	return result, nil
}

// ss prints interface scopes both inside and outside the IPv6 brackets.
func socketAddress(text string) (netip.AddrPort, error) {
	split := strings.LastIndexByte(text, ':')
	if split < 0 {
		return netip.AddrPort{}, fmt.Errorf(msg("bad_socket"), text)
	}
	host, _, _ := strings.Cut(text[:split], "%")
	host = strings.Trim(host, "[]")
	addr := netip.IPv6Unspecified()
	if host != "*" {
		var err error
		addr, err = netip.ParseAddr(host)
		if err != nil {
			return netip.AddrPort{}, err
		}
	}
	port, err := strconv.ParseUint(text[split+1:], 10, 16)
	if err != nil {
		return netip.AddrPort{}, err
	}
	return netip.AddrPortFrom(addr.Unmap(), uint16(port)), nil
}

type sockets struct {
	listeners map[uint16]bool
	outgoing  map[netip.Addr]bool
}

func readSockets() (sockets, error) {
	s := sockets{map[uint16]bool{}, map[netip.Addr]bool{}}
	data, err := command("", "ss", "-Hntau")
	if err != nil {
		return s, err
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if len(fields) < 6 {
			return s, fmt.Errorf(msg("bad_socket"), line)
		}
		if fields[1] == "LISTEN" {
			listener, err := socketAddress(fields[4])
			if err != nil {
				return s, err
			}
			if !listener.Addr().IsLoopback() {
				s.listeners[listener.Port()] = true
			}
		}
	}
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[1] == "LISTEN" || fields[1] == "UNCONN" {
			continue
		}
		local, err := socketAddress(fields[4])
		if err != nil {
			return s, err
		}
		if fields[0] == "tcp" && s.listeners[local.Port()] {
			continue
		}
		peer, err := socketAddress(fields[5])
		if err != nil {
			return s, err
		}
		s.outgoing[peer.Addr().Unmap()] = true
	}
	return s, nil
}

func (s sockets) protectResolvers() error {
	for _, path := range []string{"/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"} {
		data, err := os.ReadFile(path)
		if path != "/etc/resolv.conf" && errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 2 || fields[0] != "nameserver" {
				continue
			}
			ip, err := netip.ParseAddr(fields[1])
			if err != nil {
				return fmt.Errorf("%s: %w", path, err)
			}
			s.outgoing[ip.Unmap()] = true
		}
	}
	return nil
}
