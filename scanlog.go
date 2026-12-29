package main

import (
	"bufio"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

const scanLogPath = stateDir + "/scan.log"
const scanLogSize = 8 << 20

// The destination port belongs to this host. The address is the remote peer.
type scanHistory map[netip.AddrPort]int64

func (h scanHistory) appendLog(path string, changed []netip.AddrPort, counts map[netip.Addr]int) error {
	if len(changed) == 0 {
		return nil
	}
	info, err := os.Stat(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if info != nil && info.Size() >= scanLogSize {
		if err := os.Rename(path, path+".1"); err != nil {
			return err
		}
	}
	var lines strings.Builder
	for _, pair := range changed {
		seen := time.Unix(h[pair], 0).UTC().Format(time.RFC3339)
		fmt.Fprintf(&lines, "%s\t%s\t%d\t%d\n", seen, pair.Addr(), pair.Port(), counts[pair.Addr()])
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = f.WriteString(lines.String())
	return errors.Join(err, f.Close())
}

func (h scanHistory) restore(path string, now time.Time, window time.Duration) (bool, error) {
	found := false
	var result error
	// A restart right after rotation still needs the preceding window.
	for _, name := range []string{path + ".1", path} {
		f, err := os.Open(name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			result = errors.Join(result, err)
			continue
		}
		found = true
		err = h.read(f, now.Add(-window).Unix(), now.Unix())
		result = errors.Join(result, err, f.Close())
	}
	return found, result
}

func (h scanHistory) read(f *os.File, cutoff, now int64) error {
	input := bufio.NewScanner(f)
	var invalid int
	for input.Scan() {
		fields := strings.Split(input.Text(), "\t")
		if len(fields) != 4 {
			invalid++
			continue
		}
		stamp, err := time.Parse(time.RFC3339, fields[0])
		if err != nil {
			invalid++
			continue
		}
		seen := stamp.Unix()
		if seen <= cutoff || seen > now {
			continue
		}
		ip, ipErr := netip.ParseAddr(fields[1])
		port, portErr := strconv.ParseUint(fields[2], 10, 16)
		if ipErr != nil || portErr != nil || !publicIP(ip) {
			invalid++
			continue
		}
		// Counts are for the reader. Recompute them from unexpired pairs.
		pair := netip.AddrPortFrom(ip, uint16(port))
		h[pair] = max(h[pair], seen)
	}
	if invalid != 0 {
		return errors.Join(input.Err(), fmt.Errorf(msg("scan_log_invalid"), f.Name(), invalid))
	}
	return input.Err()
}
