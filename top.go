package main

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

type activity struct {
	packets uint64
	last    time.Time
}

type networkRow struct {
	prefix netip.Prefix
	activity
	sources        int
	representative netip.Addr
	operator       string
}

func readHits(set *nftSet, now time.Time, totals map[netip.Addr]activity) error {
	if set.Elem == nil {
		return nil
	}
	var items []struct {
		Elem struct {
			// Only the first component is needed: combine weekdays for the same IP.
			Val     struct{ Concat [1]netip.Addr }
			Expires int64
			Counter *counter
		}
	}
	if err := json.Unmarshal(set.Elem, &items); err != nil {
		return err
	}
	if len(items) >= set.Size {
		fmt.Fprintln(os.Stderr, msg("top_full"))
	}
	for _, item := range items {
		e := item.Elem
		ip := e.Val.Concat[0]
		if !ip.IsValid() || e.Counter == nil {
			return fmt.Errorf(msg("missing_counter"), set.Name)
		}
		hit := totals[ip]
		hit.packets += e.Counter.Packets
		last := now.Add(-time.Duration(set.Timeout-e.Expires) * time.Second)
		if last.After(hit.last) {
			hit.last = last
		}
		totals[ip] = hit
	}
	return nil
}

// Use the original CIDRs from the feed. nft auto-merge may combine adjacent
// networks which have different operators. Choose the most specific match.
func rank(prefixes []netip.Prefix, totals map[netip.Addr]activity, limit int) []networkRow {
	networks := make(map[netip.Prefix]bool, len(prefixes))
	for _, prefix := range prefixes {
		networks[prefix] = true
	}
	rows := map[netip.Prefix]networkRow{}
	for ip, hit := range totals {
		for bits := ip.BitLen(); bits >= 0; bits-- {
			prefix := netip.PrefixFrom(ip, bits).Masked()
			if !networks[prefix] {
				continue
			}
			row := rows[prefix]
			row.prefix = prefix
			row.sources++
			row.packets += hit.packets
			if hit.last.After(row.last) {
				row.last = hit.last
			}
			best := totals[row.representative].packets
			if hit.packets > best || (hit.packets == best && ip.Less(row.representative)) {
				row.representative = ip
			}
			rows[prefix] = row
			break
		}
	}
	ranked := slices.Collect(maps.Values(rows))
	slices.SortFunc(ranked, func(a, b networkRow) int {
		if n := cmp.Compare(b.packets, a.packets); n != 0 {
			return n
		}
		return a.prefix.Addr().Compare(b.prefix.Addr())
	})
	return ranked[:min(limit, len(ranked))]
}

func originName(ip netip.Addr) string {
	if ip.Is4() {
		b := ip.As4()
		return fmt.Sprintf("%d.%d.%d.%d.origin.asn.cymru.com.", b[3], b[2], b[1], b[0])
	}
	var name strings.Builder
	bytes := ip.As16()
	for i := len(bytes) - 1; i >= 0; i-- {
		fmt.Fprintf(&name, "%x.%x.", bytes[i]&15, bytes[i]>>4)
	}
	return name.String() + "origin6.asn.cymru.com."
}

func operatorName(ctx context.Context, ip netip.Addr) string {
	rr, err := net.DefaultResolver.LookupTXT(ctx, originName(ip))
	if err != nil || len(rr) == 0 {
		return "-"
	}
	first, _, ok := strings.Cut(rr[0], "|")
	numbers := strings.Fields(first)
	if !ok || len(numbers) == 0 {
		return "-"
	}
	asn, err := strconv.ParseUint(numbers[0], 10, 32)
	if err != nil {
		return "-"
	}
	names, err := net.DefaultResolver.LookupTXT(ctx, fmt.Sprintf("AS%d.asn.cymru.com.", asn))
	if err != nil || len(names) == 0 {
		return "-"
	}
	return cleanOperator(names[0])
}

func cleanOperator(record string) string {
	fields := strings.SplitN(record, "|", 5)
	if len(fields) != 5 {
		return "-"
	}
	name := strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, fields[4])
	if name = strings.TrimSpace(name); name == "" {
		return "-"
	}
	return name
}

func lookupOperators(rows []networkRow) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	jobs := make(chan int, len(rows))
	for i := range rows {
		jobs <- i
	}
	close(jobs)
	var wg sync.WaitGroup
	for range min(len(rows), 10) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				rows[i].operator = operatorName(ctx, rows[i].representative)
			}
		}()
	}
	wg.Wait()
}

func top(cfg config, limit int) error {
	if !cfg.spamhaus {
		fmt.Println(msg("top_off"))
		return nil
	}
	data, err := cachedDrop()
	if err != nil {
		return err
	}
	sets, err := ownedTable("ipban_drop")
	if err != nil {
		return err
	}
	if data == nil || sets["hits4"] == nil || sets["hits6"] == nil {
		fmt.Println(msg("drop_unavailable"))
		return nil
	}
	totals := map[netip.Addr]activity{}
	for _, name := range []string{"hits4", "hits6"} {
		items, err := nftRead("list", "set", "inet", "ipban_drop", name)
		if err != nil {
			return err
		}
		for _, item := range items {
			if item.Set != nil {
				if err = readHits(item.Set, time.Now(), totals); err != nil {
					return err
				}
			}
		}
	}
	ranked := rank(data.networks, totals, limit)
	if len(ranked) == 0 {
		fmt.Println(msg("top_empty"))
		return nil
	}
	lookupOperators(ranked)
	rows := [][]string{strings.Split(msg("top_header"), "\t")}
	for _, entry := range ranked {
		rows = append(rows, []string{entry.prefix.String(), strconv.FormatUint(entry.packets, 10), strconv.Itoa(entry.sources), entry.last.Format(time.RFC3339), entry.operator})
	}
	printRows(rows)
	return nil
}
