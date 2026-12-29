package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"time"
)

const createFirewall = `create table inet ipban
add set inet ipban ban4 { type ipv4_addr; flags timeout; counter; }
add set inet ipban ban6 { type ipv6_addr; flags timeout; counter; }
add chain inet ipban ipban_pre { type filter hook prerouting priority -310; policy accept; }
add rule inet ipban ipban_pre ip saddr @ban4 drop
add rule inet ipban ipban_pre ip daddr @ban4 drop
add rule inet ipban ipban_pre ip6 saddr @ban6 drop
add rule inet ipban ipban_pre ip6 daddr @ban6 drop
add chain inet ipban ipban_out { type filter hook output priority -310; policy accept; }
add rule inet ipban ipban_out ip daddr @ban4 drop
add rule inet ipban ipban_out ip6 daddr @ban6 drop
`

func command(input, name string, args ...string) ([]byte, error) {
	cmd := exec.Command(name, args...)
	cmd.Stdin = strings.NewReader(input)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("%s: %w %s", cmd, err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

func batch(script string) error {
	if script == "" {
		return nil
	}
	_, err := command(script, "nft", "-f", "-")
	return err
}

type nftSet struct {
	Name    string
	Timeout int64
	Size    int
	Elem    json.RawMessage
}
type nftItem struct {
	Chain *struct{ Name string }
	Set   *nftSet
	Rule  *struct {
		Chain string
		Expr  []struct{ Counter *counter }
	}
}

func nftRead(args ...string) ([]nftItem, error) {
	out, err := command("", "nft", append([]string{"-jn"}, args...)...)
	if err != nil {
		return nil, err
	}
	var doc struct{ Nftables []nftItem }
	if err = json.Unmarshal(out, &doc); err != nil {
		return nil, fmt.Errorf("nft JSON: %w", err)
	}
	return doc.Nftables, nil
}

// Check our private chains before modifying or removing an existing table.
func ownedTable(name string) (map[string]*nftSet, error) {
	// nft 1.0.6 loads elements from unrelated sets even for "list tables".
	// Read just our table on the five-second polling path.
	args := []string{"list", "table", "inet", name}
	if name == "ipban_drop" {
		// Routine syncs need set definitions, not thousands of statistics entries.
		args = append([]string{"-t"}, args...)
	}
	items, err := nftRead(args...)
	if err != nil {
		// A dry-run create succeeds only for an absent table. Preserve read
		// errors for existing tables without parsing localized nft messages.
		if _, checkErr := command("", "nft", "-c", "create", "table", "inet", name); checkErr == nil {
			return nil, nil
		}
		return nil, err
	}
	sets := map[string]*nftSet{}
	chains := map[string]int{}
	for _, item := range items {
		switch {
		case item.Chain != nil:
			chains[item.Chain.Name] = 0
		case item.Set != nil:
			sets[item.Set.Name] = item.Set
		case item.Rule != nil:
			chains[item.Rule.Chain]++
		}
	}
	// Ownership comes from private chain and set names that persist across
	// versions. New rules and sets can be installed in place.
	switch name {
	case "ipban":
		if chains["ipban_pre"] >= 4 && chains["ipban_out"] >= 2 && sets["ban4"] != nil && sets["ban6"] != nil {
			return sets, nil
		}
	case "ipban_scan":
		if chains["ipban_watch"] >= 2 && chains["ipban_post"] >= 2 && sets["uplinks"] != nil && sets["out4"] != nil && sets["out6"] != nil && sets["syn4"] != nil && sets["syn6"] != nil && sets["ports"] != nil {
			return sets, nil
		}
	case "ipban_drop":
		if chains["ipban_in"] >= 2 && sets["uplinks"] != nil && sets["allow4"] != nil && sets["allow6"] != nil && sets["login4"] != nil && sets["login6"] != nil && sets["deny4"] != nil && sets["deny6"] != nil {
			return sets, nil
		}
	}
	return nil, fmt.Errorf(msg("foreign"), name)
}

type counter struct{ Packets, Bytes uint64 }
type firewallState struct {
	exists bool
	hits   map[netip.Addr]counter
}

func firewall() (firewallState, error) {
	sets, err := ownedTable("ipban")
	live := firewallState{sets != nil, map[netip.Addr]counter{}}
	if err != nil || sets == nil {
		return live, err
	}
	for _, name := range []string{"ban4", "ban6"} {
		set := sets[name]
		if set.Elem == nil {
			continue
		}
		var items []struct {
			Elem struct {
				Val     netip.Addr
				Counter *counter
			}
		}
		if err = json.Unmarshal(set.Elem, &items); err != nil {
			return live, fmt.Errorf("%s: %w", set.Name, err)
		}
		for _, item := range items {
			if !item.Elem.Val.IsValid() || item.Elem.Counter == nil {
				return live, fmt.Errorf(msg("missing_counter"), set.Name)
			}
			live.hits[item.Elem.Val] = *item.Elem.Counter
		}
	}
	return live, nil
}

func family(ip netip.Addr) string {
	if ip.Is4() {
		return "4"
	}
	return "6"
}

func (live firewallState) apply(next, previous state, now time.Time) error {
	var script strings.Builder
	want, old := next.Bans, previous.Bans
	if !slices.Equal(next.Allow, previous.Allow) {
		sets, err := ownedTable("ipban_drop")
		if err != nil {
			return err
		}
		if sets != nil {
			replaceNetworks(&script, "allow", next.Allow)
		}
	}
	if !live.exists {
		script.WriteString(createFirewall)
	}
	// An add of an existing key may silently retain its old timeout. Replace in one transaction.
	for ip := range live.hits {
		b, keep := want[ip]
		if !keep || b.Expires != old[ip].Expires {
			// Re-add before deletion in case the kernel expired it after the snapshot.
			fmt.Fprintf(&script, "add element inet ipban ban%s { %s }\ndelete element inet ipban ban%s { %s }\n", family(ip), ip, family(ip), ip)
			delete(live.hits, ip)
		}
	}
	for ip, b := range want {
		if _, ok := live.hits[ip]; ok {
			continue
		}
		timeout := ""
		if b.Expires > 0 {
			left := b.Expires - now.Unix()
			if left <= 0 {
				continue
			}
			timeout = fmt.Sprintf(" timeout %ds", left)
		}
		fmt.Fprintf(&script, "add element inet ipban ban%s { %s%s }\n", family(ip), ip, timeout)
	}
	return batch(script.String())
}

func cleanup() error {
	var script strings.Builder
	for _, name := range []string{"ipban_drop", "ipban_scan", "ipban"} {
		sets, err := ownedTable(name)
		if err != nil {
			return err
		}
		if sets != nil {
			fmt.Fprintf(&script, "delete table inet %s\n", name)
		}
	}
	return batch(script.String())
}
