package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"
)

const dropPath = stateDir + "/drop.json"
const attemptPath = stateDir + "/drop.attempt"

// Retain the original feeds including their timestamps and attribution.
type dropData struct {
	Updated  time.Time
	V4, V6   string
	networks []netip.Prefix
}

func parseFeed(text string, version, minimum, widest int) ([]netip.Prefix, error) {
	var prefixes []netip.Prefix
	seen := map[netip.Prefix]bool{}
	scan := bufio.NewScanner(strings.NewReader(text))
	for scan.Scan() {
		if strings.TrimSpace(scan.Text()) == "" {
			continue
		}
		var row struct{ CIDR string }
		if err := json.Unmarshal(scan.Bytes(), &row); err != nil {
			return nil, err
		}
		if row.CIDR == "" {
			continue
		} // Feed metadata.
		prefix, err := netip.ParsePrefix(row.CIDR)
		if err != nil || prefix != prefix.Masked() || prefix.Addr().Is4() != (version == 4) || prefix.Bits() < widest || !publicIP(prefix.Addr()) {
			return nil, fmt.Errorf(msg("drop_invalid"), version, row.CIDR)
		}
		if !seen[prefix] {
			prefixes = append(prefixes, prefix)
			seen[prefix] = true
		}
	}
	if err := scan.Err(); err != nil {
		return nil, err
	}
	if len(prefixes) < minimum {
		return nil, fmt.Errorf(msg("drop_short"), version, len(prefixes))
	}
	return prefixes, nil
}

func (data *dropData) parse() error {
	v4, err := parseFeed(data.V4, 4, 500, 8)
	if err != nil {
		return err
	}
	v6, err := parseFeed(data.V6, 6, 20, 19)
	if err != nil {
		return err
	}
	data.networks = append(v4, v6...)
	return nil
}

func cachedDrop() (*dropData, error) {
	raw, err := os.ReadFile(dropPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	data := new(dropData)
	if err = json.Unmarshal(raw, data); err != nil {
		return nil, err
	}
	if err = data.parse(); err != nil {
		return nil, err
	}
	return data, nil
}

func downloadFeed(version int) (string, error) {
	url := fmt.Sprintf("https://www.spamhaus.org/drop/drop_v%d.json", version)
	client := http.Client{Timeout: 30 * time.Second}
	res, err := client.Get(url)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s: %s", url, res.Status)
	}
	raw, err := io.ReadAll(res.Body)
	return string(raw), err
}

func downloadDrop() (*dropData, error) {
	if err := os.WriteFile(attemptPath, []byte(time.Now().Format(time.RFC3339)), 0600); err != nil {
		return nil, err
	}
	v4, err := downloadFeed(4)
	if err != nil {
		return nil, err
	}
	v6, err := downloadFeed(6)
	if err != nil {
		return nil, err
	}
	data := &dropData{Updated: time.Now(), V4: v4, V6: v6}
	if err = data.parse(); err != nil {
		return nil, err
	}
	return data, nil
}

func lastAttempt() (time.Time, error) {
	info, err := os.Stat(attemptPath)
	if errors.Is(err, os.ErrNotExist) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	return info.ModTime(), nil
}

func dropDelay(data *dropData, attempt time.Time) time.Duration {
	next := attempt.Add(time.Hour)
	if data != nil && !attempt.After(data.Updated) {
		next = data.Updated.Add(24*time.Hour + rand.N(time.Hour))
	}
	return time.Until(next)
}

const createDrop = `create table inet ipban_drop
add set inet ipban_drop uplinks { type ifname; }
add set inet ipban_drop deny4 { type ipv4_addr; flags interval; auto-merge; }
add set inet ipban_drop deny6 { type ipv6_addr; flags interval; auto-merge; }
add set inet ipban_drop allow4 { type ipv4_addr; flags interval; auto-merge; }
add set inet ipban_drop allow6 { type ipv6_addr; flags interval; auto-merge; }
add set inet ipban_drop login4 { type ipv4_addr; }
add set inet ipban_drop login6 { type ipv6_addr; }
add chain inet ipban_drop ipban_in { type filter hook prerouting priority -150; policy accept; }
`

// Count separately. If the dynamic set is full nft stops the current rule,
// so the terminating drop must always be in its own rule. Insert ahead of
// the original v0.2 rules to preserve their counters during an upgrade.
func dropRules(script *strings.Builder, sets map[string]*nftSet) {
	if sets == nil {
		script.WriteString(createDrop)
	}
	for _, f := range []struct{ version, proto string }{{"4", "ip"}, {"6", "ip6"}} {
		hitSet := "hits" + f.version
		if sets[hitSet] != nil {
			continue
		}
		addr := f.proto + " saddr"
		match := fmt.Sprintf("inet ipban_drop ipban_in iifname @uplinks ct state new ct direction original %[1]s != @allow%[2]s %[1]s != @login%[2]s %[1]s @deny%[2]s", addr, f.version)
		if sets == nil {
			fmt.Fprintf(script, "add rule %s counter drop\n", match)
		}
		// A weekday key cannot roll over while an earlier week is still alive.
		fmt.Fprintf(script, "add set inet ipban_drop %s { typeof %s . meta day; flags dynamic,timeout; timeout 6d; size 65536; }\n", hitSet, addr)
		fmt.Fprintf(script, "insert rule %s update @%s { %s . meta day counter }\n", match, hitSet, addr)
	}
}
func replaceNetworks(script *strings.Builder, name string, prefixes []netip.Prefix) {
	values := map[string][]string{}
	for _, p := range prefixes {
		f := family(p.Addr())
		values[f] = append(values[f], p.String())
	}
	for _, f := range []string{"4", "6"} {
		fmt.Fprintf(script, "flush set inet ipban_drop %s%s\n", name, f)
		if len(values[f]) > 0 {
			fmt.Fprintf(script, "add element inet ipban_drop %s%s { %s }\n", name, f, strings.Join(values[f], ","))
		}
	}
}

// Apply list updates and exceptions together. The directory lock also covers
// allow/disallow in the CLI, so a concurrent update cannot drop an exception.
func (d *daemon) syncDrop(data *dropData, replace bool) error {
	dir, err := lockState()
	if err != nil {
		return err
	}
	defer dir.Close()
	sets, err := ownedTable("ipban_drop")
	if err != nil {
		return err
	}
	if !d.cfg.spamhaus {
		if sets != nil {
			return batch("delete table inet ipban_drop\n")
		}
		return nil
	}
	if data == nil {
		return nil
	}
	wan, err := uplinks()
	if err != nil {
		return err
	}
	var script strings.Builder
	dropRules(&script, sets)
	if sets == nil || replace {
		state, err := readState()
		if err != nil {
			return err
		}
		replaceNetworks(&script, "deny", data.networks)
		replaceNetworks(&script, "allow", state.Allow)
	}
	script.WriteString("flush set inet ipban_drop uplinks\nflush set inet ipban_drop login4\nflush set inet ipban_drop login6\n")
	for dev := range wan {
		fmt.Fprintf(&script, "add element inet ipban_drop uplinks { %q }\n", dev)
	}
	for ip := range d.ssh.logins {
		fmt.Fprintf(&script, "add element inet ipban_drop login%s { %s }\n", family(ip), ip)
	}
	if err = batch(script.String()); err != nil {
		return err
	}
	if sets == nil || replace {
		n4, n6 := data.counts()
		log.Print(msg("drop_loaded", n4, n6))
	}
	return nil
}

func (data *dropData) counts() (int, int) {
	n4 := 0
	for _, p := range data.networks {
		if p.Addr().Is4() {
			n4++
		}
	}
	return n4, len(data.networks) - n4
}

func (d *daemon) installDrop(data *dropData) error {
	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}
	if err = os.WriteFile(dropPath+".new", raw, 0600); err != nil {
		return err
	}
	if err = d.syncDrop(data, true); err != nil {
		return errors.Join(err, os.Remove(dropPath+".new"))
	}
	if err = os.Rename(dropPath+".new", dropPath); err != nil {
		return err
	}
	d.drop = data
	return nil
}

type dropResult struct {
	data *dropData
	err  error
}

func (d *daemon) startDrop() (time.Duration, error) {
	if !d.cfg.spamhaus {
		return 0, d.syncDrop(nil, false)
	}
	data, err := cachedDrop()
	if err != nil {
		log.Print(msg("drop_failed", err))
	}
	d.drop = data
	if err = d.syncDrop(data, true); err != nil {
		return 0, err
	}
	attempt, err := lastAttempt()
	if err != nil {
		return 0, err
	}
	return dropDelay(data, attempt), nil
}
