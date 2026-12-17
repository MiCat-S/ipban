package main

import (
	"net/netip"
	"testing"
	"time"
)

func TestRank(t *testing.T) {
	prefixes := []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("192.0.2.0/26"),
		netip.MustParsePrefix("192.0.2.64/26"),
		netip.MustParsePrefix("2001:db8::/32"),
	}
	now := time.Now()
	hits := map[netip.Addr]activity{
		netip.MustParseAddr("192.0.2.3"):   {3, now.Add(-time.Minute)},
		netip.MustParseAddr("192.0.2.4"):   {2, now},
		netip.MustParseAddr("192.0.2.66"):  {5, now},
		netip.MustParseAddr("192.0.2.200"): {1, now},
		netip.MustParseAddr("2001:db8::1"): {9, now},
		netip.MustParseAddr("203.0.113.1"): {30, now},
	}
	rows := rank(prefixes, hits, 3)
	if len(rows) != 3 || rows[0].prefix != prefixes[3] || rows[1].prefix != prefixes[1] || rows[2].prefix != prefixes[2] {
		t.Fatal(rows)
	}
	row := rows[1]
	if row.sources != 2 || row.packets != 5 || row.last != now || row.representative.String() != "192.0.2.3" {
		t.Fatal(row)
	}
}

func TestCleanOperator(t *testing.T) {
	for input, want := range map[string]string{
		"123 | ZZ | example | date |  Example Network  ": "Example Network",
		"123 | ZZ | example | date | A\x1b\n\t\u202eB":   "AB",
		"123 | ZZ | example | date | \t":                 "-",
		"invalid":                                        "-",
	} {
		if got := cleanOperator(input); got != want {
			t.Errorf("%q: got %q, want %q", input, got, want)
		}
	}
}

func TestTopArgs(t *testing.T) {
	for input, want := range map[string]int{"": 10, "2": 2, "0": 0, "-1": 0, "test": 0} {
		args := []string{"top"}
		if input != "" {
			args = append(args, input)
		}
		req, err := parse(args)
		if (want == 0) != (err != nil) || err == nil && req.limit != want {
			t.Errorf("%q: %v %v", input, req, err)
		}
	}
}
