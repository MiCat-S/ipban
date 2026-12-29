package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOwnedTableQueriesOnlyNamedTables(t *testing.T) {
	dir := t.TempDir()
	// The test nft rejects global queries, as on machines where listing
	// all tables would exceed the memory available to the daemon.
	const nft = `#!/bin/sh
case "$*" in
  "-jn list table inet ipban")
    echo '{"nftables":[{"chain":{"name":"ipban_pre"}},{"rule":{"chain":"ipban_pre"}},{"rule":{"chain":"ipban_pre"}},{"rule":{"chain":"ipban_pre"}},{"rule":{"chain":"ipban_pre"}},{"chain":{"name":"ipban_out"}},{"rule":{"chain":"ipban_out"}},{"rule":{"chain":"ipban_out"}},{"set":{"name":"ban4"}},{"set":{"name":"ban6"}}]}' ;;
  "-jn list table inet ipban_scan") exit 1 ;;
  "-c create table inet ipban_scan") exit 0 ;;
  "-jn -t list table inet ipban_drop") echo '{"nftables":[{"table":{"name":"ipban_drop"}}]}' ;;
  "-jn list table inet unreadable") echo "read denied" >&2; exit 1 ;;
  *) exit 2 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "nft"), []byte(nft), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	if sets, err := ownedTable("ipban"); err != nil || sets["ban4"] == nil || sets["ban6"] == nil {
		t.Fatalf("owned table: %v, %v", sets, err)
	}
	if sets, err := ownedTable("ipban_scan"); err != nil || sets != nil {
		t.Fatalf("missing table: %v, %v", sets, err)
	}
	if _, err := ownedTable("ipban_drop"); err == nil || err.Error() != fmt.Sprintf(msg("foreign"), "ipban_drop") {
		t.Fatalf("foreign table: %v", err)
	}
	if _, err := ownedTable("unreadable"); err == nil || !strings.Contains(err.Error(), "read denied") {
		t.Fatalf("lost table read failure: %v", err)
	}
}
