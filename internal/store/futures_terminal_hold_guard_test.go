package store

import (
	"strings"
	"testing"
)

func TestFuturesHeldSQLPreservesTerminalClosureV1(t *testing.T) {
	// Source-only regression: the current DB row guard, not a stale
	// caller object or status string, must protect the terminal key.
	// No native SQL, transaction or database is exercised by this test.
	want := "WHERE id=$1 AND user_id=$2 AND market=$3\nAND NOT COALESCE((state -> $5::text) ? 'terminalClosure', false)"
	if !strings.HasSuffix(markFuturesHeldSQL, want) {
		t.Fatal("generic Futures hold must refuse a persisted terminal key on the current row")
	}
}
