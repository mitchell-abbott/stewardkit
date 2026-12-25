//go:build unix

package sweepreceipt

import (
	"syscall"
	"testing"
)

func makeSpecTestFIFO(t *testing.T, p string) bool {
	t.Helper()
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Fatalf("syscall.Mkfifo(%q): %v", p, err)
	}
	return true
}
