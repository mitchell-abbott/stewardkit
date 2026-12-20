//go:build unix

package checkbar

import (
	"syscall"
	"testing"
)

func makeTestFIFO(t *testing.T, p string) bool {
	t.Helper()
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Fatalf("syscall.Mkfifo(%q): %v", p, err)
	}
	return true
}
