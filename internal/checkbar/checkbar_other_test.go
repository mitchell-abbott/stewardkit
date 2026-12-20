//go:build !unix

package checkbar

import "testing"

func makeTestFIFO(t *testing.T, _ string) bool {
	t.Helper()
	return false
}
