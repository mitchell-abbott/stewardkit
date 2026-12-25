//go:build !unix

package sweepreceipt

import "testing"

func makeSpecTestFIFO(t *testing.T, _ string) bool {
	t.Helper()
	return false
}
