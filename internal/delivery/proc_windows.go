//go:build windows

package delivery

func isExecutableByCurrentUser(_ string) bool {
	return true
}
