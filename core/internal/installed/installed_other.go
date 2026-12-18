//go:build !windows

package installed

// Signed is only known on Windows.
func Signed(signer, path string) bool { return false }
