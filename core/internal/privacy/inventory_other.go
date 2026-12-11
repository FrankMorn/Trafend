//go:build !windows && !darwin

package privacy

// ReadSystem is not written for this platform yet: the check then relies
// on the apps Trafend has seen and on network behaviour.
func ReadSystem() System { return System{} }
