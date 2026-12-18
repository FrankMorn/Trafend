//go:build !darwin

package privacy

// CodeSign is only read on macOS; Windows has its own (winfw.FileInfo).
func CodeSign(string) (signer, product, company string) { return "", "", "" }
