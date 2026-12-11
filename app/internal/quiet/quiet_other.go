//go:build !windows && !(darwin && cgo)

package quiet

func Reason() string { return "" }
