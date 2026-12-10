//go:build !windows

package dns

func windowsDNS() (servers, search []string) { return nil, nil }
