package sysicon

import "strings"

// NormName lowercases and drops spaces, dots and a leading vendor word, so
// "Microsoft Word" and "Word", "zoom.us" and "Zoom" meet.
func NormName(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	for _, v := range []string{"microsoft ", "google ", "apple ", "adobe ", "tencent "} {
		s = strings.TrimPrefix(s, v)
	}
	return strings.NewReplacer(" ", "", ".", "", "-", "", "_", "").Replace(s)
}
