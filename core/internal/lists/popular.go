package lists

import (
	_ "embed"
	"strings"
	"sync"
)

//go:embed popular.txt
var popularTxt string

var popularSet = sync.OnceValue(func() map[string]bool {
	m := make(map[string]bool, 10_000)
	for _, l := range strings.Split(popularTxt, "\n") {
		l = strings.TrimSpace(l)
		if l != "" && l[0] != '#' {
			m[l] = true
		}
	}
	return m
})

// popular reports whether d is one of the most popular sites, or its www.
// name. Only the site itself counts: a user's page on a popular host
// (someone.weebly.com) is not popular.
func popular(d string) bool {
	return popularSet()[strings.TrimPrefix(d, "www.")]
}

// Popular reports one of the 10,000 most popular sites (or its www. name).
func Popular(d string) bool { return popular(d) }
