package known

import (
	_ "embed"
	"strings"
	"sync"
	"unicode"
)

// publishers.txt: who publishes software through winget's community
// repository (scripts/winget-publishers.sh), normalized as winget does.
//
//go:embed publishers.txt
var publishersTxt string

var publishers = sync.OnceValue(func() map[string]bool {
	m := map[string]bool{}
	for _, l := range strings.Split(publishersTxt, "\n") {
		if l = strings.TrimSpace(l); l != "" && l[0] != '#' {
			m[l] = true
		}
	}
	return m
})

// legal words winget leaves out of a publisher's name
var legal = map[string]bool{
	"inc": true, "incorporated": true, "llc": true, "ltd": true, "limited": true, "corp": true,
	"corporation": true, "co": true, "company": true, "gmbh": true, "ag": true, "sa": true,
	"sas": true, "sarl": true, "srl": true, "sro": true, "bv": true, "nv": true, "oy": true,
	"ab": true, "as": true, "aps": true, "plc": true, "pty": true, "pte": true, "kk": true,
	"kg": true, "spa": true, "lp": true, "llp": true, "the": true,
}

// normPublisher writes a signer's name the way winget writes publishers:
// lower case, no punctuation, spaces or legal words ("Docker, Inc." → docker).
// A part in brackets (a city) goes too.
func normPublisher(s string) string {
	var b strings.Builder
	depth := 0
	word := []rune{}
	flush := func() {
		if w := string(word); w != "" && !legal[w] {
			b.WriteString(w)
		}
		word = word[:0]
	}
	for _, r := range strings.ToLower(s) {
		switch {
		case r == '(' || r == '（':
			flush()
			depth++
		case r == ')' || r == '）':
			depth = max(0, depth-1)
		case depth > 0:
		case r == '.':
			// s.r.o., u.s.: dots join letters
		case unicode.IsLetter(r) || unicode.IsDigit(r):
			word = append(word, r)
		default:
			flush()
		}
	}
	flush()
	return b.String()
}

// Publisher reports whether signer, the name on a program's signature,
// publishes software through winget: the same name, or a known one
// followed by more words ("Zoom Communications" → zoom).
func Publisher(signer string) bool {
	n := normPublisher(signer)
	if len([]rune(n)) < 3 {
		return false
	}
	if publishers()[n] {
		return true
	}
	for i := range n {
		if i >= 4 && publishers()[n[:i]] {
			return true
		}
	}
	return false
}
