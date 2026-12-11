package known

import "strings"

// Ordinary apps upload a lot, and keep going to new places, for plain
// reasons: browsers, sync, meetings, chat, developer tools, games and
// streaming (by executable name).

// exeBase is the executable's name without folder or .exe, lowercased.
func exeBase(path string) string {
	base := strings.ToLower(path)
	if i := strings.LastIndexAny(base, `\/`); i >= 0 {
		base = base[i+1:]
	}
	return strings.TrimSuffix(base, ".exe")
}

// Ordinary reports an app that uploads a lot or roams for plain reasons.
func Ordinary(name, path string) bool {
	if ac().ordinary[exeBase(path)] || ac().ordinary[strings.ToLower(name)] {
		return true
	}
	for _, w := range ac().OrdinaryNames {
		if strings.Contains(name, w) {
			return true
		}
	}
	return false
}

// Desktop reports an app with a life of its own once started (a browser,
// a chat app, an editor): what it does is not the doing of whatever
// started it.
func Desktop(path string) bool { return ac().desktop[exeBase(path)] }

// Browser reports a web browser, by its executable.
func Browser(path string) bool { return ac().browsers[exeBase(path)] }
