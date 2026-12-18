package lists

// Exempt reports a domain Trafend keeps unblocked: a fix, or a site the
// user let through (itself or a parent). Other blocking than the lists
// (telemetry) honours it too.
func (l *Lists) Exempt(domain string) bool {
	for _, d := range parents(domain) {
		if l.fixes[d] || l.isUserAllowed(d) {
			return true
		}
	}
	return false
}
