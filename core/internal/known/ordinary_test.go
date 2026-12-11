package known

import "testing"

func TestBrowser(t *testing.T) {
	for p, want := range map[string]bool{
		`C:\Program Files\Google\Chrome\Application\chrome.exe`:        true,
		"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome": true,
		"/Applications/Safari.app/Contents/MacOS/Safari":               true,
		"/Applications/Slack.app/Contents/MacOS/Slack":                 false,
	} {
		if Browser(p) != want {
			t.Errorf("%s: %v", p, !want)
		}
	}
}
