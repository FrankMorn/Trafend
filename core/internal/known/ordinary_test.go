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

func TestDesktop(t *testing.T) {
	for p, want := range map[string]bool{
		`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`: true, `C:\x\Code.exe`: true, "/usr/bin/git": false,
		`C:\Program Files\nodejs\node.exe`: false, `C:\Users\me\.local\bin\claude.exe`: false, "curl": false,
	} {
		if Desktop(p) != want {
			t.Errorf("Desktop(%s) = %v", p, !want)
		}
	}
}
