package known

import "testing"

func TestPublisher(t *testing.T) {
	for _, s := range []string{"Docker Inc", "Google LLC", "Microsoft Corporation", "Zoom Communications, Inc.",
		"Valve Corp.", "JetBrains s.r.o.", "Tencent Technology (Shenzhen) Company Limited", "Spotify AB"} {
		if !Publisher(s) {
			t.Errorf("%q (%s) not known", s, NormPublisher(s))
		}
	}
	for _, s := range []string{"", "Inc.", "Xq Zzyzx Unheard Of Ltd"} {
		if Publisher(s) {
			t.Errorf("%q known", s)
		}
	}
}
