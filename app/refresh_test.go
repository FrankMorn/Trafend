package main

import (
	"testing"
	"time"
)

func TestPageEvery(t *testing.T) {
	for _, c := range []struct {
		page    string
		focused bool
		want    time.Duration
	}{
		{"home", true, 0}, {"log", true, 0}, {"home", false, 15 * time.Second},
		{"privacy", true, 30 * time.Second}, {"privacy", false, time.Minute},
	} {
		if d := pageEvery(c.page, c.focused); d != c.want {
			t.Errorf("%s focused=%v: %v, want %v", c.page, c.focused, d, c.want)
		}
	}
}

// Loading a page answers both kinds of news and starts the wait again.
func TestRefreshPageClearsNews(t *testing.T) {
	st := &state{}
	st.r.dirty, st.r.news = true, true
	st.r.apps = nil
	st.route.page = "none"
	st.refreshPage()
	if st.r.dirty || st.r.news || time.Since(st.refreshed) > time.Minute {
		t.Fatalf("dirty=%v news=%v refreshed=%v", st.r.dirty, st.r.news, st.refreshed)
	}
}
