package main

import "testing"

func TestToastHost(t *testing.T) {
	for in, want := range map[string]string{
		"nw-umwatson.events.data.microsoft.com": "…events.data.microsoft.com",
		"api.anthropic.com":                     "api.anthropic.com",
	} {
		if got := toastHost(in); got != want {
			t.Errorf("toastHost(%q) = %q, want %q", in, got, want)
		}
	}
}
