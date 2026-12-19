package main

import "testing"

func TestLead(t *testing.T) {
	for host, want := range map[string]bool{
		"telemetry.example.com":              true,
		"http-intake.logs.us5.datadoghq.com": true,
		"o33249.ingest.us.sentry.io":         true,
		"crash2.example.net":                 true,
		"api.mixpanel.com":                   true,
		"example.com":                        false, // the site itself
		"stats.com":                          false,
		"www.example.com":                    false,
		"login.example.com":                  false,
		"10.0.0.1":                           false,
	} {
		if got := Lead(host); got != want {
			t.Errorf("Lead(%q) = %v, want %v", host, got, want)
		}
	}
}
