package main

import (
	"testing"
	"time"
)

func TestShortGap(t *testing.T) {
	for d, want := range map[time.Duration]string{
		31 * time.Second:                       "31 秒",
		299*time.Second + 600*time.Millisecond: "5:00",
		301 * time.Second:                      "5:01",
		2*time.Hour + 10*time.Minute:           "2 小时",
		72 * time.Hour:                         "3 天",
	} {
		if got := shortGap(d); got != want {
			t.Errorf("shortGap(%v) = %q, want %q", d, got, want)
		}
	}
}
