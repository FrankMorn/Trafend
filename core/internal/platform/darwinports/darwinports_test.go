package darwinports

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestParse(t *testing.T) {
	// captured on a Mac as a user (lsof -F pcftPnT, trimmed)
	b, err := os.ReadFile("testdata/lsof.txt")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, s := range Parse(b) {
		got[fmt.Sprintf("%d %s %s %s", s.PID, s.Command, s.Protocol, s.Local)] = true
	}
	for _, want := range []string{
		"997 rapportd tcp 0.0.0.0:49608",
		"997 rapportd tcp [::]:49608",
		"997 rapportd udp [::]:3722",
		"1131 ControlCenter tcp 0.0.0.0:7000", // AirPlay receiver
		"1131 ControlCenter tcp [::]:5000",
		"1549 Google Chrome Helper (Aperitif) udp 0.0.0.0:59684",
		"1549 Google Chrome Helper (Aperitif) udp [::]:5353",
		"4519 2.1.353 tcp 127.0.0.1:55983",
	} {
		if !got[want] {
			t.Errorf("missing %q", want)
		}
	}
	for k := range got {
		for _, bad := range []string{"identityservicesd", "sharingd", "->", ":0 "} {
			if strings.Contains(k, bad) {
				t.Errorf("should be left out: %q", k)
			}
		}
	}
}

func TestParseForms(t *testing.T) {
	// IPv6 addresses as lsof writes them, a TCP socket not listening,
	// a zone, an IPv4-mapped address
	in := "p10\ncsshd\nf3\ntIPv6\nPTCP\nn[::1]:22\nTST=LISTEN\n" +
		"f4\ntIPv6\nPTCP\nn[fe80::1%lo0]:631\nTST=LISTEN\n" +
		"f5\ntIPv4\nPTCP\nn10.0.0.2:22\nTST=ESTABLISHED\n" +
		"f6\ntIPv6\nPUDP\nn[::ffff:10.0.0.2]:9\n" +
		"p11\ncx\nf1\ntIPv4\nPTCP\nn*:8080\n"
	var got []string
	for _, s := range Parse([]byte(in)) {
		got = append(got, fmt.Sprintf("%d %s %s %v", s.PID, s.Protocol, s.Local, s.Loopback()))
	}
	want := []string{"10 tcp [::1]:22 true", "10 tcp [fe80::1%lo0]:631 false", "10 udp 10.0.0.2:9 false", "11 tcp 0.0.0.0:8080 false"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
}

func TestLister(t *testing.T) {
	runs := 0
	out, fail := []byte("p1\ncx\nf1\ntIPv4\nPTCP\nn*:80\nTST=LISTEN\n"), error(nil)
	l := &Lister{TTL: time.Hour, Run: func(context.Context) ([]byte, error) { runs++; return out, fail }}
	if s, _ := l.Sockets(); len(s) != 1 {
		t.Fatalf("sockets: %v", s)
	}
	l.Sockets()
	if runs != 1 {
		t.Errorf("cached: %d runs", runs)
	}
	// a failure keeps the last list
	l.at, out, fail = time.Time{}, nil, errors.New("no lsof")
	if s, _ := l.Sockets(); len(s) != 1 {
		t.Errorf("after a failure: %v", s)
	}
	// lsof exits 1 when nothing listens: an empty list
	l.at, fail = time.Time{}, &exec.ExitError{}
	if s, _ := l.Sockets(); len(s) != 0 {
		t.Errorf("nothing listens: %v", s)
	}
}
