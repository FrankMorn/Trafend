// Package darwinports lists the sockets waiting for connections on
// macOS: TCP sockets listening and bound UDP sockets, with their
// processes, as lsof reports them. Run as root (the system extension),
// lsof sees every process; as a user, only that user's.
package darwinports

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Socket is one socket waiting for connections or datagrams.
type Socket struct {
	PID      int
	Command  string // the process's short name, as lsof says it
	Protocol string // "tcp" or "udp"
	Local    netip.AddrPort
}

// Loopback: only this computer can reach it.
func (s Socket) Loopback() bool { return s.Local.Addr().IsLoopback() }

// Args are lsof's: TCP sockets listening and UDP sockets, numbers
// only, one field per line (process, command, then per file its type,
// protocol, name and TCP state).
var Args = []string{"-nP", "-w", "-iTCP", "-sTCP:LISTEN", "-iUDP", "-F", "pcftPnT"}

// Parse reads lsof's field output (Args): TCP sockets listening and UDP
// sockets bound to a port and not connected to one peer. Others (UDP
// sockets with no port yet, connected ones) are left out.
func Parse(b []byte) []Socket {
	var out []Socket
	var pid int
	var cmd string
	type file struct{ typ, proto, name, state string }
	var f *file
	flush := func() {
		if f == nil {
			return
		}
		if s, ok := socket(pid, cmd, f.typ, f.proto, f.name, f.state); ok {
			out = append(out, s)
		}
		f = nil
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			continue
		}
		v := line[1:]
		switch line[0] {
		case 'p':
			flush()
			pid, _ = strconv.Atoi(v)
			cmd = ""
		case 'c':
			cmd = v
		case 'f':
			flush()
			f = &file{}
		case 't':
			if f != nil {
				f.typ = v
			}
		case 'P':
			if f != nil {
				f.proto = v
			}
		case 'n':
			if f != nil {
				f.name = v
			}
		case 'T':
			if f != nil && strings.HasPrefix(v, "ST=") {
				f.state = v[3:]
			}
		}
	}
	flush()
	return out
}

// socket is one file's socket, when it waits for connections or
// datagrams.
func socket(pid int, cmd, typ, proto, name, state string) (Socket, bool) {
	if pid <= 0 || strings.Contains(name, "->") {
		return Socket{}, false // connected to one peer
	}
	switch proto {
	case "TCP":
		if state != "" && state != "LISTEN" {
			return Socket{}, false
		}
	case "UDP":
	default:
		return Socket{}, false
	}
	i := strings.LastIndexByte(name, ':')
	if i < 0 {
		return Socket{}, false
	}
	port, err := strconv.ParseUint(name[i+1:], 10, 16)
	if err != nil || port == 0 {
		return Socket{}, false // "*:*": no port yet
	}
	host := strings.TrimSuffix(strings.TrimPrefix(name[:i], "["), "]")
	var a netip.Addr
	if host == "*" {
		a = netip.IPv4Unspecified()
		if typ == "IPv6" {
			a = netip.IPv6Unspecified()
		}
	} else if a, err = netip.ParseAddr(host); err != nil {
		return Socket{}, false
	}
	return Socket{PID: pid, Command: cmd, Protocol: strings.ToLower(proto), Local: netip.AddrPortFrom(a.Unmap(), uint16(port))}, true
}

// Lister runs lsof at most once per TTL (it can take a while with many
// processes) and keeps the answer.
type Lister struct {
	TTL     time.Duration // 0: 3 seconds
	Timeout time.Duration // 0: 8 seconds
	// Run runs lsof; nil: /usr/sbin/lsof (tests replace it).
	Run func(ctx context.Context) ([]byte, error)

	mu    sync.Mutex
	at    time.Time
	socks []Socket
}

// Sockets are the sockets now (at most TTL old), and when they were read.
func (l *Lister) Sockets() ([]Socket, time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	ttl := l.TTL
	if ttl == 0 {
		ttl = 3 * time.Second
	}
	if !l.at.IsZero() && time.Since(l.at) < ttl {
		return l.socks, l.at
	}
	timeout := l.Timeout
	if timeout == 0 {
		timeout = 8 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	run := l.Run
	if run == nil {
		run = lsof
	}
	b, err := run(ctx)
	var exit *exec.ExitError
	if err != nil && (ctx.Err() != nil || !errors.As(err, &exit)) {
		// timed out or could not run: keep the last list, try again after TTL
		// (lsof exits 1 when it finds nothing: that is an answer)
		l.at = time.Now()
		return l.socks, l.at
	}
	l.socks, l.at = Parse(b), time.Now()
	return l.socks, l.at
}

func lsof(ctx context.Context) ([]byte, error) {
	return exec.CommandContext(ctx, "/usr/sbin/lsof", Args...).Output()
}
