// Package tlsmeta reads what a TLS client says in the clear before
// encryption starts: the name it asks for (SNI) and how it speaks TLS,
// summed up as a JA4 fingerprint (github.com/FoxIO-LLC/ja4, the TLS
// client part, which is BSD-3-Clause; this is our own implementation of
// the published format). Nothing is decrypted.
package tlsmeta

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Hello is what a ClientHello reveals.
type Hello struct {
	SNI  string
	ALPN []string
	JA4  string
}

var (
	// ErrIncomplete: the hello goes on in data not seen yet (a hello with
	// post-quantum key shares spans two TCP segments).
	ErrIncomplete = errors.New("tls: incomplete hello")
	// ErrNotTLS: the stream does not start with a TLS handshake.
	ErrNotTLS = errors.New("tls: not a client hello")
)

const (
	extSNI      = 0x0000
	extSigAlgs  = 0x000d
	extALPN     = 0x0010
	extVersions = 0x002b
)

// Parse reads a ClientHello from the start of a TCP stream: b holds the
// first bytes the client sent, possibly in several TLS records.
func Parse(b []byte) (Hello, error) {
	msg, err := handshake(b)
	if err != nil {
		return Hello{}, err
	}
	return parseHello(msg)
}

// handshake joins the TLS records at the start of b into the first
// handshake message, which must be a ClientHello.
func handshake(b []byte) ([]byte, error) {
	var msg []byte
	for {
		if len(b) < 5 {
			if len(b) > 0 && b[0] != 22 {
				return nil, ErrNotTLS
			}
			return nil, ErrIncomplete
		}
		if b[0] != 22 || b[1] != 3 { // handshake, TLS 1.x / SSL 3
			return nil, ErrNotTLS
		}
		n := int(binary.BigEndian.Uint16(b[3:5]))
		if n == 0 || n > 1<<14+2048 {
			return nil, ErrNotTLS
		}
		if len(b) < 5+n {
			msg = append(msg, b[5:]...)
		} else {
			msg = append(msg, b[5:5+n]...)
		}
		if len(msg) >= 4 {
			if msg[0] != 1 {
				return nil, ErrNotTLS
			}
			total := 4 + (int(msg[1])<<16 | int(msg[2])<<8 | int(msg[3]))
			if total > 1<<16 {
				return nil, ErrNotTLS
			}
			if len(msg) >= total {
				return msg[4:total], nil
			}
		}
		if len(b) < 5+n {
			return nil, ErrIncomplete
		}
		b = b[5+n:]
	}
}

type reader struct {
	b   []byte
	bad bool
}

func (r *reader) take(n int) []byte {
	if r.bad || n < 0 || len(r.b) < n {
		r.bad = true
		return nil
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

func (r *reader) u8() int {
	b := r.take(1)
	if b == nil {
		return 0
	}
	return int(b[0])
}

func (r *reader) u16() int {
	b := r.take(2)
	if b == nil {
		return 0
	}
	return int(binary.BigEndian.Uint16(b))
}

func parseHello(msg []byte) (Hello, error) {
	r := &reader{b: msg}
	legacy := r.u16()
	r.take(32)     // random
	r.take(r.u8()) // session ID
	cs := r.take(r.u16())
	r.take(r.u8()) // compression
	if r.bad || len(cs)%2 != 0 {
		return Hello{}, ErrNotTLS
	}
	var ciphers []uint16
	for i := 0; i+1 < len(cs); i += 2 {
		if c := binary.BigEndian.Uint16(cs[i:]); !grease(c) {
			ciphers = append(ciphers, c)
		}
	}
	var h Hello
	var exts, sigs []uint16
	version := uint16(legacy)
	if len(r.b) >= 2 {
		er := &reader{b: r.take(r.u16())}
		for len(er.b) > 0 && !er.bad {
			typ := uint16(er.u16())
			body := &reader{b: er.take(er.u16())}
			if er.bad {
				break
			}
			if grease(typ) {
				continue
			}
			exts = append(exts, typ)
			switch typ {
			case extSNI:
				list := &reader{b: body.take(body.u16())}
				for len(list.b) > 0 && !list.bad {
					kind := list.u8()
					name := list.take(list.u16())
					if kind == 0 && h.SNI == "" && validName(name) {
						h.SNI = strings.ToLower(string(name))
					}
				}
			case extALPN:
				list := &reader{b: body.take(body.u16())}
				for len(list.b) > 0 && !list.bad {
					if p := list.take(list.u8()); len(p) > 0 {
						h.ALPN = append(h.ALPN, string(p))
					}
				}
			case extVersions:
				vs := body.take(body.u8())
				for i := 0; i+1 < len(vs); i += 2 {
					if v := binary.BigEndian.Uint16(vs[i:]); !grease(v) && v > version {
						version = v
					}
				}
			case extSigAlgs:
				ss := body.take(body.u16())
				for i := 0; i+1 < len(ss); i += 2 {
					if s := binary.BigEndian.Uint16(ss[i:]); !grease(s) {
						sigs = append(sigs, s)
					}
				}
			}
		}
	}
	h.JA4 = ja4(version, h.SNI != "", ciphers, exts, sigs, h.ALPN)
	return h, nil
}

// grease reports the reserved values clients send to keep servers honest
// (RFC 8701): 0x0a0a, 0x1a1a, … 0xfafa. JA4 leaves them out.
func grease(v uint16) bool { return v&0x0f0f == 0x0a0a && v>>8 == v&0xff }

func validName(b []byte) bool {
	if len(b) == 0 || len(b) > 253 {
		return false
	}
	for _, c := range b {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_') {
			return false
		}
	}
	return true
}

// ja4 is the JA4 fingerprint: t<version><d|i><ciphers><extensions><alpn>
// _<hash of the sorted ciphers>_<hash of the sorted extensions and the
// signature algorithms>.
func ja4(version uint16, sni bool, ciphers, exts, sigs []uint16, alpn []string) string {
	ver := map[uint16]string{0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3"}[version]
	if ver == "" {
		ver = "00"
	}
	d := "i"
	if sni {
		d = "d"
	}
	a := "00"
	if len(alpn) > 0 && alpn[0] != "" {
		first, last := alpn[0][0], alpn[0][len(alpn[0])-1]
		if alnum(first) && alnum(last) {
			a = string([]byte{first, last})
		} else {
			x := hex.EncodeToString([]byte(alpn[0]))
			a = string([]byte{x[0], x[len(x)-1]})
		}
	}
	head := fmt.Sprintf("t%s%s%02d%02d%s", ver, d, min(len(ciphers), 99), min(len(exts), 99), a)

	sorted := func(vs []uint16) []string {
		out := make([]string, 0, len(vs))
		for _, v := range vs {
			out = append(out, fmt.Sprintf("%04x", v))
		}
		slices.Sort(out)
		return out
	}
	cs := strings.Join(sorted(ciphers), ",")
	var es []string
	for _, e := range sorted(exts) {
		if e != "0000" && e != "0010" { // SNI and ALPN are in the head already
			es = append(es, e)
		}
	}
	ext := strings.Join(es, ",")
	if len(sigs) > 0 {
		var ss []string
		for _, s := range sigs { // in the order sent
			ss = append(ss, fmt.Sprintf("%04x", s))
		}
		ext += "_" + strings.Join(ss, ",")
	}
	return head + "_" + hash12(cs) + "_" + hash12(ext)
}

func hash12(s string) string {
	if s == "" {
		return "000000000000"
	}
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:6])
}

func alnum(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' }
