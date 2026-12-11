package tlsmeta

import (
	"bytes"
	"crypto/tls"
	"errors"
	"net"
	"regexp"
	"testing"
	"time"
)

// recorder is a connection that keeps what the client writes and fails
// the read, so a handshake stops after sending its hello.
type recorder struct {
	net.Conn
	buf bytes.Buffer
}

func (r *recorder) Write(b []byte) (int, error)      { return r.buf.Write(b) }
func (r *recorder) Read([]byte) (int, error)         { return 0, errors.New("done") }
func (r *recorder) Close() error                     { return nil }
func (r *recorder) SetDeadline(time.Time) error      { return nil }
func (r *recorder) SetWriteDeadline(time.Time) error { return nil }

func hello(t *testing.T, cfg *tls.Config) []byte {
	t.Helper()
	r := &recorder{}
	tls.Client(r, cfg).Handshake()
	if r.buf.Len() == 0 {
		t.Fatal("no hello written")
	}
	return r.buf.Bytes()
}

var shape = regexp.MustCompile(`^t(1[0-3]|s3|00)[di]\d{4}[0-9A-Za-z]{2}_[0-9a-f]{12}_[0-9a-f]{12}$`)

func TestGoClient(t *testing.T) {
	b := hello(t, &tls.Config{ServerName: "Example.COM", NextProtos: []string{"h2", "http/1.1"}})
	h, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if h.SNI != "example.com" || len(h.ALPN) != 2 || h.ALPN[0] != "h2" {
		t.Fatalf("%+v", h)
	}
	if !shape.MatchString(h.JA4) || h.JA4[:4] != "t13d" || h.JA4[8:10] != "h2" {
		t.Fatalf("JA4 %q", h.JA4)
	}
	// the same client gives the same fingerprint (random fields left out)
	if h2, _ := Parse(hello(t, &tls.Config{ServerName: "other.example", NextProtos: []string{"h2", "http/1.1"}})); h2.JA4 != h.JA4 {
		t.Errorf("fingerprint changed with the name: %s vs %s", h.JA4, h2.JA4)
	}
	// a different client setup gives a different one
	old, _ := Parse(hello(t, &tls.Config{ServerName: "example.com", MaxVersion: tls.VersionTLS12}))
	if old.JA4 == h.JA4 || old.JA4[:3] != "t12" || old.JA4[8:10] != "00" {
		t.Errorf("TLS 1.2 without ALPN: %s", old.JA4)
	}
	// no name: an IP address was dialled
	noName, _ := Parse(hello(t, &tls.Config{InsecureSkipVerify: true}))
	if noName.SNI != "" || noName.JA4[3] != 'i' {
		t.Errorf("no SNI: %+v", noName)
	}
}

// A hello split over two segments (post-quantum key shares make it
// larger than one packet) is incomplete until the second arrives.
func TestSplit(t *testing.T) {
	b := hello(t, &tls.Config{ServerName: "example.com"})
	for _, cut := range []int{1, 4, 5, 40, len(b) - 1} {
		if _, err := Parse(b[:cut]); !errors.Is(err, ErrIncomplete) {
			t.Errorf("cut at %d: %v", cut, err)
		}
	}
	// the same hello in two records
	msg := b[5:]
	var two []byte
	for _, part := range [][]byte{msg[:100], msg[100:]} {
		two = append(two, 22, 3, 1, byte(len(part)>>8), byte(len(part)))
		two = append(two, part...)
	}
	h, err := Parse(two)
	if err != nil || h.SNI != "example.com" {
		t.Fatalf("two records: %+v %v", h, err)
	}
}

func TestNotTLS(t *testing.T) {
	for _, s := range []string{"GET / HTTP/1.1\r\n", "SSH-2.0-OpenSSH", "\x17\x03\x03\x00\x10"} {
		if _, err := Parse([]byte(s)); !errors.Is(err, ErrNotTLS) {
			t.Errorf("%q: %v", s, err)
		}
	}
}

func TestGrease(t *testing.T) {
	for _, v := range []uint16{0x0a0a, 0x1a1a, 0xfafa} {
		if !grease(v) {
			t.Errorf("%04x", v)
		}
	}
	for _, v := range []uint16{0x0a1a, 0x1301, 0x0000} {
		if grease(v) {
			t.Errorf("%04x", v)
		}
	}
}

func FuzzParse(f *testing.F) {
	r := &recorder{}
	tls.Client(r, &tls.Config{ServerName: "example.com", NextProtos: []string{"h2"}}).Handshake()
	f.Add(r.buf.Bytes())
	f.Add([]byte{22, 3, 1, 0, 4, 1, 0, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		h, err := Parse(b)
		if err == nil && !shape.MatchString(h.JA4) {
			t.Fatalf("JA4 %q", h.JA4)
		}
	})
}

// The example in the JA4 specification (a Chrome hello).
func TestSpecExample(t *testing.T) {
	ciphers := []uint16{0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035}
	exts := []uint16{0x001b, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002d, 0x000d, 0x0005, 0x0023, 0x0012, 0x002b, 0xff01, 0x000b, 0x000a, 0x0015}
	sigs := []uint16{0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601}
	got := ja4(0x0304, true, ciphers, exts, sigs, []string{"h2", "http/1.1"})
	if want := "t13d1516h2_8daaf6152771_e5627efa2ab1"; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}
