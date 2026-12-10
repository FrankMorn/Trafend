package geo

import (
	"context"
	"os"
	"testing"
)

// TestLive downloads the real database: TRAFEND_GEO=1 go test ./internal/geo
func TestLive(t *testing.T) {
	if os.Getenv("TRAFEND_GEO") == "" {
		t.Skip("set TRAFEND_GEO=1 to download the database")
	}
	d := New(t.TempDir(), nil, nil)
	if err := d.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
	for ip, want := range map[string]string{"1.1.1.1": "", "8.8.8.8": "美国", "192.168.1.1": "", "133.242.0.3": "日本"} {
		c := d.Lookup(ip)
		t.Logf("%s → %+v", ip, c)
		if want != "" && c.Name != want {
			t.Errorf("%s: %q, want %q", ip, c.Name, want)
		}
	}
}

func TestNoDatabase(t *testing.T) {
	d := New(t.TempDir(), nil, nil)
	if d.Load() == nil || d.Ready() {
		t.Fatal("loaded nothing")
	}
	if c := d.Lookup("8.8.8.8"); c.Code != "" {
		t.Fatalf("%+v", c)
	}
}
