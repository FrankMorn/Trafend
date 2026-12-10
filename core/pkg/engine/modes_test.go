package engine

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"trafend.local/core/internal/lists"
	"trafend.local/core/internal/platform"
	"trafend.local/core/pkg/apitypes"
)

// restartPlatform counts starts and stops.
type restartPlatform struct {
	fakePlatform
	starts, stops atomic.Int32
}

func (r *restartPlatform) Restartable() {}
func (r *restartPlatform) Start(context.Context, platform.Handler) error {
	r.starts.Add(1)
	return nil
}
func (r *restartPlatform) Stop() error { r.stops.Add(1); return nil }

func newModesEngine(t *testing.T, opts Options) *Engine {
	t.Helper()
	opts.DataDir, opts.NoDownload, opts.NoNetwork = t.TempDir(), true, true
	opts.Upstreams, opts.Sources = []dnsUpstream{fakeUp{}}, []lists.Source{}
	e, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Stop() })
	return e
}

func TestLearningAllowsNewApps(t *testing.T) {
	fp := &fakePlatform{resumed: map[uint64]platform.Decision{}, updated: map[uint64]platform.Decision{}}
	e := newModesEngine(t, Options{Interceptor: fp, LearnFirstRun: time.Hour})
	if e.Status().LearningUntil.IsZero() {
		t.Fatal("not learning on the first run")
	}
	dir := t.TempDir()
	mk := func(name string, age time.Duration) string {
		p := filepath.Join(dir, name)
		os.WriteFile(p, []byte("MZ"), 0o644)
		old := time.Now().Add(-age)
		os.Chtimes(p, old, old)
		return p
	}
	// was there before, signed: learned
	before := mk("before.exe", 0)
	e.apps.SetKV("learnStarted", time.Now().Add(time.Minute).Format(time.RFC3339)) // the file predates learning
	proc := &platform.Process{PID: 77, Path: before, TeamID: "Good Vendor Inc."}
	d := e.Handler().NewFlow(platform.Flow{ID: 1, Protocol: "tcp", Remote: netip.MustParseAddrPort("93.184.216.34:443"), Proc: proc})
	if d != platform.Allow {
		t.Fatalf("signed app from before learning: %v", d)
	}
	a, _ := e.apps.Resolve(proc)
	if a.State != apitypes.Allowed || !a.Learned {
		t.Fatalf("learned app: %+v", a)
	}
	// was there before but unsigned in the user's folders: asked
	unsigned := &platform.Process{PID: 79, Path: mk("unsigned.exe", 0)}
	if d := e.Handler().NewFlow(platform.Flow{ID: 3, Protocol: "tcp", Remote: netip.MustParseAddrPort("93.184.216.34:443"), Proc: unsigned}); d == platform.Allow {
		t.Fatal("unsigned program in a user folder learned")
	}
	// an unsigned toolchain in the user's folders (uv's Python): asked,
	// unless developer mode is on. Not under a temporary folder, where a
	// toolchain is not trusted.
	tools, err := os.MkdirTemp(".", "learn-tools-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(tools) })
	tools, _ = filepath.Abs(tools)
	py := filepath.Join(tools, "python3.14")
	os.WriteFile(py, []byte("#!"), 0o755)
	old := time.Now().Add(-time.Hour)
	os.Chtimes(py, old, old)
	python := &platform.Process{PID: 81, Path: py}
	if d := e.Handler().NewFlow(platform.Flow{ID: 5, Protocol: "tcp", Remote: netip.MustParseAddrPort("93.184.216.34:443"), Proc: python}); d == platform.Allow {
		t.Fatal("toolchain learned without developer mode")
	}
	e.cfg.Set("dev.mode", true)
	if d := e.Handler().NewFlow(platform.Flow{ID: 6, Protocol: "tcp", Remote: netip.MustParseAddrPort("93.184.216.34:443"), Proc: python}); d != platform.Allow {
		t.Fatalf("toolchain not learned in developer mode: %v", d)
	}
	e.cfg.Set("dev.mode", false)
	// arrived during learning, even signed: asked
	e.apps.SetKV("learnStarted", time.Now().Add(-time.Hour).Format(time.RFC3339))
	fresh := &platform.Process{PID: 80, Path: mk("fresh.exe", 0), TeamID: "Someone"}
	if d := e.Handler().NewFlow(platform.Flow{ID: 4, Protocol: "tcp", Remote: netip.MustParseAddrPort("93.184.216.34:443"), Proc: fresh}); d == platform.Allow {
		t.Fatal("program that arrived during learning was learned")
	}
	e.StopLearning()
	proc2 := &platform.Process{PID: 78, Path: before, TeamID: "Other"}
	e.apps.Forget(a.ID)
	if d := e.Handler().NewFlow(platform.Flow{ID: 2, Protocol: "tcp", Remote: netip.MustParseAddrPort("93.184.216.34:443"), Proc: proc2}); d == platform.Allow {
		t.Fatal("allowed after learning ended")
	}
	// a later start does not learn again
	if e.apps.KV("learnStarted") == "" {
		t.Fatal("learning start not stored")
	}
}

func TestGameModeStopsInterception(t *testing.T) {
	rp := &restartPlatform{fakePlatform: fakePlatform{resumed: map[uint64]platform.Decision{}, updated: map[uint64]platform.Decision{}}}
	e := newModesEngine(t, Options{Interceptor: rp})
	if err := e.StopInterception(0); err != nil {
		t.Fatal(err)
	}
	st := e.Status()
	if !st.Stopped || st.Protecting || rp.stops.Load() != 1 {
		t.Fatalf("stopped: %+v stops=%d", st, rp.stops.Load())
	}
	if _, err := e.Handle(context.Background(), apitypes.MResume, nil); err != nil {
		t.Fatal(err)
	}
	if e.Status().Stopped || rp.starts.Load() != 2 {
		t.Fatalf("not restarted: starts=%d", rp.starts.Load())
	}
	// timed: comes back on its own
	e.StopInterception(50 * time.Millisecond)
	time.Sleep(200 * time.Millisecond)
	if e.Status().Stopped {
		t.Fatal("timed stop did not end")
	}
}
