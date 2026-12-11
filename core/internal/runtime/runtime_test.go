package runtime

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

type rec struct{ log []string }

func (r *rec) mod(name string, startErr error, panics bool) Func {
	return Func{N: name,
		StartFn: func(context.Context) error {
			if panics {
				panic("boom")
			}
			if startErr != nil {
				return startErr
			}
			r.log = append(r.log, "start "+name)
			return nil
		},
		StopFn: func(context.Context) error { r.log = append(r.log, "stop "+name); return nil },
	}
}

func TestStartStopOrder(t *testing.T) {
	var r rec
	m := &Manager{Log: quiet}
	m.Add(r.mod("a", nil, false), r.mod("b", nil, false), r.mod("c", nil, false))
	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := m.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	want := []string{"start a", "start b", "start c", "stop c", "stop b", "stop a"}
	if !slices.Equal(r.log, want) {
		t.Errorf("got %v", r.log)
	}
	// stopping again stops nothing
	m.Stop(context.Background())
	if len(r.log) != len(want) {
		t.Errorf("second Stop: %v", r.log)
	}
}

// A module that fails (or panics) rolls back the started ones in reverse;
// the later ones never start.
func TestRollback(t *testing.T) {
	for _, panics := range []bool{false, true} {
		var r rec
		m := &Manager{Log: quiet}
		m.Add(r.mod("a", nil, false), r.mod("b", nil, false), r.mod("c", errors.New("no"), panics), r.mod("d", nil, false))
		err := m.Start(context.Background())
		if err == nil || !strings.Contains(err.Error(), "start c") {
			t.Fatalf("panics=%v: err = %v", panics, err)
		}
		want := []string{"start a", "start b", "stop b", "stop a"}
		if !slices.Equal(r.log, want) {
			t.Errorf("panics=%v: got %v", panics, r.log)
		}
	}
}

func TestTasks(t *testing.T) {
	tasks := NewTasks(context.Background(), quiet)
	var ticks atomic.Int32
	tasks.Every("tick", time.Millisecond, func(context.Context) {
		if ticks.Add(1) == 2 {
			panic("a panic in one run does not stop the next")
		}
	})
	tasks.Go("panics", func(context.Context) error { panic("caught") })
	stopped := make(chan struct{})
	tasks.Go("waits", func(ctx context.Context) error { <-ctx.Done(); close(stopped); return ctx.Err() })
	deadline := time.Now().Add(5 * time.Second)
	for ticks.Load() < 5 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if ticks.Load() < 5 {
		t.Fatalf("ticks = %d", ticks.Load())
	}
	if err := tasks.Stop(5 * time.Second); err != nil {
		t.Fatal(err)
	}
	select {
	case <-stopped:
	default:
		t.Error("Stop returned before the task exited")
	}

	stuck := NewTasks(context.Background(), quiet)
	release := make(chan struct{})
	defer close(release)
	stuck.Go("ignores ctx", func(context.Context) error { <-release; return nil })
	if err := stuck.Stop(10 * time.Millisecond); err == nil {
		t.Error("Stop did not time out")
	}
}

func TestBus(t *testing.T) {
	b := NewBus()
	apps, cancel := b.Subscribe("apps", 4)
	other, cancelOther := b.Subscribe("log", 1)
	defer cancelOther()
	b.Publish("apps/chrome", "changed", 1) // sub-topics reach "apps"
	b.Publish("apps", "list", 2)
	b.Publish("appsx", "no", 3) // not a sub-topic
	if ev := <-apps; ev.Topic != "apps/chrome" || ev.Data != 1 {
		t.Errorf("first: %+v", ev)
	}
	if ev := <-apps; ev.Event != "list" {
		t.Errorf("second: %+v", ev)
	}
	select {
	case ev := <-apps:
		t.Errorf("unexpected %+v", ev)
	default:
	}
	// a full subscriber loses events instead of blocking the publisher
	b.Publish("log", "a", nil)
	b.Publish("log", "b", nil)
	if ev := <-other; ev.Event != "a" {
		t.Errorf("log: %+v", ev)
	}
	if !b.HasSubscribers("apps/x") || b.HasSubscribers("privacy") {
		t.Error("HasSubscribers")
	}
	cancel()
	cancel() // twice is fine
	if _, open := <-apps; open {
		t.Error("channel open after cancel")
	}
	if b.HasSubscribers("apps") {
		t.Error("still subscribed after cancel")
	}
	b.Publish("apps", "after", nil) // no panic on a closed channel
}
