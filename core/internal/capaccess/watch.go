package capaccess

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"os/exec"
	"time"
)

// Watcher follows Control Center's privacy indicators in the log (macOS)
// and keeps the uses in Tracker. The log keeps those lines about an hour:
// on each start it first reads the last two hours, then follows; if log
// stream ends it starts again.
type Watcher struct {
	Tracker Tracker
	// Load and Save read and keep the record (the engine's KV store).
	Load func() string
	Save func(string)
	// Changed is called after a use began or ended.
	Changed func()
	Log     *slog.Logger
	// Boot is when the Mac started (zero: unknown).
	Boot time.Time
}

const logCmd = "/usr/bin/log"

// Apps are the apps with a use since since.
func (w *Watcher) Apps(since time.Time) []App { return w.Tracker.Apps(since) }

// Run follows the log until ctx ends.
func (w *Watcher) Run(ctx context.Context) error {
	if w.Log == nil {
		w.Log = slog.New(slog.DiscardHandler)
	}
	if w.Load != nil {
		w.Tracker.Load([]byte(w.Load()), w.Boot)
	}
	defer w.save()
	wait := 5 * time.Second
	for {
		start := time.Now()
		err := w.follow(ctx)
		w.save()
		if ctx.Err() != nil {
			return nil
		}
		if time.Since(start) > 10*time.Minute {
			wait = 5 * time.Second
		}
		w.Log.Warn("capaccess: log stream ended", "err", err, "again in", wait)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
		wait = min(wait*2, 5*time.Minute)
	}
}

func (w *Watcher) save() {
	if w.Save != nil {
		w.Save(string(w.Tracker.Marshal(time.Now())))
	}
}

// follow starts log stream, catches up with log show, then applies what
// the stream says until it ends.
func (w *Watcher) follow(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(ctx, logCmd, "stream", "--style", "ndjson", "--predicate", Predicate)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	lines := make(chan Event, 256)
	go func() {
		defer close(lines)
		read(out, func(ev Event) {
			select {
			case lines <- ev:
			case <-ctx.Done():
			}
		})
	}()
	// the stream runs already: nothing is missed between the two
	w.catchUp(ctx)
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			cmd.Wait()
			return ctx.Err()
		case ev, ok := <-lines:
			if !ok {
				return cmd.Wait()
			}
			w.apply(ev)
		case now := <-tick.C:
			w.Tracker.Touch(now)
			if now.Minute()%10 == 0 {
				w.save()
			}
		}
	}
}

// catchUp applies the last two hours of the log (lines already applied
// are skipped by time).
func (w *Watcher) catchUp(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, logCmd, "show", "--last", "2h", "--style", "ndjson", "--predicate", Predicate)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return
	}
	if err := cmd.Start(); err != nil {
		w.Log.Warn("capaccess: log show", "err", err)
		return
	}
	read(out, w.apply)
	cmd.Wait()
	w.Tracker.Touch(time.Now())
}

func (w *Watcher) apply(ev Event) {
	if w.Tracker.Apply(ev) {
		w.save()
		if w.Changed != nil {
			w.Changed()
		}
	}
}

// read calls f for each event in an ndjson stream.
func read(r io.Reader, f func(Event)) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		if ev, ok := ParseLine(sc.Bytes()); ok {
			f(ev)
		}
	}
}
