// Package runtime manages module lifecycles, background tasks and the event
// bus (design §4.1).
package runtime

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"runtime/debug"
	"strings"
	"sync"
	"time"
)

// Module is a unit with a name, a start and a stop.
type Module interface {
	Name() string
	Start(ctx context.Context) error
	Stop(ctx context.Context) error
}

// Func adapts functions into a Module.
type Func struct {
	N       string
	StartFn func(ctx context.Context) error
	StopFn  func(ctx context.Context) error
}

func (f Func) Name() string { return f.N }
func (f Func) Start(ctx context.Context) error {
	if f.StartFn == nil {
		return nil
	}
	return f.StartFn(ctx)
}
func (f Func) Stop(ctx context.Context) error {
	if f.StopFn == nil {
		return nil
	}
	return f.StopFn(ctx)
}

// Manager starts modules in order and stops them in reverse.
type Manager struct {
	mu      sync.Mutex
	modules []Module
	started []Module
	Log     *slog.Logger
}

// Add appends modules to the start order.
func (m *Manager) Add(mods ...Module) { m.modules = append(m.modules, mods...) }

// Start starts every module; on failure it stops the started ones in reverse.
func (m *Manager) Start(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, mod := range m.modules {
		if err := safeCall(func() error { return mod.Start(ctx) }); err != nil {
			m.logger().Error("module failed to start", "module", mod.Name(), "err", err)
			m.stopLocked(ctx)
			return fmt.Errorf("start %s: %w", mod.Name(), err)
		}
		m.logger().Debug("module started", "module", mod.Name())
		m.started = append(m.started, mod)
	}
	return nil
}

// Stop stops the started modules in reverse order.
func (m *Manager) Stop(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.stopLocked(ctx)
}

func (m *Manager) stopLocked(ctx context.Context) error {
	var errs []error
	for i := len(m.started) - 1; i >= 0; i-- {
		mod := m.started[i]
		if err := safeCall(func() error { return mod.Stop(ctx) }); err != nil {
			m.logger().Error("module failed to stop", "module", mod.Name(), "err", err)
			errs = append(errs, fmt.Errorf("stop %s: %w", mod.Name(), err))
		}
	}
	m.started = nil
	return errors.Join(errs...)
}

func (m *Manager) logger() *slog.Logger {
	if m.Log != nil {
		return m.Log
	}
	return slog.Default()
}

func safeCall(fn func() error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v\n%s", r, debug.Stack())
		}
	}()
	return fn()
}

// Tasks runs named background tasks: panics are caught and logged, and Stop
// waits for them to exit.
type Tasks struct {
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	Log    *slog.Logger
}

// NewTasks makes a task group bound to parent.
func NewTasks(parent context.Context, log *slog.Logger) *Tasks {
	ctx, cancel := context.WithCancel(parent)
	if log == nil {
		log = slog.Default()
	}
	return &Tasks{ctx: ctx, cancel: cancel, Log: log}
}

// Context is cancelled when the group stops.
func (t *Tasks) Context() context.Context { return t.ctx }

// Go runs fn in a goroutine of its own.
func (t *Tasks) Go(name string, fn func(ctx context.Context) error) {
	t.wg.Add(1)
	go func() {
		defer t.wg.Done()
		if err := safeCall(func() error { return fn(t.ctx) }); err != nil && !errors.Is(err, context.Canceled) {
			t.Log.Error("task failed", "task", name, "err", err)
		}
	}()
}

// Every runs fn every interval until the group stops.
func (t *Tasks) Every(name string, interval time.Duration, fn func(ctx context.Context)) {
	t.Go(name, func(ctx context.Context) error {
		tk := time.NewTicker(interval)
		defer tk.Stop()
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-tk.C:
				if err := safeCall(func() error { fn(ctx); return nil }); err != nil {
					t.Log.Error("periodic task failed", "task", name, "err", err)
				}
			}
		}
	})
}

// Stop cancels the tasks and waits up to timeout for them to exit.
func (t *Tasks) Stop(timeout time.Duration) error {
	t.cancel()
	done := make(chan struct{})
	go func() { t.wg.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-time.After(timeout):
		return errors.New("tasks did not stop in time")
	}
}

// Event is a message on the bus.
type Event struct {
	Topic string
	Event string
	Data  any
}

// Bus is a topic-based publish/subscribe hub. A subscription to "apps" also
// receives "apps/<id>"; slow subscribers lose events instead of blocking.
type Bus struct {
	mu   sync.RWMutex
	subs map[*sub]struct{}
}

type sub struct {
	topic string
	ch    chan Event
}

// NewBus makes an empty bus.
func NewBus() *Bus { return &Bus{subs: map[*sub]struct{}{}} }

// Subscribe returns a channel of events for topic and a cancel function.
func (b *Bus) Subscribe(topic string, buffer int) (<-chan Event, func()) {
	s := &sub{topic: topic, ch: make(chan Event, buffer)}
	b.mu.Lock()
	b.subs[s] = struct{}{}
	b.mu.Unlock()
	var once sync.Once
	return s.ch, func() {
		once.Do(func() {
			b.mu.Lock()
			delete(b.subs, s)
			b.mu.Unlock()
			close(s.ch)
		})
	}
}

// Publish sends an event to every matching subscriber.
func (b *Bus) Publish(topic, event string, data any) {
	ev := Event{Topic: topic, Event: event, Data: data}
	b.mu.RLock()
	defer b.mu.RUnlock()
	for s := range b.subs {
		if s.topic == topic || strings.HasPrefix(topic, s.topic+"/") {
			select {
			case s.ch <- ev:
			default:
			}
		}
	}
}

// HasSubscribers reports whether anyone listens to topic.
func (b *Bus) HasSubscribers(topic string) bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	for s := range b.subs {
		if s.topic == topic || strings.HasPrefix(topic, s.topic+"/") {
			return true
		}
	}
	return false
}
