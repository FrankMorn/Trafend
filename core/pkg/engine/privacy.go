package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"trafend.local/core/internal/platform/winfw"
	"trafend.local/core/internal/privacy"
	"trafend.local/core/pkg/apitypes"
)

// privacyState is the last privacy check and whether one is running.
type privacyState struct {
	mu     sync.Mutex
	report apitypes.PrivacyReport
	acks   map[string]string // finding ID → what the user saw when calling it fine
	loaded bool
}

func (e *Engine) privacyReport() apitypes.PrivacyReport {
	p := &e.priv
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.loaded && e.apps != nil {
		p.loaded = true
		json.Unmarshal([]byte(e.apps.KV("privacy")), &p.report)
		json.Unmarshal([]byte(e.apps.KV("privacyAck")), &p.acks)
	}
	return e.marked(p.report)
}

// marked copies a report with the findings the user called fine marked.
// An acknowledgement holds for the evidence the user saw: new evidence
// (another component, a new service) asks for a look again.
func (e *Engine) marked(r apitypes.PrivacyReport) apitypes.PrivacyReport {
	r.Findings = slices.Clone(r.Findings)
	for i, f := range r.Findings {
		r.Findings[i].Acked = e.priv.acks[f.ID] != "" && e.priv.acks[f.ID] == ackKey(f)
	}
	return r
}

func ackKey(f apitypes.PrivacyFinding) string {
	ev := slices.Clone(f.Evidence)
	// counts change from day to day; what is there does not
	ev = slices.DeleteFunc(ev, func(s string) bool { return strings.HasPrefix(s, "过去 24 小时") })
	slices.Sort(ev)
	h := sha256.Sum256([]byte(f.Title + "\n" + strings.Join(ev, "\n")))
	return hex.EncodeToString(h[:8])
}

// ackPrivacy records that the user looked at a finding and it is fine
// (ok=false takes that back).
func (e *Engine) ackPrivacy(id string, ok bool) apitypes.PrivacyReport {
	e.privacyReport() // loaded
	p := &e.priv
	p.mu.Lock()
	if p.acks == nil {
		p.acks = map[string]string{}
	}
	delete(p.acks, id)
	if ok {
		for _, f := range p.report.Findings {
			if f.ID == id {
				p.acks[id] = ackKey(f)
			}
		}
	}
	b, _ := json.Marshal(p.acks)
	r := e.marked(p.report)
	p.mu.Unlock()
	e.apps.SetKV("privacyAck", string(b))
	e.bus.Publish(apitypes.TPrivacy, "ack", r)
	return r
}

// ScanPrivacy starts a privacy check unless one is running; the report
// comes on TPrivacy.
func (e *Engine) ScanPrivacy() apitypes.PrivacyReport {
	r := e.privacyReport()
	p := &e.priv
	p.mu.Lock()
	if p.report.Running {
		p.mu.Unlock()
		return r
	}
	p.report.Running = true
	r = e.marked(p.report)
	p.mu.Unlock()
	e.bus.Publish(apitypes.TPrivacy, "running", r)
	e.ScanExposure() // the router too
	e.tasks.Go("privacy.scan", func(ctx context.Context) error {
		out := e.runPrivacy(ctx)
		p.mu.Lock()
		p.report = out
		out = e.marked(out)
		p.mu.Unlock()
		if b, err := json.Marshal(p.report); err == nil {
			e.apps.SetKV("privacy", string(b))
		}
		e.bus.Publish(apitypes.TPrivacy, "done", out)
		return nil
	})
	return r
}

func (e *Engine) runPrivacy(ctx context.Context) apitypes.PrivacyReport {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	fileInfo := winfw.FileInfo
	if runtime.GOOS == "darwin" {
		fileInfo = privacy.CodeSign
	}
	in := privacy.Inputs{FileInfo: fileInfo, Apps: e.apps.List()}
	in.Self, _ = os.Executable()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { // the slow part: connecting to sites
		defer wg.Done()
		if !e.opts.NoNetwork {
			in.Probes = privacy.ProbeHTTPS(ctx)
		}
	}()
	in.System = privacy.ReadSystem()
	if h, err := e.netlog.Habits(time.Now().Add(-24 * time.Hour)); err == nil {
		in.Habits = h
	} else {
		e.log.Warn("privacy: habits", "err", err)
	}
	wg.Wait()
	r := privacy.Check(ctx, in)
	e.log.Info("privacy check", "findings", len(r.Findings))
	return r
}

// startPrivacy checks two minutes after start, then once a day.
func (e *Engine) startPrivacy() {
	if e.opts.NoNetwork {
		return
	}
	e.tasks.Go("privacy.daily", func(ctx context.Context) error {
		wait := 2 * time.Minute
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(wait):
			}
			if r := e.privacyReport(); time.Since(r.At) > 20*time.Hour {
				e.ScanPrivacy()
			}
			wait = time.Hour
		}
	})
}
