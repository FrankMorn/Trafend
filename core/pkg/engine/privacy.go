package engine

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"trafend.local/core/internal/platform/winfw"
	"trafend.local/core/internal/privacy"
	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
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
	c := canonicalizerNow()
	for i, f := range r.Findings {
		r.Findings[i].Acked = acked(c, e.priv.acks[f.ID], f)
	}
	return r
}

// ackKey is what an acknowledgement holds for: the finding and its
// evidence, apart from the day's counts. It does not depend on the
// language the report was made in: each evidence line is turned back into
// its Chinese text and arguments (canonical).
func ackKey(c *canonicalizer, f apitypes.PrivacyFinding) string {
	var ev []string
	for _, line := range f.Evidence {
		if k := c.canonical(line); k != dailyCounts {
			ev = append(ev, k)
		}
	}
	slices.Sort(ev)
	h := sha256.Sum256([]byte("v2\n" + f.ID + "\n" + strings.Join(ev, "\n")))
	return hex.EncodeToString(h[:8])
}

// legacyAckKey is the key acknowledgements were stored with before the
// reports were translated: Chinese title and evidence. Old acks still
// hold while the report is in Chinese.
func legacyAckKey(f apitypes.PrivacyFinding) string {
	ev := slices.DeleteFunc(slices.Clone(f.Evidence), func(s string) bool {
		return strings.HasPrefix(s, "过去 24 小时") // l10n:keep (Chinese evidence, matched)
	})
	slices.Sort(ev)
	h := sha256.Sum256([]byte(f.Title + "\n" + strings.Join(ev, "\n")))
	return hex.EncodeToString(h[:8])
}

// acked reports whether stored, an acknowledgement's key, holds for f.
func acked(c *canonicalizer, stored string, f apitypes.PrivacyFinding) bool {
	return stored != "" && (stored == ackKey(c, f) || stored == legacyAckKey(f))
}

// dailyCounts is the evidence line privacy.Check writes with the past
// day's counts (privacy/scan.go); it changes every day.
const dailyCounts = "过去 24 小时联网 %d 次，上传 %s，下载 %s" // l10n:keep (privacy/scan.go's text, matched)

// A pattern is one translation of a Chinese format, as a regexp whose
// groups are the format's arguments.
type pattern struct {
	zh   string
	re   *regexp.Regexp
	args []int // the argument index of each group
	lit  int   // how much fixed text it has: the more, the better a match
}

var verbRE = regexp.MustCompile(`%(\[(\d+)\])?[-+# 0]*\d*(\.\d+)?[a-zA-Z]`)

// canonicalizer turns translated texts back into their Chinese source.
type canonicalizer struct {
	size     int               // catalog entries it was built from
	exact    map[string]string // a translation → its Chinese text
	patterns []pattern
}

var (
	canonMu sync.Mutex
	canon   *canonicalizer
)

func canonicalizerNow() *canonicalizer {
	cats := map[string]map[string][]string{}
	size := 0
	for _, l := range l10n.Languages {
		if l != l10n.Chinese {
			cats[l] = l10n.Entries(l)
			size += len(cats[l])
		}
	}
	canonMu.Lock()
	defer canonMu.Unlock()
	if canon != nil && canon.size == size {
		return canon
	}
	c := &canonicalizer{size: size, exact: map[string]string{}}
	seen := map[string]bool{}
	addPattern := func(zh, form string) {
		if seen[zh+"\x00"+form] || !verbRE.MatchString(form) {
			return
		}
		seen[zh+"\x00"+form] = true
		p := pattern{zh: zh}
		var b strings.Builder
		b.WriteString("^")
		last, n := 0, 0
		for _, m := range verbRE.FindAllStringSubmatchIndex(form, -1) {
			lit := form[last:m[0]]
			p.lit += len(lit)
			b.WriteString(regexp.QuoteMeta(lit))
			b.WriteString("(.+?)")
			if m[4] >= 0 {
				n, _ = strconv.Atoi(form[m[4]:m[5]])
			} else {
				n++
			}
			p.args = append(p.args, n)
			last = m[1]
		}
		p.lit += len(form) - last
		b.WriteString(regexp.QuoteMeta(form[last:]))
		b.WriteString("$")
		re, err := regexp.Compile(b.String())
		if err != nil {
			return
		}
		p.re = re
		c.patterns = append(c.patterns, p)
	}
	for _, cat := range cats {
		for zh, forms := range cat {
			addPattern(zh, zh)
			for _, f := range forms {
				c.exact[f] = zh
				addPattern(zh, f)
			}
		}
	}
	addPattern(dailyCounts, dailyCounts)
	slices.SortFunc(c.patterns, func(a, b pattern) int {
		return cmp.Or(b.lit-a.lit, strings.Compare(a.zh, b.zh), strings.Compare(a.re.String(), b.re.String()))
	})
	canon = c
	return c
}

// canonical says a text in a language-independent way: its Chinese source
// text, and for a format the Chinese format and its arguments, each
// itself turned back when it is a translated text.
func (c *canonicalizer) canonical(s string) string {
	if zh, ok := c.exact[s]; ok {
		return zh
	}
	for _, p := range c.patterns {
		m := p.re.FindStringSubmatch(s)
		if m == nil {
			continue
		}
		if p.zh == dailyCounts {
			return dailyCounts
		}
		args := map[int]string{}
		for i, a := range m[1:] {
			if zh, ok := c.exact[a]; ok {
				a = zh
			}
			args[p.args[i]] = a
		}
		out := []string{p.zh}
		for i := 1; i <= len(args); i++ {
			out = append(out, args[i])
		}
		return strings.Join(out, "\x1f")
	}
	return s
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
				p.acks[id] = ackKey(canonicalizerNow(), f)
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
