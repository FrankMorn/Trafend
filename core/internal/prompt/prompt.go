// Package prompt asks the user whether a new app may connect (design §4.8):
// one prompt per app, shared by all its held connections, with a timeout.
package prompt

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"trafend.local/core/internal/apps"
	"trafend.local/core/internal/installed"
	"trafend.local/core/internal/known"
	"trafend.local/core/internal/runtime"
	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// Outcome is what a held connection is resumed with.
type Outcome struct {
	Allow    bool
	Decision string // allow, deny, once, or "" for a timeout
}

// Waiter is called once with the outcome of its prompt.
type Waiter func(Outcome)

type entry struct {
	p       apitypes.Prompt
	waiters []Waiter
	timer   *time.Timer
}

// Manager keeps the open prompts.
type Manager struct {
	mu    sync.Mutex
	byApp map[string]*entry
	bus   *runtime.Bus
	now   func() time.Time
	// Remember writes the user's decision into the app's profile.
	Remember func(appID string, allow bool)
	// HasUI reports whether a client listens for prompts; without one the
	// timeout action applies at once and the prompt waits in "待处理".
	HasUI func() bool
}

// New makes a manager.
func New(bus *runtime.Bus) *Manager {
	return &Manager{byApp: map[string]*entry{}, bus: bus, now: time.Now}
}

// caution is what to read before allowing app: unsigned and run from a
// download or temporary folder, where installed software does not live.
// (A VPN client there has its own line in the panel.)
func caution(app apitypes.App) string {
	if app.Path == "" || app.TeamID != "" || app.System || app.Kind == "vpn" || app.Kind == "dev" || known.Trusted(app.Path) {
		return ""
	}
	return l10n.T("开发者未经验证，且从下载或临时文件夹运行，不像正常安装的应用。如不认识，请拒绝。")
}

// advise says what the facts about app suggest, with the facts in a few
// words; nothing when they say nothing either way. It never decides.
// The words are Chinese, kept as they are in an app's profile (Auto), and
// said with apps.SayAuto where they are shown.
// Advise is advise for others: the core allows on its own what it
// advises allowing, when the user chose so.
func Advise(app apitypes.App) (advice, why string) { return advise(app) }

func advise(app apitypes.App) (advice, why string) {
	switch {
	case caution(app) != "":
		if strings.Contains(strings.ToLower(strings.ReplaceAll(app.Path, "\\", "/")), "/downloads/") {
			return "deny", l10n.N("未验证，从下载文件夹运行")
		}
		return "deny", l10n.N("未验证，从临时位置运行")
	case installed.Store(app.Path):
		return "allow", l10n.N("从微软商店安装")
	case app.System || strings.HasPrefix(app.ID, "platform:"):
		return "allow", l10n.N("系统组件")
	case app.TeamID == "" || app.Path == "" || !known.Trusted(app.Path):
		return "", ""
	case known.Publisher(app.TeamID):
		if n := signerName(app.TeamID); len([]rune(n)) <= 14 {
			return "allow", n + " 签名的正规应用" // l10n:keep: said by apps.SayAuto
		} else {
			return "allow", n + " 签名" // l10n:keep: said by apps.SayAuto
		}
	case known.Ordinary(app.Name, app.Path):
		return "allow", l10n.N("常见应用，已数字签名")
	case installed.Signed(app.TeamID, app.Path):
		return "allow", l10n.N("已正规安装，签名一致")
	}
	return "", ""
}

// signerName shortens a signature's name for a glance:
// "Tencent Technology (Shenzhen) Company Limited" → Tencent Technology.
func signerName(s string) string {
	if i := strings.IndexAny(s, "(（,"); i > 0 {
		s = s[:i]
	}
	s = strings.TrimSpace(s)
	for _, w := range []string{" Company Limited", " Co., Ltd.", " Co.,Ltd.", " Limited", " Ltd.", " Ltd", " Inc.", " Inc", " LLC", " Corporation", " Corp."} {
		s = strings.TrimSuffix(s, w)
	}
	return s
}

// Ask holds a connection of app until the user answers or timeout passes.
// A second connection of the same app joins the open prompt. with fills in
// more about the connection (its command line) when a prompt is made.
func (m *Manager) Ask(app apitypes.App, domain string, timeout time.Duration, w Waiter, with ...func(*apitypes.Prompt)) apitypes.Prompt {
	appID, appName := app.ID, app.Name
	m.mu.Lock()
	e, ok := m.byApp[appID]
	if ok {
		if e.p.Expired {
			// The user has not answered the earlier prompt: no new popup, the
			// connection gets the timeout action straight away.
			p := e.p
			m.mu.Unlock()
			w(Outcome{})
			return p
		}
		e.waiters = append(e.waiters, w)
		e.p.Waiting = len(e.waiters)
		p := e.p
		m.mu.Unlock()
		m.publish("updated", p)
		return p
	}
	now := m.now()
	e = &entry{p: apitypes.Prompt{ID: newID(), AppID: appID, AppName: appName, AppPath: app.Path, Domain: domain,
		Caution: caution(app), Signer: app.TeamID, Vendor: app.Vendor, Created: now, Expires: now.Add(timeout), Waiting: 1}, waiters: []Waiter{w}}
	e.p.Advice, e.p.AdviceWhy = advise(app)
	e.p.AdviceWhy = apps.SayAuto(e.p.AdviceWhy)
	for _, f := range with {
		f(&e.p)
	}
	m.byApp[appID] = e
	noUI := m.HasUI != nil && !m.HasUI()
	if !noUI {
		e.timer = time.AfterFunc(timeout, func() { m.expire(appID, e) })
	}
	p := e.p
	m.mu.Unlock()
	m.publish("added", p)
	if noUI {
		m.expire(appID, e)
	}
	return p
}

// expire resumes the held connections with the timeout action (deny this
// time, do not remember) and keeps the prompt answerable.
func (m *Manager) expire(appID string, e *entry) {
	m.mu.Lock()
	if m.byApp[appID] != e || e.p.Expired {
		m.mu.Unlock()
		return
	}
	ws := e.waiters
	e.waiters = nil
	e.p.Expired = true
	e.p.Waiting = 0
	p := e.p
	m.mu.Unlock()
	for _, w := range ws {
		w(Outcome{})
	}
	m.publish("expired", p)
}

// ErrNotFound means the prompt is gone.
var ErrNotFound = errors.New("prompt not found")

// Answer applies the user's decision: allow / deny are remembered, once is
// not.
func (m *Manager) Answer(id, decision string) error {
	switch decision {
	case apitypes.DecideAllow, apitypes.DecideDeny, apitypes.DecideOnce, apitypes.DecideDenyOnce:
	default:
		return errors.New("decision must be allow, deny, once or deny-once")
	}
	m.mu.Lock()
	var e *entry
	var appID string
	for a, x := range m.byApp {
		if x.p.ID == id {
			e, appID = x, a
		}
	}
	if e == nil {
		m.mu.Unlock()
		return ErrNotFound
	}
	delete(m.byApp, appID)
	if e.timer != nil {
		e.timer.Stop()
	}
	ws := e.waiters
	p := e.p
	m.mu.Unlock()
	allow := decision == apitypes.DecideAllow || decision == apitypes.DecideOnce
	once := decision == apitypes.DecideOnce || decision == apitypes.DecideDenyOnce
	if !once && m.Remember != nil {
		m.Remember(appID, allow)
	}
	for _, w := range ws {
		w(Outcome{Allow: allow, Decision: decision})
	}
	m.publish("answered", p)
	return nil
}

// Drop closes the prompt of an app without an answer (the app was decided
// elsewhere, e.g. with its switch).
func (m *Manager) Drop(appID string, allow bool) {
	m.mu.Lock()
	e, ok := m.byApp[appID]
	if ok {
		delete(m.byApp, appID)
		if e.timer != nil {
			e.timer.Stop()
		}
	}
	m.mu.Unlock()
	if !ok {
		return
	}
	for _, w := range e.waiters {
		w(Outcome{Allow: allow, Decision: "switch"})
	}
	m.publish("answered", e.p)
}

// List returns the open prompts, oldest first.
func (m *Manager) List() []apitypes.Prompt {
	m.mu.Lock()
	out := make([]apitypes.Prompt, 0, len(m.byApp))
	for _, e := range m.byApp {
		out = append(out, e.p)
	}
	m.mu.Unlock()
	slices.SortFunc(out, func(a, b apitypes.Prompt) int { return a.Created.Compare(b.Created) })
	return out
}

// Pending reports whether app has an open prompt.
func (m *Manager) Pending(appID string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.byApp[appID]
	return ok
}

func (m *Manager) publish(ev string, p apitypes.Prompt) {
	if m.bus != nil {
		m.bus.Publish(apitypes.TPrompts, ev, p)
	}
}

func newID() string {
	var b [8]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
