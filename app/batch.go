package main

import (
	"strings"

	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// Answering pending apps together. There is no "allow all": one unknown
// program among them would be let through unseen. What there is:
//   - deny all, for what piled up while the user was away;
//   - allow the ones signed by one company, when two or more are waiting
//     (installing a suite starts a dozen helpers at once). The signature
//     is verified before the app is known by it (apps.Fingerprint).

// promptGroup is the pending apps signed by one company.
type promptGroup struct {
	vendor  string
	prompts []apitypes.Prompt
}

// signerOf is the signer in an app ID ("sig:<signer>:…"), "" for apps
// not known by a signature.
func signerOf(appID string) string {
	rest, ok := strings.CutPrefix(appID, "sig:")
	if !ok {
		return ""
	}
	signer, _, _ := strings.Cut(rest, ":")
	return signer
}

// signedGroups are the companies with two or more apps waiting, in the
// order their first app asked.
func (st *state) signedGroups() []promptGroup {
	var out []promptGroup
	at := map[string]int{}
	for _, p := range st.r.prompts {
		s := signerOf(p.AppID)
		if s == "" {
			continue
		}
		i, ok := at[s]
		if !ok {
			vendor := s
			if a, ok := st.r.appsByID[p.AppID]; ok && a.Vendor != "" {
				vendor = a.Vendor // macOS: the company, not its team ID
			}
			i = len(out)
			at[s] = i
			out = append(out, promptGroup{vendor: vendor})
		}
		out[i].prompts = append(out[i].prompts, p)
	}
	n := 0
	for _, g := range out {
		if len(g.prompts) >= 2 {
			out[n] = g
			n++
		}
	}
	return out[:n]
}

// groupOf is the group p belongs to, if it has one.
func (st *state) groupOf(p apitypes.Prompt) (promptGroup, bool) {
	s := signerOf(p.AppID)
	for _, g := range st.signedGroups() {
		if s != "" && signerOf(g.prompts[0].AppID) == s {
			return g, true
		}
	}
	return promptGroup{}, false
}

func (g promptGroup) allowLabel() string {
	return l10n.Tn(len(g.prompts), "允许 %s 的 %d 个程序", g.vendor, len(g.prompts))
}

// answerAll answers several pending apps the same way.
func (st *state) answerAll(ps []apitypes.Prompt, decision string) {
	for _, p := range ps {
		st.answer(p, decision)
	}
	st.syncPanel()
	if st.win != nil {
		st.win.Update(func() {})
	}
}

// denyAllNote says what "全部拒绝" does; shown as l10n.T(denyAllNote).
var denyAllNote = l10n.N("以后也不许它们联网。之后想放开哪个，在「应用」里或菜单栏「最近被你拒绝的应用」里改")
