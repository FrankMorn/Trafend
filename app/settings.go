package main

import (
	"fmt"
	goruntime "runtime"
	"strconv"
	"strings"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
	"github.com/lobehub/lobe-mygo/pkg/action"
	"github.com/lobehub/lobe-mygo/pkg/choice"
	"github.com/lobehub/lobe-mygo/pkg/field"
	"github.com/lobehub/lobe-mygo/pkg/form"
	"github.com/lobehub/lobe-mygo/pkg/lucide"
	"github.com/lobehub/lobe-mygo/pkg/theme"

	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

var settingsForm = form.New(struct{}{})

// presets in display order.
var presets = []struct{ key, label, desc string }{
	{"relaxed", l10n.N("宽松"), l10n.N("新应用直接允许，仅拦截恶意网站")},
	{"standard", l10n.N("标准"), l10n.N("已验证的新应用直接允许，其余询问；拦截广告、追踪和恶意网站")},
	{"strict", l10n.N("严格"), l10n.N("每个新应用首次联网都询问；拒绝无法识别的程序，阻止其他设备主动连入")},
}

// settingsPage：外观（界面自己的）、保护、拦截、安全查网址（DNS）、记录、通知与启动、高级。
// 核心的设置都来自 settings.list，改动立刻发给核心。
func (st *state) settingsPage(c *ui.Context, tk *theme.Tokens) {
	f := settingsForm
	fld := func(name, label, desc string, value any, body func()) {
		form.Field(c, f, form.FieldProps{Name: name, Label: label, Desc: desc, Value: value}, body)
	}
	page(c, 760, 24, func() {
		form.View(c, f, form.Props[struct{}]{Variant: form.Filled, ItemMinWidth: 240, ItemMinWidthPercent: 34, Gap: 36}, func() {
			form.Group(c, f, form.GroupProps{Title: l10n.T("外观"), Fixed: true}, func() {
				fld("appearance", l10n.T("深浅色"), l10n.T("跟随系统时自动切换"), st.prefs.Appearance, func() {
					before := st.prefs.Appearance
					action.Segmented(c, &st.prefs.Appearance, []string{l10n.T("跟随系统"), l10n.T("浅色"), l10n.T("深色")}, action.SegmentedProps{})
					if st.prefs.Appearance != before {
						st.savePrefs()
					}
				})
				fld("language", l10n.T("语言"), l10n.T("跟随系统时，用系统首选语言里 Trafend 会说的那种，都不会就用英文"), chosenLang(), func() {
					idx := chosenLang()
					before := idx
					labels := make([]string, len(langChoices))
					for i, l := range langChoices {
						labels[i] = l.label
					}
					labels[0] = l10n.T(labels[0])
					action.Segmented(c, &idx, labels, action.SegmentedProps{})
					if idx != before {
						chooseLang(langChoices[idx].tag)
					}
				})
			})

			form.Group(c, f, form.GroupProps{Title: l10n.T("保护"), Fixed: true}, func() {
				cur := st.settingString("preset")
				idx := 1
				for i, p := range presets {
					if p.key == cur {
						idx = i
					}
				}
				fld("preset", l10n.T("保护强度"), l10n.T(presets[idx].desc), idx, func() {
					before := idx
					action.Segmented(c, &idx, []string{l10n.T(presets[0].label), l10n.T(presets[1].label), l10n.T(presets[2].label)}, action.SegmentedProps{})
					if idx != before {
						st.setPreset(presets[idx].key)
					}
				})
				if s, ok := st.setting("filter.newApps"); ok {
					st.enumField(c, fld, s, 240)
				}
				st.netSetting(c, fld)
				if len(st.r.trust) > 0 {
					fld("trust", l10n.T("信任的开发者"), l10n.T("这些开发者的应用首次联网时直接允许"), "", func() {
						ui.Row(c).Gap(6).Wrap().MaxWidth(360).Children(func() {
							for _, d := range st.r.trust {
								if action.Button(c.Key("trust:"+d), signerShort(d)+"  ×", action.ButtonProps{Size: theme.Small}).
									Tooltip(l10n.Tf("不再信任 %s", d)).Clicked() {
									st.trustDeveloper(d, false)
								}
							}
						})
					})
				}
			})

			form.Group(c, f, form.GroupProps{Title: l10n.C("group", "拦截"), Fixed: true}, func() {
				for _, k := range []string{"lists.malware", "lists.ads", "lists.adult"} {
					s, _ := st.setting(k)
					st.boolField(c, fld, k, s.Label, s.Help, nil, nil)
				}
				st.telemetrySetting(c, fld)
				if len(st.r.allowed) > 0 {
					fld("allowed", l10n.T("放行的网站"), l10n.T("已在记录中解除拦截的网站"), "", func() {
						ui.Row(c).Gap(6).Wrap().MaxWidth(360).Children(func() {
							for _, d := range st.r.allowed {
								if action.Button(c.Key(d), d+"  ×", action.ButtonProps{Size: theme.Small}).Clicked() {
									st.allowDomain(d, false)
								}
							}
						})
					})
				}
				fld("listsNow", l10n.T("拦截列表"), st.listsSummary(), "", func() {
					if action.Button(c, l10n.T("立即更新"), action.ButtonProps{Size: theme.Small}).Clicked() {
						call(st, apitypes.MListsUpdate, nil, func(l []apitypes.ListInfo) {
							st.r.listInfo = l
							st.toast(l10n.T("拦截列表已更新"), st.listsSummary())
						})
					}
				})
			})

			st.timedGroup(c, fld)

			form.Group(c, f, form.GroupProps{Title: l10n.T("加密 DNS"), Fixed: true,
				Desc: l10n.T("加密域名查询，并拦截广告和恶意网站")}, func() {
				ui.Text(c, l10n.T("域名查询经加密后发往下方服务商，运营商无法查看或篡改；广告和恶意网站在此环节即被拦截。通常无需更改。")).FontSize(13).LineHeight(1.7).TextColor(tk.TextTertiary).Padding(14, 0, 4, 0)
				s, _ := st.setting("dns.provider")
				for _, o := range s.Options {
					if fmt.Sprint(o.Value) == fmt.Sprint(s.Value) && o.Help != "" {
						s.Help = o.Help // what the current choice means
					}
				}
				st.enumField(c, fld, s, 220)
				if fmt.Sprint(s.Value) == "custom" {
					if cs, ok := st.setting("dns.custom"); ok {
						st.textField(c, fld, cs)
					}
				}
			})

			form.Group(c, f, form.GroupProps{Title: l10n.T("网络活动记录"), Fixed: true}, func() {
				s, _ := st.setting("history.retentionDays")
				st.enumField(c, fld, s, 120)
				desc := l10n.Tn(int(st.r.usage.Rows), "占用 %s，共 %s 条", humanBytes(st.r.usage.Bytes), num(int(st.r.usage.Rows)))
				fld("clear", l10n.T("清空记录"), desc, "", func() {
					if action.Button(c, l10n.T("清空…"), action.ButtonProps{Size: theme.Small}).Clicked() {
						st.clearOpen = true
					}
				})
			})

			form.Group(c, f, form.GroupProps{Title: l10n.T("通知与启动"), Fixed: true}, func() {
				fld("notify", l10n.T("拦截时通知我"), l10n.T("每次拦截时发送系统通知，至多每 10 秒一条"), st.prefs.Notify, func() {
					if switchChanged(c, &st.prefs.Notify, l10n.T("拦截时通知我")) {
						st.savePrefs()
					}
				})
				weekly := !st.prefs.NoWeekly
				fld("weekly", l10n.T("每周小结"), l10n.T("每周汇总拦截的广告与追踪，以及联网最多的应用"), weekly, func() {
					if switchChanged(c, &weekly, l10n.T("每周小结")) {
						st.prefs.NoWeekly = !weekly
						st.savePrefs()
					}
				})
				login := st.openAtLogin()
				where := l10n.T("登录后在菜单栏运行")
				if goruntime.GOOS == "windows" {
					where = l10n.T("登录后在任务栏通知区域运行")
				}
				fld("autostart", l10n.T("开机自动启动"), where, login, func() {
					if switchChanged(c, &login, l10n.T("开机自动启动")) && st.win != nil {
						if err := mygo.App.SetOpenAtLogin(login); err != nil {
							st.toast(l10n.T("无法设置开机启动"), err.Error())
						}
						st.loginAt = time.Time{} // ask again
					}
				})
			})

			if len(st.r.scenarios) > 0 {
				form.Group(c, f, form.GroupProps{Title: l10n.T("模拟联网（开发模式）"), Fixed: true}, func() {
					for _, sc := range st.r.scenarios {
						fld("sim:"+sc.Key, sc.Label, "", "", func() {
							if action.Button(c.Key(sc.Key), l10n.T("模拟"), action.ButtonProps{Size: theme.Small}).Clicked() {
								st.simulate(sc.Key)
								st.toast(l10n.Tf("已模拟：%s", sc.Label), "")
							}
						})
					}
				})
			}

			form.Group(c, f, form.GroupProps{Title: l10n.T("高级"), Fixed: true}, func() {
				for _, s := range st.r.settings {
					if !s.Advanced {
						continue
					}
					// 改过的项旁边给一个“恢复默认”
					adv := fld
					if s.Changed {
						key := s.Key
						adv = func(name, label, desc string, value any, body func()) {
							fld(name, label, desc, value, func() {
								ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
									if action.Button(c.Key("reset:"+key), l10n.T("恢复默认"), action.ButtonProps{Variant: action.Link, Size: theme.Small}).Clicked() {
										st.resetSetting(key)
									}
									body()
								})
							})
						}
					}
					switch s.Type {
					case "bool":
						st.boolField(c, adv, s.Key, s.Label, s.Help, nil, nil)
					case "enum":
						st.enumField(c, adv, s, 200)
					default:
						st.textField(c, adv, s)
					}
				}
				fld("selfcheck", l10n.T("自检"), l10n.Tf("确认 DNS 查询经过 Trafend：%s", selfCheckText(st.r.status.SelfCheck)), "", func() {
					if action.Button(c, l10n.T("重新检查"), action.ButtonProps{Size: theme.Small}).Clicked() {
						call(st, apitypes.MSelfCheck, nil, func(r string) { st.toast(l10n.Tf("自检：%s", selfCheckText(r)), "") })
					}
				})
				if st.r.intercept == "service" {
					fld("service", l10n.T("后台服务"), l10n.T("开机即生效的 Trafend 核心组件。卸载后仅在以管理员身份运行时拦截"), "", func() {
						label := l10n.T("卸载…")
						if st.r.serviceBusy {
							label = l10n.T("等待管理员授权…")
						}
						if action.Button(c, label, action.ButtonProps{Size: theme.Small}).Clicked() && !st.r.serviceBusy {
							st.disableService()
						}
					})
				}
				if !st.r.embedded && st.r.sysextID != "" {
					fld("sysext", l10n.T("系统扩展"), l10n.T("执行拦截的 Trafend 核心组件，开机即生效。卸载后仅处理模拟联网"), "", func() {
						label := l10n.T("卸载…")
						if st.r.sysextStep == "removing" {
							label = l10n.T("正在卸载…")
						}
						if action.Button(c, label, action.ButtonProps{Size: theme.Small}).Clicked() && st.r.sysextStep == "" {
							st.disableSysext()
						}
					})
				}
				st.updateField(c, fld)
				fld("diag", l10n.T("诊断信息"), l10n.T("复制运行状态用于反馈问题，不含浏览记录"), "", func() {
					if action.Button(c, l10n.T("复制"), action.ButtonProps{Size: theme.Small}).Clicked() {
						call(st, apitypes.MDiagnostics, nil, func(s string) {
							mygo.Clipboard.WriteText(s + st.uiDiagnostics())
							st.toast(l10n.T("诊断信息已复制"), "")
						})
					}
				})
			})
		})
	})
}

// boolField shows a setting as a switch. For enum settings with two
// values, on/off give their values.
func (st *state) boolField(c *ui.Context, fld func(string, string, string, any, func()), key, label, desc string, onVal, offVal any) {
	s, ok := st.setting(key)
	if !ok {
		return
	}
	var on bool
	if onVal != nil {
		on = s.Value == onVal
	} else {
		on, _ = s.Value.(bool)
	}
	fld(key, label, desc, on, func() {
		if switchChanged(c, &on, label) {
			if onVal != nil {
				v := offVal
				if on {
					v = onVal
				}
				st.setSetting(key, v)
			} else {
				st.setSetting(key, on)
			}
		}
	})
}

func (st *state) enumField(c *ui.Context, fld func(string, string, string, any, func()), s apitypes.Setting, width float32) {
	if s.Key == "" {
		return
	}
	cur := fmt.Sprint(normalize(s.Value))
	var opts []string
	for _, o := range s.Options {
		opts = append(opts, fmt.Sprint(normalize(o.Value)), o.Label)
	}
	fld(s.Key, s.Label, s.Help, cur, func() {
		v := cur
		if selectBox(c, &v, width, opts...) {
			for _, o := range s.Options {
				if fmt.Sprint(normalize(o.Value)) == v {
					st.setSetting(s.Key, o.Value)
				}
			}
		}
	})
}

// textField edits a string or int setting; 保存 sends it. Ints show their
// unit and allowed range and are checked before sending.
func (st *state) textField(c *ui.Context, fld func(string, string, string, any, func()), s apitypes.Setting) {
	cur := fmt.Sprint(normalize(s.Value))
	if st.edits == nil {
		st.edits = map[string]string{}
	}
	if _, ok := st.edits[s.Key]; !ok {
		st.edits[s.Key] = cur
	}
	desc := s.Help
	width := float32(360)
	if s.Type == "int" {
		width = 200
		if s.Max > 0 {
			desc = joinDesc(desc, fmt.Sprintf("%d–%d %s", s.Min, s.Max, s.Unit))
		}
	}
	fld(s.Key, s.Label, desc, cur, func() {
		v := st.edits[s.Key]
		bad := false
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if s.Type == "int" {
			bad = err != nil || (s.Max > 0 && (n < s.Min || n > s.Max))
		}
		ui.Row(c).Gap(6).Width(width).AlignItems(ui.Center).Children(func() {
			ui.Column(c).Grow(1).AlignItems(ui.Stretch).Children(func() {
				placeholder := s.Label
				if s.Type == "int" {
					placeholder = fmt.Sprint(normalize(s.Default))
				}
				field.Input(c, &v, field.InputProps{Placeholder: placeholder, Invalid: bad && v != cur})
			})
			if s.Unit != "" {
				ui.Text(c, s.Unit).FontSize(13).TextColor(theme.TokensOf(c).TextTertiary).Shrink(0)
			}
			if strings.TrimSpace(v) != cur && action.Button(c, l10n.T("保存"), action.ButtonProps{Size: theme.Small}).Clicked() {
				if s.Type == "int" {
					if bad {
						st.toast(l10n.Tf("%s应在 %d 到 %d %s之间", s.Label, s.Min, s.Max, s.Unit), "")
						return
					}
					st.setSetting(s.Key, n)
				} else {
					st.setSetting(s.Key, strings.TrimSpace(v))
				}
				delete(st.edits, s.Key)
				return
			}
		})
		if _, ok := st.edits[s.Key]; ok || v != cur {
			st.edits[s.Key] = v
		}
	})
}

// normalize turns JSON numbers into ints for display.
func normalize(v any) any {
	if f, ok := v.(float64); ok && f == float64(int(f)) {
		return int(f)
	}
	return v
}

func switchChanged(c *ui.Context, on *bool, label string) bool {
	before := *on
	choice.Switch(c, on, choice.SwitchProps{}).Label(label)
	return *on != before
}

func selfCheckText(s string) string {
	switch s {
	case "ok":
		return l10n.T("通过")
	case "failed":
		return l10n.T("未通过")
	}
	return l10n.T("进行中")
}

func (st *state) listsSummary() string {
	total := 0
	errs := 0
	for _, l := range st.r.listInfo {
		total += l.Domains
		if l.Error != "" {
			errs++
		}
	}
	if len(st.r.listInfo) == 0 {
		return l10n.T("正在读取…")
	}
	s := l10n.Tn(len(st.r.listInfo), "%d 个列表，共 %s 个网址", len(st.r.listInfo), num(total))
	if errs > 0 {
		s += l10n.Tn(errs, "（%d 个更新失败）", errs)
	}
	return s
}

var _ = lucide.Settings

// openAtLogin is whether the app starts at login, asked at most every five
// seconds: on macOS each question is a call to the system's login item
// service (SMAppService), far too slow for every frame of a scroll.
func (st *state) openAtLogin() bool {
	if st.win == nil {
		return false
	}
	if time.Since(st.loginAt) > 5*time.Second {
		st.login, st.loginAt = mygo.App.OpenAtLogin(), time.Now()
	}
	return st.login
}

// uiDiagnostics adds what only the window knows to the core's
// diagnostics: why a question did or did not pop up, the learning choice.
func (st *state) uiDiagnostics() string {
	cur, ask := st.currentPrompt()
	q := st.quiet()
	if q == "" {
		q = "-"
	}
	learn := "-"
	if st.prefs.LearnChosen {
		learn = "0"
		if !st.prefs.LearnUntil.IsZero() {
			learn = st.prefs.LearnUntil.Local().Format(time.RFC3339)
		}
	}
	return fmt.Sprintf("\n\n[window]\nonboarded: %v\nintercept: %s %s\nprompts: %d, asking: %v (%s), panel shown: %v\nquiet: %s\nlearn chosen until: %s\n",
		st.prefs.Onboarded, st.r.intercept, st.r.interceptWhy, len(st.r.prompts), ask, cur.ID, st.panelShown.Load(), q, learn)
}
