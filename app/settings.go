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
)

var settingsForm = form.New(struct{}{})

// presets in display order.
var presets = []struct{ key, label, desc string }{
	{"relaxed", "宽松", "新应用直接允许，仅拦截恶意网站"},
	{"standard", "标准", "已验证的新应用直接允许，其余询问；拦截广告、追踪和恶意网站"},
	{"strict", "严格", "每个新应用首次联网都询问；拒绝无法识别的程序，阻止其他设备主动连入"},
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
			form.Group(c, f, form.GroupProps{Title: "外观", Fixed: true}, func() {
				fld("appearance", "深浅色", "跟随系统时自动切换", st.prefs.Appearance, func() {
					before := st.prefs.Appearance
					action.Segmented(c, &st.prefs.Appearance, []string{"跟随系统", "浅色", "深色"}, action.SegmentedProps{})
					if st.prefs.Appearance != before {
						st.savePrefs()
					}
				})
			})

			form.Group(c, f, form.GroupProps{Title: "保护", Fixed: true}, func() {
				cur := st.settingString("preset")
				idx := 1
				for i, p := range presets {
					if p.key == cur {
						idx = i
					}
				}
				fld("preset", "保护强度", presets[idx].desc, idx, func() {
					before := idx
					action.Segmented(c, &idx, []string{"宽松", "标准", "严格"}, action.SegmentedProps{})
					if idx != before {
						st.setPreset(presets[idx].key)
					}
				})
				if s, ok := st.setting("filter.newApps"); ok {
					st.enumField(c, fld, s, 240)
				}
				st.netSetting(c, fld)
				if len(st.r.trust) > 0 {
					fld("trust", "信任的开发者", "这些开发者的应用首次联网时直接允许", "", func() {
						ui.Row(c).Gap(6).Wrap().MaxWidth(360).Children(func() {
							for _, d := range st.r.trust {
								if action.Button(c.Key("trust:"+d), signerShort(d)+"  ×", action.ButtonProps{Size: theme.Small}).
									Tooltip("不再信任 " + d).Clicked() {
									st.trustDeveloper(d, false)
								}
							}
						})
					})
				}
			})

			form.Group(c, f, form.GroupProps{Title: "拦截", Fixed: true}, func() {
				for _, k := range []string{"lists.malware", "lists.ads", "lists.adult"} {
					s, _ := st.setting(k)
					st.boolField(c, fld, k, s.Label, s.Help, nil, nil)
				}
				st.telemetrySetting(c, fld)
				if len(st.r.allowed) > 0 {
					fld("allowed", "放行的网站", "已在记录中解除拦截的网站", "", func() {
						ui.Row(c).Gap(6).Wrap().MaxWidth(360).Children(func() {
							for _, d := range st.r.allowed {
								if action.Button(c.Key(d), d+"  ×", action.ButtonProps{Size: theme.Small}).Clicked() {
									st.allowDomain(d, false)
								}
							}
						})
					})
				}
				fld("listsNow", "拦截列表", st.listsSummary(), "", func() {
					if action.Button(c, "立即更新", action.ButtonProps{Size: theme.Small}).Clicked() {
						call(st, apitypes.MListsUpdate, nil, func(l []apitypes.ListInfo) {
							st.r.listInfo = l
							st.toast("拦截列表已更新", st.listsSummary())
						})
					}
				})
			})

			st.timedGroup(c, fld)

			form.Group(c, f, form.GroupProps{Title: "加密 DNS", Fixed: true,
				Desc: "加密域名查询，并拦截广告和恶意网站"}, func() {
				ui.Text(c, "域名查询经加密后发往下方服务商，运营商无法查看或篡改；广告和恶意网站在此环节即被拦截。通常无需更改。").FontSize(13).LineHeight(1.7).TextColor(tk.TextTertiary).Padding(14, 0, 4, 0)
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

			form.Group(c, f, form.GroupProps{Title: "网络活动记录", Fixed: true}, func() {
				s, _ := st.setting("history.retentionDays")
				st.enumField(c, fld, s, 120)
				desc := fmt.Sprintf("占用 %s，共 %s 条", humanBytes(st.r.usage.Bytes), num(int(st.r.usage.Rows)))
				fld("clear", "清空记录", desc, "", func() {
					if action.Button(c, "清空…", action.ButtonProps{Size: theme.Small}).Clicked() {
						st.clearOpen = true
					}
				})
			})

			form.Group(c, f, form.GroupProps{Title: "通知与启动", Fixed: true}, func() {
				fld("notify", "拦截时通知我", "每次拦截时发送系统通知，至多每 10 秒一条", st.prefs.Notify, func() {
					if switchChanged(c, &st.prefs.Notify, "拦截时通知我") {
						st.savePrefs()
					}
				})
				weekly := !st.prefs.NoWeekly
				fld("weekly", "每周小结", "每周汇总拦截的广告与追踪，以及联网最多的应用", weekly, func() {
					if switchChanged(c, &weekly, "每周小结") {
						st.prefs.NoWeekly = !weekly
						st.savePrefs()
					}
				})
				login := st.openAtLogin()
				where := "登录后在菜单栏运行"
				if goruntime.GOOS == "windows" {
					where = "登录后在任务栏通知区域运行"
				}
				fld("autostart", "开机自动启动", where, login, func() {
					if switchChanged(c, &login, "开机自动启动") && st.win != nil {
						if err := mygo.App.SetOpenAtLogin(login); err != nil {
							st.toast("无法设置开机启动", err.Error())
						}
						st.loginAt = time.Time{} // ask again
					}
				})
			})

			if len(st.r.scenarios) > 0 {
				form.Group(c, f, form.GroupProps{Title: "模拟联网（开发模式）", Fixed: true}, func() {
					for _, sc := range st.r.scenarios {
						fld("sim:"+sc.Key, sc.Label, "", "", func() {
							if action.Button(c.Key(sc.Key), "模拟", action.ButtonProps{Size: theme.Small}).Clicked() {
								st.simulate(sc.Key)
								st.toast("已模拟："+sc.Label, "")
							}
						})
					}
				})
			}

			form.Group(c, f, form.GroupProps{Title: "高级", Fixed: true}, func() {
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
									if action.Button(c.Key("reset:"+key), "恢复默认", action.ButtonProps{Variant: action.Link, Size: theme.Small}).Clicked() {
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
				fld("selfcheck", "自检", "确认 DNS 查询经过 Trafend："+selfCheckText(st.r.status.SelfCheck), "", func() {
					if action.Button(c, "重新检查", action.ButtonProps{Size: theme.Small}).Clicked() {
						call(st, apitypes.MSelfCheck, nil, func(r string) { st.toast("自检："+selfCheckText(r), "") })
					}
				})
				if st.r.intercept == "service" {
					fld("service", "后台服务", "开机即生效的 Trafend 核心组件。卸载后仅在以管理员身份运行时拦截", "", func() {
						label := "卸载…"
						if st.r.serviceBusy {
							label = "等待管理员授权…"
						}
						if action.Button(c, label, action.ButtonProps{Size: theme.Small}).Clicked() && !st.r.serviceBusy {
							st.disableService()
						}
					})
				}
				if !st.r.embedded && st.r.sysextID != "" {
					fld("sysext", "系统扩展", "执行拦截的 Trafend 核心组件，开机即生效。卸载后仅处理模拟联网", "", func() {
						label := "卸载…"
						if st.r.sysextStep == "removing" {
							label = "正在卸载…"
						}
						if action.Button(c, label, action.ButtonProps{Size: theme.Small}).Clicked() && st.r.sysextStep == "" {
							st.disableSysext()
						}
					})
				}
				st.updateField(c, fld)
				fld("diag", "诊断信息", "复制运行状态用于反馈问题，不含浏览记录", "", func() {
					if action.Button(c, "复制", action.ButtonProps{Size: theme.Small}).Clicked() {
						call(st, apitypes.MDiagnostics, nil, func(s string) {
							mygo.Clipboard.WriteText(s + st.uiDiagnostics())
							st.toast("诊断信息已复制", "")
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
			if strings.TrimSpace(v) != cur && action.Button(c, "保存", action.ButtonProps{Size: theme.Small}).Clicked() {
				if s.Type == "int" {
					if bad {
						st.toast(fmt.Sprintf("%s应在 %d 到 %d %s之间", s.Label, s.Min, s.Max, s.Unit), "")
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
		return "通过"
	case "failed":
		return "未通过"
	}
	return "进行中"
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
		return "正在读取…"
	}
	s := fmt.Sprintf("%d 个列表，共 %s 个网址", len(st.r.listInfo), num(total))
	if errs > 0 {
		s += fmt.Sprintf("（%d 个更新失败）", errs)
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
