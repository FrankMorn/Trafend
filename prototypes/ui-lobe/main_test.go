package main

import (
	"image/png"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"
)

func click(t *testing.T, tt *ui.Tester, s string) {
	t.Helper()
	if err := tt.Click(s); err != nil {
		t.Fatalf("点“%s”：%v\n界面上有：%q", s, err, tt.Texts())
	}
	tt.Advance(500 * time.Millisecond)
}

// 无窗口跑一遍所有页面：确认不崩溃、关键文字在、搜索和筛选有效。
func TestPages(t *testing.T) {
	st := newState(1000)
	tt := ui.NewTester(st.view, 1120, 760)

	if !tt.HasText("今日拦截") || !tt.HasText("保护已开启") {
		t.Fatalf("首页缺少内容：%q", tt.Texts())
	}
	click(t, tt, "暂停 1 小时")
	if !tt.HasText("保护已暂停") {
		t.Errorf("暂停后应显示已暂停")
	}

	st.goTo(route{page: "apps"})
	tt.Frame()
	if !tt.HasText("1,000 个") {
		t.Fatalf("应用页计数不对：%q", tt.Texts())
	}
	st.aq.text = "微信"
	tt.Frame()
	if !tt.HasText("50 个") {
		t.Errorf("搜索“微信”应有 50 个：%q", tt.Texts())
	}
	st.aq.text = "不存在的应用"
	tt.Frame()
	if !tt.HasText("没有找到应用") {
		t.Errorf("应显示空状态")
	}
	st.aq.text = ""

	st.goTo(route{page: "log"})
	tt.Frame()
	click(t, tt, "仅拦截")
	if st.lq.kind != 1 {
		t.Errorf("点“仅拦截”后筛选应为 1")
	}

	st.goTo(route{page: "settings"})
	tt.Frame()
	click(t, tt, "深色")
	if st.settings.Values.Appearance != 2 {
		t.Errorf("外观应切到深色")
	}

	// 侧边栏：折叠再展开；折叠后点图标仍能切页
	click(t, tt, "收起侧边栏")
	if st.navOpen {
		t.Fatal("点“收起侧边栏”后应折叠")
	}
	click(t, tt, "应用")
	if st.route.page != "apps" {
		t.Errorf("折叠时点图标应切到应用页，现在是 %q", st.route.page)
	}
	click(t, tt, "展开侧边栏")
	if !st.navOpen {
		t.Error("点“展开侧边栏”后应展开")
	}

	st.goTo(route{page: "lab"})
	tt.Frame()
	if !tt.HasText("检查清单") {
		t.Errorf("验证项页缺少检查清单")
	}
}

// 下钻和联动：概览 → 记录（带筛选）、概览 → 应用详情 → 记录，返回按钮能一路退回。
func TestDrillDown(t *testing.T) {
	st := newState(1000)
	tt := ui.NewTester(st.view, 1120, 900)
	tt.Frame()

	// 概览的“今日拦截”数字 = 记录页“仅拦截”的条数
	click(t, tt, "今日拦截")
	if st.route.page != "log" || st.lq.kind != 1 {
		t.Fatalf("点“今日拦截”应打开仅拦截的记录，现在 %+v %+v", st.route, st.lq)
	}
	total := 0
	for _, a := range st.apps {
		total += a.Blocked
	}
	if len(st.logRows) != total {
		t.Errorf("记录页 %d 条，概览说拦截 %d 次，对不上", len(st.logRows), total)
	}
	click(t, tt, "返回")
	if st.route.page != "home" {
		t.Fatalf("返回后应回到概览，现在 %q", st.route.page)
	}

	// 拦截原因 → 记录按原因筛选
	click(t, tt, reasonAds)
	if st.lq.reason != reasonAds || st.lq.kind != 1 {
		t.Errorf("点原因应按原因筛选：%+v", st.lq)
	}
	for _, e := range st.logRows {
		if e.Reason != reasonAds {
			t.Fatalf("筛选后出现了别的原因：%+v", e)
		}
	}
	click(t, tt, "返回")

	// 每小时柱子 → 那一小时的拦截
	click(t, tt, "20 点")
	if st.lq.hour != 20 || !tt.HasText("时段：20:00–21:00") {
		t.Errorf("点 20 点的柱子应筛出 20 点：%+v", st.lq)
	}
	click(t, tt, "清除筛选")
	if st.lq.hour != -1 {
		t.Errorf("清除筛选后时段应不限")
	}

	// 应用页按拦截次数排序 → 点第一个进详情 → 点“今日拦截”看它的拦截记录
	st.openApps(appQuery{sort: "blocked"})
	tt.Frame()
	first := st.appRows[0]
	for _, a := range st.appRows[1:] {
		if a.Blocked > first.Blocked {
			t.Fatalf("按拦截排序不对：%s %d < %s %d", first.Name, first.Blocked, a.Name, a.Blocked)
		}
	}
	click(t, tt, first.Name)
	if st.route.page != "app" || st.route.appID != first.ID {
		t.Fatalf("点应用应进入详情，现在 %+v", st.route)
	}
	if !tt.HasText("连过的网站") {
		t.Errorf("详情页缺少“连过的网站”")
	}
	click(t, tt, "今日拦截")
	if st.lq.appID != first.ID || st.lq.kind != 1 || len(st.logRows) != first.Blocked {
		t.Errorf("详情 → 拦截记录：应有 %d 条，实际 %d 条（%+v）", first.Blocked, len(st.logRows), st.lq)
	}
	if !tt.HasText("应用：" + first.Name) {
		t.Errorf("记录页应显示应用筛选标签")
	}
	click(t, tt, "返回")
	click(t, tt, "返回")
	if st.route.page != "apps" {
		t.Errorf("连按两次返回应回到应用页，现在 %q", st.route.page)
	}

	// 在应用列表里点开关只切换联网，不进入详情
	before := st.appRows[0].Allowed
	click(t, tt, "允许 "+st.appRows[0].Name+" 联网")
	if st.route.page != "apps" {
		t.Errorf("点开关不应进入详情，现在 %q", st.route.page)
	}
	if st.appRows[0].Allowed == before {
		t.Errorf("点开关应切换联网")
	}
}

// 实时数据：1000 个应用每秒变化，连续 60 次刷新。
func TestLive(t *testing.T) {
	st := newState(1000)
	st.route.page, st.live = "log", true
	tt := ui.NewTester(st.view, 1120, 760)
	start := time.Now()
	n0 := len(st.log)
	for n := range 60 {
		st.tick(n)
		tt.Frame()
	}
	if len(st.log) != n0+120 {
		t.Errorf("60 次刷新应新增 120 条记录，实际 %d", len(st.log)-n0)
	}
	t.Logf("记录页 60 帧共 %v", time.Since(start))
}

// 设置 SNAP=<目录> 时导出各页截图。
func TestSnapshots(t *testing.T) {
	dir := os.Getenv("SNAP")
	if dir == "" {
		t.Skip("设置 SNAP=<目录> 才导出截图")
	}
	for _, dark := range []bool{false, true} {
		mode := "light"
		if dark {
			mode = "dark"
		}
		for _, p := range []string{"home", "apps", "app", "log", "logfiltered", "settings", "lab", "collapsed"} {
			st := newState(1000)
			st.route.page = p
			switch p {
			case "collapsed":
				st.route.page, st.navOpen = "apps", false
			case "app":
				st.route.appID = 1
			case "logfiltered":
				st.route.page = "log"
				st.lq.appID, st.lq.kind, st.lq.hour = 1, 1, 20
			}
			tt := ui.NewTester(st.view, 1120, 760)
			tt.SetDark(dark)
			tt.Advance(time.Second)
			f, err := os.Create(filepath.Join(dir, "lobe-"+mode+"-"+p+".png"))
			if err != nil {
				t.Fatal(err)
			}
			if err := png.Encode(f, tt.Image()); err != nil {
				t.Fatal(err)
			}
			f.Close()
		}
	}
}
