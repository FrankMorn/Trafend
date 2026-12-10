package main

import (
	"testing"
	"time"

	"github.com/egoist/mygo/ui"
)

// 无窗口跑一遍所有页面：确认不崩溃、关键文字在、搜索和筛选有效。
func TestPages(t *testing.T) {
	st := newState(1000)
	tt := ui.NewTester(st.view, 1080, 720)
	defer tt.Close()

	if !tt.HasText("今日拦截") || !tt.HasText("保护已开启") {
		t.Fatalf("首页缺少内容：%q", tt.Texts())
	}

	// 保护开关
	if err := tt.Click("暂停 1 小时"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if !tt.HasText("保护已暂停") {
		t.Errorf("关掉保护后应显示已暂停")
	}

	// 应用页：1000 行，搜索中文
	st.page.Set("apps")
	tt.Frame()
	if !tt.HasText("1000 个") {
		t.Fatalf("应用页计数不对：%q", tt.Texts())
	}
	if err := tt.Focus("搜索应用"); err != nil {
		t.Fatal(err)
	}
	tt.Type("微信")
	tt.Frame()
	if !tt.HasText("50 个") {
		t.Errorf("搜索「微信」后计数不对：%q", tt.Texts())
	}
	tt.Type("不存在的名字")
	tt.Frame()
	if !tt.HasText("没有找到匹配的应用") {
		t.Errorf("应显示空状态")
	}

	// 记录页与验证项页
	st.page.Set("log")
	tt.Frame()
	if err := tt.Click("仅拦截"); err != nil {
		t.Fatal(err)
	}
	st.page.Set("lab")
	tt.Frame()
	if !tt.HasText("检查清单") {
		t.Errorf("验证项页缺少标题")
	}

	if u := tt.Untracked(); len(u) > 0 {
		t.Errorf("有 Signal 只在初始化时读了一次（不会随变化更新）：%v", u)
	}
}

// 1000 行列表 + 每秒更新全部应用：看每帧开销。
func TestLiveStress(t *testing.T) {
	st := newState(1000)
	tt := ui.NewTester(st.view, 1080, 720)
	defer tt.Close()

	st.page.Set("apps")
	st.live.Set(true)
	tt.Frame()
	for range 5 {
		tt.Advance(time.Second)
	}
	t.Logf("帧统计：%+v", tt.Stats())

	st.page.Set("home")
	tt.Frame()
	tt.Advance(time.Second)
	t.Logf("首页帧统计：%+v", tt.Stats())
}
