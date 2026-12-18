package persist

import (
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

func env(name string) string {
	switch strings.ToUpper(name) {
	case "SYSTEMROOT", "WINDIR":
		return `C:\Windows`
	case "PROGRAMFILES":
		return `C:\Program Files`
	}
	return ""
}

func TestResolve(t *testing.T) {
	for _, c := range []struct{ cmd, path, target, args string }{
		{`"C:\Program Files\Foo\foo.exe" --tray`, `C:\Program Files\Foo\foo.exe`, "", "--tray"},
		{`C:\Program Files\Foo Bar\foo bar.exe -minimized`, `C:\Program Files\Foo Bar\foo bar.exe`, "", "-minimized"},
		{`%ProgramFiles%\Foo\foo.exe`, `C:\Program Files\Foo\foo.exe`, "", ""},
		{`\SystemRoot\System32\svchost.exe -k netsvcs`, `C:\Windows\System32\svchost.exe`, "", "-k netsvcs"},
		{`system32\DriverStore\x.exe`, `C:\Windows\system32\DriverStore\x.exe`, "", ""},
		{`\??\C:\Tools\agent.exe`, `C:\Tools\agent.exe`, "", ""},
		{`rundll32.exe "C:\Users\a\AppData\Roaming\x y\evil.dll",Start`, `C:\Windows\System32\rundll32.exe`, `C:\Users\a\AppData\Roaming\x y\evil.dll`, `"C:\Users\a\AppData\Roaming\x y\evil.dll",Start`},
		{`rundll32 C:\ProgramData\e.dll,DllMain`, `C:\Windows\System32\rundll32.exe`, `C:\ProgramData\e.dll`, `C:\ProgramData\e.dll,DllMain`},
		{`wscript.exe //B "C:\Users\a\AppData\Local\Temp\run.vbs"`, `C:\Windows\System32\wscript.exe`, `C:\Users\a\AppData\Local\Temp\run.vbs`, `//B "C:\Users\a\AppData\Local\Temp\run.vbs"`},
		{`powershell.exe -NoProfile -w hidden -File "C:\Users\Public\s.ps1"`, `C:\Windows\System32\powershell.exe`, `C:\Users\Public\s.ps1`, `-NoProfile -w hidden -File "C:\Users\Public\s.ps1"`},
		{`mshta.exe javascript:alert(1)`, `C:\Windows\System32\mshta.exe`, "", "javascript:alert(1)"},
		{`C:\Windows\System32\cmd.exe /c start foo`, `C:\Windows\System32\cmd.exe`, "", "/c start foo"},
		{`"C:\a\b.exe"`, `C:\a\b.exe`, "", ""},
	} {
		p := Resolve(c.cmd, env)
		if p.Path != c.path || p.Target != c.target || p.Args != c.args {
			t.Errorf("%s:\n got %q %q %q\nwant %q %q %q", c.cmd, p.Path, p.Target, p.Args, c.path, c.target, c.args)
		}
	}
	// a user's own folders
	p := Resolve(`%APPDATA%\x\x.exe`, Env(`C:\Users\frank`))
	if p.Path != `C:\Users\frank\AppData\Roaming\x\x.exe` {
		t.Errorf("appdata: %q", p.Path)
	}
}

func TestNonDefault(t *testing.T) {
	for _, c := range []struct{ name, v, want string }{
		{"Shell", "explorer.exe", ""},
		{"Shell", "Explorer.exe, C:\\x\\shell.exe", "C:\\x\\shell.exe"},
		{"Userinit", `C:\Windows\system32\userinit.exe,`, ""},
		{"Userinit", `C:\Windows\system32\userinit.exe,C:\Users\Public\u.exe,`, `C:\Users\Public\u.exe`},
	} {
		if got := NonDefault(c.name, c.v); got != c.want {
			t.Errorf("%s=%s: %q", c.name, c.v, got)
		}
	}
}

func TestParseTask(t *testing.T) {
	b, err := os.ReadFile("testdata/updater.xml")
	if err != nil {
		t.Fatal(err)
	}
	tk, err := ParseTask(b)
	if err != nil {
		t.Fatal(err)
	}
	if tk.Author != "Contoso Ltd." || tk.Command != `"C:\Program Files\Contoso\update.exe" /silent /check` ||
		!tk.Hidden || !tk.Enabled || tk.RunAs != "S-1-5-18" || !slices.Equal(tk.Triggers, []string{"登录时", "开机时"}) {
		t.Fatalf("%+v", tk)
	}
	if p := Resolve(tk.Command, env); p.Path != `C:\Program Files\Contoso\update.exe` {
		t.Fatalf("path %q", p.Path)
	}
	b, _ = os.ReadFile("testdata/com.xml")
	tk, err = ParseTask(b)
	if err != nil || tk.Command != "" || tk.Enabled || !slices.Equal(tk.Triggers, []string{"空闲时"}) {
		t.Fatalf("com: %+v %v", tk, err)
	}
	if _, err := ParseTask([]byte("not xml")); err == nil {
		t.Fatal("garbage parsed")
	}
}

func TestParseLnk(t *testing.T) {
	for _, c := range []struct{ file, target, args string }{
		{"notepad.lnk", `C:\Windows\System32\notepad.exe`, `/A C:\x.txt`},
		{"cn.lnk", `C:\Windows\System32\更新程序.exe`, "--silent"},
	} {
		b, err := os.ReadFile("testdata/" + c.file)
		if err != nil {
			t.Fatal(err)
		}
		tg, args, err := ParseLnk(b, `C:\Users\a\Startup`)
		if err != nil || !strings.EqualFold(tg, c.target) || args != c.args {
			t.Errorf("%s: %q %q %v", c.file, tg, args, err)
		}
		if _, _, err := ParseLnk(b[:40], ""); err == nil {
			t.Error("short link parsed")
		}
	}
}

func TestUpdate(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	run := func(name, cmd string) Entry {
		return Entry{Kind: KindRun, Key: "run:" + name, Name: name, Command: cmd, Where: "HKLM"}
	}
	snap := func(es ...Entry) Snapshot {
		var s Snapshot
		for _, e := range es {
			s.Add(e)
		}
		return s
	}
	a, b := run("a", `C:\a.exe`), run("b", `C:\b.exe`)
	var st State
	st.Update(snap(a), t0)
	if len(st.New) != 0 || len(st.Snap) != 1 {
		t.Fatalf("baseline told: %+v", st)
	}
	st.Update(snap(a, b), t0.Add(time.Hour))
	if r := st.Recent(); len(r) != 1 || r[0].Entry.Name != "b" || !r[0].At.Equal(t0.Add(time.Hour)) {
		t.Fatalf("new: %+v", r)
	}
	// a changed command is new; the old one is forgotten
	a2 := run("a", `C:\Users\x\AppData\Local\Temp\a.exe`)
	st.Update(snap(a2, b), t0.Add(2*time.Hour))
	if r := st.Recent(); len(r) != 2 || r[1].Entry.Command != a2.Command {
		t.Fatalf("changed: %+v", r)
	}
	// removed: dropped
	st.Update(snap(a2), t0.Add(3*time.Hour))
	if r := st.Recent(); len(r) != 1 || r[0].Entry.Name != "a" {
		t.Fatalf("removed: %+v", r)
	}
	// a source that could not be read keeps what it had
	u := Entry{Kind: KindRun, Key: "run:u", Name: "u", Command: `C:\u.exe`, Scope: "hive:S-1-5-21-1"}
	st.Update(snap(a2, u), t0.Add(4*time.Hour))
	s := snap(a2)
	s.Miss("hive:S-1-5-21-1") // logged off
	st.Update(s, t0.Add(5*time.Hour))
	if _, ok := st.New[u.ID()]; !ok {
		t.Fatal("logged-off user's entry forgotten")
	}
	s = snap()
	s.Miss(KindRun)
	st.Update(s, t0.Add(6*time.Hour))
	if len(st.Snap) != 2 {
		t.Fatalf("failed read dropped entries: %+v", st.Snap)
	}
	// a week later: no longer new
	st.Update(snap(a2, u), t0.Add(Keep+5*time.Hour))
	if r := st.Recent(); len(r) != 0 {
		t.Fatalf("kept past a week: %+v", r)
	}
}

func TestFinding(t *testing.T) {
	t.Setenv("SystemRoot", `C:\Windows`) // %SystemRoot% in commands, on any OS
	info := func(signer, company string) FileInfo {
		return func(string) (string, string, string) { return signer, "", company }
	}
	yes := func(string) bool { return true }
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	look := func(e Entry, i FileInfo) (Facts, bool) {
		f := Look(e, `C:\Windows`, i, yes)
		_, ok := Finding(Seen{Entry: e, At: at}, f)
		return f, ok
	}

	// a signed updater in Program Files: for information
	svc := Entry{Kind: KindService, Key: "service:contoso", Name: "Contoso Update", Command: `"C:\Program Files\Contoso\upd.exe"`, Where: "HKLM", Start: "auto"}
	f := Look(svc, `C:\Windows`, info("Contoso Ltd.", "Contoso"), yes)
	f.Places = 3
	fd, ok := Finding(Seen{Entry: svc, At: at}, f)
	if !ok || fd.Level != "info" || fd.Title != "新增系统服务：Contoso Update" || fd.Detail != "开机自动启动的服务 · 签名：Contoso Ltd." ||
		!slices.Contains(fd.Evidence, "过去 24 小时联网，连了 3 个地方") || fd.Kind != "persist" || !fd.Since.Equal(at) {
		t.Fatalf("signed: %+v", fd)
	}

	// unsigned in Temp, from a user's Run key: a notice
	run := Entry{Kind: KindRun, Key: "run:x", Name: "x", Command: `%APPDATA%\..\Local\Temp\x.exe`, Where: "HKU", User: "frank", Profile: `C:\Users\frank`}
	fd, _ = Finding(Seen{Entry: run, At: at}, Look(run, `C:\Windows`, info("", ""), yes))
	if fd.Level != "notice" || fd.Detail != "frank 登录时启动 · 没有数字签名" || !slices.Contains(fd.Evidence, "程序在临时文件夹") {
		t.Fatalf("temp: %+v", fd)
	}

	// a Windows component: not told
	ms := Entry{Kind: KindService, Key: "service:w", Name: "w", Command: `%SystemRoot%\System32\svchost.exe -k netsvcs`, DLL: `%SystemRoot%\System32\w.dll`}
	if _, ok := look(ms, info("", "Microsoft Corporation")); ok {
		t.Fatal("windows service told")
	}
	// svchost running a DLL from elsewhere: told
	ms.DLL = `C:\ProgramData\w.dll`
	if f, ok := look(ms, info("", "Microsoft Corporation")); !ok || f.Program.File() != `C:\ProgramData\w.dll` {
		t.Fatalf("foreign dll: %+v", f)
	}

	// a script host with an encoded command: a notice even when it is
	// Windows' own program
	task := Entry{Kind: KindTask, Key: "task:t", Name: "t", Command: `powershell.exe -enc SQBFAFgA`, Start: "登录时", Hidden: true}
	f, ok = look(task, info("", "Microsoft Corporation"))
	fd, _ = Finding(Seen{Entry: task}, f)
	if !ok || fd.Level != "notice" || !slices.Contains(fd.Evidence, "通过 powershell 运行") || !slices.Contains(fd.Evidence, "命令行含「-enc」") ||
		!slices.Contains(fd.Evidence, "任务设为隐藏") || !strings.HasPrefix(fd.Detail, "登录时运行的计划任务") {
		t.Fatalf("script: %+v", fd)
	}

	// a missing file: for information
	gone := Entry{Kind: KindStartup, Key: "startup:g", Name: "g", Command: `"C:\Program Files\Gone\g.exe"`}
	fd, _ = Finding(Seen{Entry: gone}, Look(gone, `C:\Windows`, info("", ""), func(string) bool { return false }))
	if fd.Level != "info" || !strings.HasSuffix(fd.Detail, "程序文件不存在") {
		t.Fatalf("missing: %+v", fd)
	}

	// cleanup through cmd: for information, and cmd's own signature is
	// not the point
	once := Entry{Kind: KindRunOnce, Key: "runonce:d", Name: "d", Command: `C:\Windows\system32\cmd.exe /q /c del /q "C:\Users\a\x.exe"`}
	fd, ok = Finding(Seen{Entry: once}, Look(once, `C:\Windows`, info("", "Microsoft Corporation"), yes))
	if !ok || fd.Level != "info" || strings.Contains(fd.Detail, "签名") {
		t.Fatalf("cmd: %+v", fd)
	}
	// Windows' own program outside the Windows folder
	wmp := Entry{Kind: KindService, Key: "service:wmp", Name: "wmp", Command: `"C:\Program Files\Windows Media Player\wmpnetwk.exe"`}
	if _, ok := look(wmp, info("", "Microsoft Corporation")); ok {
		t.Fatal("wmp told")
	}

	// hijacks are always worth a look
	hj := Entry{Kind: KindIFEO, Key: "ifeo:sethc", Name: "sethc.exe", Command: `C:\Windows\System32\cmd.exe`}
	fd, ok = Finding(Seen{Entry: hj}, Look(hj, `C:\Windows`, info("", "Microsoft Corporation"), yes))
	if !ok || fd.Level != "notice" {
		t.Fatalf("ifeo: %+v", fd)
	}
}
