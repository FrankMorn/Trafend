package persist

import (
	"strings"

	"trafend.local/core/internal/risk"
	"trafend.local/core/pkg/apitypes"
	"trafend.local/core/pkg/l10n"
)

// Facts are what is known about an entry's program.
type Facts struct {
	Program Program
	Signer  string // who signed the file; "" for unsigned
	Windows bool   // a Windows component (Microsoft, in the Windows folder)
	Missing bool   // the file is not there
	AppID   string // the app with this program, when Trafend has seen it
	AppName string
	// Places is how many places the program connected to in the last 24
	// hours; -1 when that is not known (a script host runs many things).
	Places int
}

// FileInfo says who signed a file and its version resource's company.
type FileInfo func(path string) (signer, product, company string)

// Look resolves an entry's program and who made it. systemRoot is the
// Windows folder (C:\Windows).
func Look(e Entry, systemRoot string, info FileInfo, exists func(string) bool) Facts {
	p := Resolve(e.Command, Env(e.Profile))
	if e.DLL != "" {
		p.Target = expand(e.DLL, Env(""))
	}
	f := Facts{Program: p, Places: -1}
	file := p.File()
	if !exists(file) {
		f.Missing = true
		return f
	}
	signer, _, company := info(file)
	f.Signer = signer
	inWindows := func(path string) bool { return windowsFile(path, systemRoot) }
	if inWindows(p.Path) && inWindows(file) && !Host(p.Path) {
		// Windows' own files are signed in catalogs, not in the file
		f.Windows = strings.Contains(strings.ToLower(company+" "+signer), "microsoft")
	}
	if strings.HasPrefix(strings.ToLower(signer), "microsoft windows") {
		if !Host(p.Path) || p.Target != "" {
			f.Windows = true
		}
	}
	return f
}

// Host reports a program that runs other code: script hosts, shells and
// rundll32.
func Host(path string) bool { return base(path) == "cmd" || risk.ScriptTool(path) }

// Finding is how a new entry is told: a notice when its program is
// unsigned, lives in an odd place, or comes through a script host; for
// information otherwise. Windows components are not told.
func Finding(s Seen, f Facts) (apitypes.RiskFinding, bool) {
	e := s.Entry
	if f.Windows {
		return apitypes.RiskFinding{}, false
	}
	file := f.Program.File()
	level := "info"
	var ev []string
	ev = append(ev, l10n.Tf("命令：%s", e.Command), l10n.Tf("位置：%s", where(e)))
	if e.Author != "" {
		ev = append(ev, l10n.Tf("创建者：%s", e.Author))
	}
	sign := ""
	switch {
	case f.Missing:
		sign = l10n.T("程序文件不存在")
	case f.Signer != "":
		sign = l10n.Tf("签名：%s", f.Signer)
	case Host(f.Program.Path) && f.Program.Target == "":
		// Windows' own cmd or powershell: what it runs is in the command
	default:
		sign = l10n.T("没有数字签名")
		level = "notice"
	}
	if where, lv := risk.Location(file); where != "" && !f.Missing {
		ev = append(ev, l10n.Tf("程序在%s", where))
		if lv == "notice" || f.Signer == "" {
			level = "notice"
		}
	}
	if Host(f.Program.Path) {
		ev = append(ev, l10n.Tf("通过 %s 运行", base(f.Program.Path)))
		if risk.ScriptTool(f.Program.Path) {
			level = "notice"
		}
	}
	if h := risk.CmdHint(e.Command); h != "" {
		ev = append(ev, l10n.Tf("命令行含「%s」", h))
		level = "notice"
	}
	if e.Hidden {
		ev = append(ev, l10n.T("任务设为隐藏"))
	}
	if e.RunAs != "" && system(e.RunAs) {
		ev = append(ev, l10n.T("以系统身份运行"))
	}
	switch {
	case f.Places > 0:
		ev = append(ev, l10n.Tn(f.Places, "过去 24 小时联网，连了 %d 个地方", f.Places))
	case f.Places == 0:
		ev = append(ev, l10n.T("过去 24 小时没有联网"))
	}
	if e.Kind == KindWinlogon || e.Kind == KindIFEO {
		level = "notice"
	}
	title, advice := describe(e)
	detail := when(e)
	if sign != "" {
		detail += " · " + sign
	}
	return apitypes.RiskFinding{
		ID: "persist:" + e.ID(), Kind: "persist", Level: level,
		AppID: f.AppID, AppName: f.AppName, Path: file,
		Title: title, Detail: detail, Evidence: ev, Advice: advice, Since: s.At,
	}, true
}

// describe is an entry's title and what to do about it.
func describe(e Entry) (title, advice string) {
	usual := func(where string) string {
		return l10n.Tf("安装软件时常会添加。认识它就点「确认正常」；不认识，可以在%s里停用。", where)
	}
	switch e.Kind {
	case KindService:
		return l10n.Tf("新增系统服务：%s", e.Name), usual(l10n.T("「服务」"))
	case KindTask:
		return l10n.Tf("新增计划任务：%s", e.Name), usual(l10n.T("「任务计划程序」"))
	case KindWinlogon:
		return l10n.Tf("登录时运行的程序被修改：%s", e.Name), l10n.T("正常软件很少改动这里，这是恶意软件常用的驻留手法。不认识的话，建议用安全软件全盘检查。")
	case KindIFEO:
		return l10n.Tf("启动 %s 时会改为运行另一个程序", e.Name), l10n.T("调试工具和少数系统工具会这样设置，恶意软件也用它劫持程序。不认识的话，建议用安全软件全盘检查。")
	}
	return l10n.Tf("新增开机启动项：%s", e.Name), usual(l10n.T("任务管理器的「启动应用」"))
}

// when says what starts it.
func when(e Entry) string {
	switch e.Kind {
	case KindRun, KindStartup:
		if e.User != "" {
			return l10n.Tf("%s 登录时启动", e.User)
		}
		return l10n.T("所有用户登录时启动")
	case KindRunOnce:
		if e.User != "" {
			return l10n.Tf("%s 下次登录时运行一次", e.User)
		}
		return l10n.T("所有用户下次登录时运行一次")
	case KindWinlogon:
		return l10n.T("每次登录时运行")
	case KindIFEO:
		return l10n.Tf("启动 %s 时运行", e.Name)
	case KindService:
		switch e.Start {
		case "auto":
			return l10n.T("开机自动启动的服务")
		case "delayed":
			return l10n.T("开机后延迟启动的服务")
		}
		return l10n.T("按需启动的服务")
	case KindTask:
		if e.Start != "" {
			return l10n.Tf("%s运行的计划任务", triggers(e.Start))
		}
		return l10n.T("计划任务")
	}
	return ""
}

// taskWhere starts a task's Where; it is kept in the state, and said in
// the language in use where it is shown.
const taskWhere = "任务计划程序 " // l10n:keep: stored in Entry.Where

// where is the entry's Where in the language in use.
func where(e Entry) string {
	if rest, ok := strings.CutPrefix(e.Where, taskWhere); ok {
		return l10n.Tf("任务计划程序 %s", rest)
	}
	return e.Where
}

// triggers says a task's Start (its triggerNames, kept in the state in
// Chinese and joined by 、) in the language in use.
func triggers(start string) string {
	parts := strings.Split(start, triggerSep)
	for i, p := range parts {
		parts[i] = l10n.T(p)
	}
	return strings.Join(parts, l10n.T("、"))
}

// system reports the SYSTEM account or a service account.
func system(u string) bool {
	switch strings.ToUpper(u) {
	case "S-1-5-18", "SYSTEM", "NT AUTHORITY\\SYSTEM", "LOCALSYSTEM":
		return true
	}
	return false
}

// windowsFile reports a file in a folder only Windows writes to: the
// Windows folder, and Program Files\Windows Media Player and the like.
func windowsFile(path, systemRoot string) bool {
	p := strings.ToLower(path)
	root := strings.ToLower(strings.TrimRight(systemRoot, `\`))
	if p == "" || root == "" {
		return false
	}
	if strings.HasPrefix(p, root+`\`) {
		return true
	}
	drive := root[:strings.IndexByte(root+`\`, '\\')]
	for _, pf := range []string{`\program files\windows `, `\program files (x86)\windows `} {
		if strings.HasPrefix(p, drive+pf) {
			return true
		}
	}
	return false
}
