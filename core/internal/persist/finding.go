package persist

import (
	"fmt"
	"strings"

	"trafend.local/core/internal/risk"
	"trafend.local/core/pkg/apitypes"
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
	ev = append(ev, "命令："+e.Command, "位置："+e.Where)
	if e.Author != "" {
		ev = append(ev, "创建者："+e.Author)
	}
	sign := ""
	switch {
	case f.Missing:
		sign = "程序文件不存在"
	case f.Signer != "":
		sign = "签名：" + f.Signer
	case Host(f.Program.Path) && f.Program.Target == "":
		// Windows' own cmd or powershell: what it runs is in the command
	default:
		sign = "没有数字签名"
		level = "notice"
	}
	if where, lv := risk.Location(file); where != "" && !f.Missing {
		ev = append(ev, "程序在"+where)
		if lv == "notice" || f.Signer == "" {
			level = "notice"
		}
	}
	if Host(f.Program.Path) {
		ev = append(ev, "通过 "+base(f.Program.Path)+" 运行")
		if risk.ScriptTool(f.Program.Path) {
			level = "notice"
		}
	}
	if h := risk.CmdHint(e.Command); h != "" {
		ev = append(ev, "命令行含「"+h+"」")
		level = "notice"
	}
	if e.Hidden {
		ev = append(ev, "任务设为隐藏")
	}
	if e.RunAs != "" && system(e.RunAs) {
		ev = append(ev, "以系统身份运行")
	}
	switch {
	case f.Places > 0:
		ev = append(ev, fmt.Sprintf("过去 24 小时联网，连了 %d 个地方", f.Places))
	case f.Places == 0:
		ev = append(ev, "过去 24 小时没有联网")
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
	const usual = "安装软件时常会添加。认识它就点「确认正常」；不认识，可以在%s里停用。"
	switch e.Kind {
	case KindService:
		return "新增系统服务：" + e.Name, fmt.Sprintf(usual, "「服务」")
	case KindTask:
		return "新增计划任务：" + e.Name, fmt.Sprintf(usual, "「任务计划程序」")
	case KindWinlogon:
		return "登录时运行的程序被修改：" + e.Name, "正常软件很少改动这里，这是恶意软件常用的驻留手法。不认识的话，建议用安全软件全盘检查。"
	case KindIFEO:
		return "启动 " + e.Name + " 时会改为运行另一个程序", "调试工具和少数系统工具会这样设置，恶意软件也用它劫持程序。不认识的话，建议用安全软件全盘检查。"
	}
	return "新增开机启动项：" + e.Name, fmt.Sprintf(usual, "任务管理器的「启动应用」")
}

// when says what starts it.
func when(e Entry) string {
	who := "所有用户"
	if e.User != "" {
		who = e.User + " "
	}
	switch e.Kind {
	case KindRun, KindStartup:
		return who + "登录时启动"
	case KindRunOnce:
		return who + "下次登录时运行一次"
	case KindWinlogon:
		return "每次登录时运行"
	case KindIFEO:
		return "启动 " + e.Name + " 时运行"
	case KindService:
		switch e.Start {
		case "auto":
			return "开机自动启动的服务"
		case "delayed":
			return "开机后延迟启动的服务"
		}
		return "按需启动的服务"
	case KindTask:
		s := "计划任务"
		if e.Start != "" {
			s = e.Start + "运行的计划任务"
		}
		return s
	}
	return ""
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
