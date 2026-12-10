package privacy

import "strings"

// vendor is monitoring or management software, recognized by lower-case
// marks found in a program's path, its service's name or display name,
// or its signer.
type vendor struct {
	name, maker string
	kind        string // shown: 员工监控, 终端管控, …
	group       string // monitor or remote
	level       string // alert, warn, info
	marks       []string
}

// What each kind of software can see, in plain words.
var sees = map[string]string{
	"员工监控":   "屏幕（通常定时截屏上传）、键盘输入、打开的网站和应用、使用时长",
	"终端管控":   "运行的程序、文件、网络连接；管理员可以远程查看、安装或删除软件",
	"数据防泄漏":  "文件的复制、外发、打印和上传；可能会自动加密你的文件",
	"上网行为管理": "你访问的网站，配合根证书时连 HTTPS 的内容也能看到",
	"家长控制":   "打开的网站和应用、使用时长，有的还能看到聊天和位置",
	"间谍软件":   "几乎一切：屏幕、键盘、聊天、文件、摄像头和麦克风",
	"远程控制":   "别人可以远程看到你的屏幕并操作这台电脑",
	"企业安全":   "运行的程序、文件和网络连接，用于发现病毒和攻击，管理员能看到",
	"公司 VPN": "连着 VPN 时经过公司网络的流量",
}

var vendors = []vendor{
	// mainland China: endpoint management, monitoring, DLP
	{"深信服 EDR / aES", "深信服 Sangfor", "终端管控", "monitor", "alert", []string{"sangfor\\edr", "sangfor/edr", "edr_agent", "sangfor endpoint", "aes agent", "sangforaes"}},
	{"深信服 aTrust", "深信服 Sangfor", "终端管控", "monitor", "warn", []string{"atrustagent", "atrustcore", "atrust"}},
	{"深信服上网行为管理客户端", "深信服 Sangfor", "上网行为管理", "monitor", "alert", []string{"sangfor ac", "sangforac"}},
	{"奇安信天擎", "奇安信", "终端管控", "monitor", "alert", []string{"qianxin", "奇安信", "天擎", "skylar", "qaxsafe"}},
	{"360 企业版 / 360 终端安全", "360", "终端管控", "monitor", "alert", []string{"360entclient", "360企业", "360epp", "360safe\\ent", "360skylar"}},
	{"联软 LeagView", "联软科技", "终端管控", "monitor", "alert", []string{"leagsoft", "leagview", "联软", "uniaccess"}},
	{"IP-guard", "溢信科技", "员工监控", "monitor", "alert", []string{"ip-guard", "ipguard", "tec solutions", "溢信"}},
	{"天锐绿盾", "天锐", "数据防泄漏", "monitor", "alert", []string{"tipray", "天锐", "绿盾"}},
	{"亿赛通", "亿赛通", "数据防泄漏", "monitor", "alert", []string{"esafenet", "亿赛通", "cdgagent"}},
	{"华途", "华途软件", "数据防泄漏", "monitor", "alert", []string{"huatusoft", "华途", "vamtoo"}},
	{"安企神", "安企神", "员工监控", "monitor", "alert", []string{"anqishen", "安企神"}},
	{"Ping32", "Ping32", "员工监控", "monitor", "alert", []string{"ping32"}},
	{"超级眼", "超级眼", "员工监控", "monitor", "alert", []string{"超级眼", "superye", "chaojiyan"}},
	{"网络岗", "网络岗", "员工监控", "monitor", "alert", []string{"网络岗", "wanglg"}},
	{"中软防水墙", "中软", "数据防泄漏", "monitor", "alert", []string{"css drm", "防水墙"}},
	{"天融信终端", "天融信", "终端管控", "monitor", "alert", []string{"topsec", "天融信"}},
	{"绿盟终端", "绿盟科技", "终端管控", "monitor", "alert", []string{"nsfocus", "绿盟"}},
	// international employee monitoring and spyware
	{"Teramind", "Teramind", "员工监控", "monitor", "alert", []string{"teramind"}},
	{"ActivTrak", "ActivTrak", "员工监控", "monitor", "alert", []string{"activtrak", "svctcom"}},
	{"Hubstaff", "Netsoft", "员工监控", "monitor", "alert", []string{"hubstaff"}},
	{"Veriato", "Veriato", "员工监控", "monitor", "alert", []string{"veriato", "cerebral"}},
	{"Kickidler", "Kickidler", "员工监控", "monitor", "alert", []string{"kickidler"}},
	{"InterGuard", "Awareness Technologies", "员工监控", "monitor", "alert", []string{"interguard", "awareness technologies"}},
	{"CurrentWare", "CurrentWare", "员工监控", "monitor", "alert", []string{"currentware", "browsereporter", "bossmonitor"}},
	{"Controlio", "Controlio", "员工监控", "monitor", "alert", []string{"controlio"}},
	{"StaffCop", "Atom Security", "员工监控", "monitor", "alert", []string{"staffcop"}},
	{"Time Doctor", "Time Doctor", "员工监控", "monitor", "alert", []string{"timedoctor", "time doctor"}},
	{"Insightful", "Insightful", "员工监控", "monitor", "alert", []string{"insightful", "workpuls"}},
	{"DeskTime", "Draugiem Group", "员工监控", "monitor", "alert", []string{"desktime"}},
	{"Monitask", "Monitask", "员工监控", "monitor", "alert", []string{"monitask"}},
	{"SentryPC", "SentryPC", "间谍软件", "monitor", "alert", []string{"sentrypc"}},
	{"Spyrix", "Spyrix", "间谍软件", "monitor", "alert", []string{"spyrix"}},
	{"Refog", "Refog", "间谍软件", "monitor", "alert", []string{"refog"}},
	{"mSpy", "mSpy", "间谍软件", "monitor", "alert", []string{"mspy"}},
	{"FlexiSPY", "FlexiSPY", "间谍软件", "monitor", "alert", []string{"flexispy"}},
	{"KidLogger", "KidLogger", "家长控制", "monitor", "warn", []string{"kidlogger"}},
	{"Qustodio", "Qustodio", "家长控制", "monitor", "warn", []string{"qustodio"}},
	{"Net Nanny", "Zift", "家长控制", "monitor", "warn", []string{"netnanny", "net nanny"}},
	{"Forcepoint", "Forcepoint", "数据防泄漏", "monitor", "alert", []string{"forcepoint", "websense"}},
	{"Digital Guardian", "Fortra", "数据防泄漏", "monitor", "alert", []string{"digital guardian", "dgagent"}},
	{"Zscaler", "Zscaler", "上网行为管理", "monitor", "warn", []string{"zscaler"}},
	{"Netskope", "Netskope", "上网行为管理", "monitor", "warn", []string{"netskope"}},
	// enterprise security agents: common at work, rarely hidden
	{"CrowdStrike Falcon", "CrowdStrike", "企业安全", "monitor", "info", []string{"crowdstrike", "csfalcon"}},
	{"SentinelOne", "SentinelOne", "企业安全", "monitor", "info", []string{"sentinelone", "sentinelagent"}},
	{"Carbon Black", "Broadcom", "企业安全", "monitor", "info", []string{"carbonblack", "carbon black"}},
	{"Microsoft Defender for Endpoint", "Microsoft", "企业安全", "monitor", "info", []string{"mssense", "windows defender advanced threat protection"}},
	// remote control
	{"向日葵", "贝锐 Oray", "远程控制", "remote", "warn", []string{"sunlogin", "oray"}},
	{"ToDesk", "ToDesk", "远程控制", "remote", "warn", []string{"todesk"}},
	{"TeamViewer", "TeamViewer", "远程控制", "remote", "warn", []string{"teamviewer"}},
	{"AnyDesk", "AnyDesk", "远程控制", "remote", "warn", []string{"anydesk"}},
	{"RustDesk", "RustDesk", "远程控制", "remote", "warn", []string{"rustdesk"}},
	{"Splashtop", "Splashtop", "远程控制", "remote", "warn", []string{"splashtop"}},
	{"Chrome 远程桌面", "Google", "远程控制", "remote", "warn", []string{"remoting_host", "chrome remote desktop"}},
	{"VNC", "", "远程控制", "remote", "warn", []string{"tightvnc", "ultravnc", "realvnc", "tvnserver", "winvnc", "vncserver"}},
	{"Radmin", "Famatech", "远程控制", "remote", "warn", []string{"radmin", "rserver3"}},
	{"ConnectWise ScreenConnect", "ConnectWise", "远程控制", "remote", "warn", []string{"screenconnect", "connectwise control"}},
	{"网易 UU 远程", "网易", "远程控制", "remote", "warn", []string{"uuremote"}},
	// company VPN clients: they route work traffic, they do not watch
	{"深信服 EasyConnect / SSL VPN", "深信服 Sangfor", "公司 VPN", "remote", "info", []string{"easyconnect", "ssl vpn", "sslvpn", "svpn"}},
	// last: any component by these makers, when no product above matched
	{"深信服的管控组件", "深信服 Sangfor", "终端管控", "monitor", "alert", []string{"sangfor", "深信服"}},
	{"天融信的管控组件", "天融信", "终端管控", "monitor", "alert", []string{"topsec"}},
}

// match finds the vendor whose marks appear in any of texts.
func match(texts ...string) (vendor, bool) {
	var all []string
	for _, t := range texts {
		if t != "" {
			all = append(all, strings.ToLower(strings.ReplaceAll(t, "/", "\\")))
		}
	}
	for _, v := range vendors {
		for _, m := range v.marks {
			m = strings.ReplaceAll(m, "/", "\\")
			for _, t := range all {
				if strings.Contains(t, m) {
					return v, true
				}
			}
		}
	}
	return vendor{}, false
}

// interceptors are names in root certificates of products that decrypt
// HTTPS to inspect it.
var interceptors = []string{
	"sangfor", "深信服", "fortinet", "fortigate", "zscaler", "netskope", "palo alto", "blue coat", "bluecoat", "symantec web",
	"sophos", "cisco umbrella", "opendns", "forcepoint", "websense", "check point", "checkpoint", "iboss", "barracuda",
	"mcafee web", "skyhigh", "watchguard", "sonicwall", "untangle", "smoothwall", "lightspeed", "securly", "goguardian",
	"网康", "netentsec", "奇安信", "qianxin", "天融信", "topsec", "绿盟", "nsfocus", "网神", "legendsec", "启明星辰", "venustech",
	"hillstone", "山石", "h3c", "华为", "huawei", "ruijie", "锐捷", "qihoo",
	"mitmproxy", "charles proxy", "fiddler", "burp", "proxyman",
}

// avInterceptors check HTTPS for viruses: common and usually harmless.
var avInterceptors = []string{"kaspersky", "eset", "avast", "avg ", "bitdefender", "norton", "trend micro", "dr.web", "adguard", "火绒", "huorong"}
