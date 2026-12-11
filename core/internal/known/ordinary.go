package known

import "strings"

// Ordinary apps upload a lot, and keep going to new places, for plain
// reasons: browsers, sync, meetings, chat, developer tools, games and
// streaming (by executable name).
var ordinaryExes = map[string]bool{}

var browserExes = map[string]bool{}

func init() {
	for _, n := range strings.Fields(`chrome msedge firefox brave opera vivaldi arc safari 360se 360chrome qqbrowser sogouexplorer`) {
		browserExes[n] = true
		ordinaryExes[n] = true
	}
	// macOS executables carry the app's display name
	for _, n := range []string{"google chrome", "microsoft edge", "brave browser", "opera", "vivaldi", "arc", "firefox", "safari"} {
		browserExes[n] = true
		ordinaryExes[n] = true
	}
	for _, n := range strings.Fields(`onedrive dropbox googledrivefs icloud icloudservices icloudphotos baidunetdisk nutstore aliyundrive synologydrive boxsync
		zoom ms-teams teams slack wemeetapp dingtalk lark feishu wechat weixin wechatappex qq tim telegram discord whatsapp line
		git git-remote-https ssh scp sftp rsync docker com.docker.backend vmmem code cursor node python pythonw go claude
		obs64 obs steam steamwebhelper spotify backblaze bztransmit veeam acronis macrium`) {
		ordinaryExes[n] = true
	}
}

// exeBase is the executable's name without folder or .exe, lowercased.
func exeBase(path string) string {
	base := strings.ToLower(path)
	if i := strings.LastIndexAny(base, `\/`); i >= 0 {
		base = base[i+1:]
	}
	return strings.TrimSuffix(base, ".exe")
}

// Ordinary reports an app that uploads a lot or roams for plain reasons.
func Ordinary(name, path string) bool {
	if ordinaryExes[exeBase(path)] || ordinaryExes[strings.ToLower(name)] {
		return true
	}
	for _, w := range []string{"百度网盘", "坚果云", "阿里云盘", "腾讯会议", "钉钉", "飞书", "微信"} {
		if strings.Contains(name, w) {
			return true
		}
	}
	return false
}

// desktopExes are apps with a life of their own once started: browsers,
// cloud drives, chat, media, editors.
var desktopExes = map[string]bool{}

func init() {
	for n := range browserExes {
		desktopExes[n] = true
	}
	for _, n := range strings.Fields(`onedrive dropbox googledrivefs icloud baidunetdisk nutstore aliyundrive
		zoom ms-teams teams slack wemeetapp dingtalk lark feishu wechat weixin qq tim telegram discord whatsapp line
		code obs64 obs steam spotify explorer`) {
		desktopExes[n] = true
	}
}

// Desktop reports an app with a life of its own once started (a browser,
// a chat app, an editor): what it does is not the doing of whatever
// started it.
func Desktop(path string) bool { return desktopExes[exeBase(path)] }

// Browser reports a web browser, by its executable.
func Browser(path string) bool { return browserExes[exeBase(path)] }
