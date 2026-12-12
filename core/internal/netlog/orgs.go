package netlog

import (
	"strings"

	"trafend.local/core/pkg/l10n"
)

// orgs maps sites to the companies people know them by.
var orgs = func() map[string]string {
	m := map[string]string{}
	for org, sites := range map[string]string{
		"Google":       "google.com googleapis.com gstatic.com googleusercontent.com googlevideo.com youtube.com ytimg.com ggpht.com doubleclick.net googlesyndication.com google-analytics.com googletagmanager.com gvt1.com gvt2.com app-measurement.com firebaseio.com googleadservices.com google.co.jp withgoogle.com",
		"Microsoft":    "microsoft.com microsoftonline.com live.com live.net msn.com office.com office.net office365.com windows.com windows.net windowsupdate.com msftconnecttest.com bing.com bing.net skype.com azure.com azureedge.net azurefd.net msedge.net sharepoint.com onedrive.com outlook.com xboxlive.com visualstudio.com aka.ms trafficmanager.net msauth.net msftauth.net s-microsoft.com microsoftapp.net",
		"Apple":        "apple.com icloud.com icloud-content.com mzstatic.com apple-dns.net cdn-apple.com aaplimg.com me.com",
		"Amazon":       "amazon.com amazonaws.com cloudfront.net amazon.co.jp media-amazon.com ssl-images-amazon.com",
		"Cloudflare":   "cloudflare.com cloudflare-dns.com cloudflareinsights.com cloudflare.net one.one",
		"Meta":         "facebook.com facebook.net fbcdn.net instagram.com cdninstagram.com whatsapp.com whatsapp.net messenger.com",
		l10n.N("字节跳动"): "bytedance.com byteimg.com bytedns.net feishu.cn feishucdn.com larksuite.com larkoffice.com douyin.com tiktok.com tiktokcdn.com snssdk.com pstatp.com toutiao.com ibytedtos.com volces.com byteoversea.com",
		l10n.N("腾讯"):   "qq.com tencent.com weixin.qq.com wechat.com gtimg.cn gtimg.com qpic.cn tencent-cloud.net myqcloud.com qcloud.com idqqimg.com",
		l10n.N("阿里巴巴"): "alibaba.com aliyun.com alicdn.com taobao.com tmall.com alipay.com aliyuncs.com dingtalk.com mmstat.com",
		"GitHub":       "github.com githubusercontent.com githubassets.com github.io ghcr.io",
		"Akamai":       "akamai.net akamaiedge.net akamaihd.net akamaized.net edgekey.net edgesuite.net akadns.net",
		"Anthropic":    "anthropic.com claude.ai claude.com",
		"OpenAI":       "openai.com chatgpt.com oaistatic.com oaiusercontent.com",
		"Discord":      "discord.com discord.gg discordapp.com discordapp.net discord.media",
		"Slack":        "slack.com slack-edge.com slack-msgs.com",
		"Zoom":         "zoom.us zoom.com zoomgov.com",
		"Dropbox":      "dropbox.com dropboxapi.com dropboxstatic.com",
		"Spotify":      "spotify.com scdn.co spotifycdn.com",
		"Adobe":        "adobe.com adobe.io adobelogin.com typekit.net",
		"Valve":        "steampowered.com steamcommunity.com steamstatic.com steamcontent.com steamserver.net",
		"X":            "x.com twitter.com twimg.com t.co",
		"LINE":         "line.me line-apps.com line-scdn.net naver.jp",
		"Fastly":       "fastly.net fastly.com fastlylb.net",
		"Mozilla":      "mozilla.org mozilla.com mozilla.net firefox.com",
		"Notion":       "notion.so notion.com notion.site",
		"Telegram":     "telegram.org t.me telegram.me",
	} {
		for _, s := range strings.Fields(sites) {
			m[s] = org
		}
	}
	return m
}()
