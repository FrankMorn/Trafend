<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="app/brand/logo-on-dark.svg">
    <img src="app/brand/logo-on-light.svg" width="88" alt="Trafend">
  </picture>
</p>

<h1 align="center">Trafend 流盾</h1>

<p align="center">
  看得见、管得住：你电脑上的每个程序，连去了哪里。<br>
  给普通人用的应用防火墙，macOS 与 Windows。
</p>

<p align="center">
  <img src="https://img.shields.io/badge/macOS-15%2B-000000?logo=apple&logoColor=white" alt="macOS 15+">
  <img src="https://img.shields.io/badge/Windows-10%20%2F%2011%20预览-0078D4?logo=windows&logoColor=white" alt="Windows 10/11 preview">
  <img src="https://img.shields.io/badge/状态-预览版-orange" alt="预览版">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0-blue" alt="GPL-3.0"></a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/media/flow-dark.gif">
    <img src="docs/media/flow-light.gif" width="780" alt="数据流：应用经过 Trafend 连到哪里">
  </picture>
</p>

*An app-level firewall for everyday people, on macOS and Windows: see which program connects where, decide in plain language, and block ads, trackers and malicious sites on the way. The interface is in Chinese for now.*

## 为什么做 Trafend

看看 2026 年的日本。

6 月，KDDI 托管的邮件系统被零日漏洞打穿，BIGLOBE、NIFTY、J:COM 等 6 家运营商的 1223 万个邮箱地址和 761 万个密码外泄[^kddi]。同一个月，Aflac 日本 438 万客户和代理人的资料被人拿走，里面有 23 万人的银行账户[^aflac]。9 月，Times Car 660 万个会员账户的姓名、住址、生日被窃，其中 160 万个账户的身份验证资料也被访问了[^times]。同月，京王集团被勒索软件攻击，最多约 1063 万人的信息可能外泄，其中包括京王广场酒店约 160 万份海外住客的护照复印件[^keio]。10 月，第一兴商（BIG ECHO）872 万条会员信息可能外泄，起因只是受托公司一名员工的一台电脑中了恶意软件[^dk]。11 月，宜得利公布，最多 3762 万条顾客信息可能流出[^nitori]。

个人信息保护委员会的数字更直白：从 4 月到 10 月中旬，因非法入侵上报的泄露事件有 2094 起，已经是上一年度全年的 1.7 倍，累计涉及约 2.6 亿人份[^ppc]。日本只有 1.2 亿人。你的名字、电话、邮箱和住址，多半早就在某个黑客论坛的压缩包里了，而且不止一份。

这些泄露你管不了。但它们接下来会变成什么，跟你有关系：一封写着你真名、提到你刚买过的东西的「快递通知」，一个看起来是正版的安装包，一个「请更新验证方式」的链接。点下去之后，事情就发生在你自己的电脑上了。第一兴商那 872 万条，就是从一台员工电脑开始的。

**偷东西的程序，第一件事是联网。** 现在最常见的是信息窃取木马：不勒索、不搞破坏，悄悄打包浏览器里存的密码、登录状态和聊天记录，几秒钟发走。它能骗过你的眼睛，但骗不过一件事：东西总要发出去。

**AI 智能体让这件事更近了一步。** 2025 年 8 月，被投毒的 Nx 开发工具包在安装时直接调用开发者电脑上的 Claude Code 和 Gemini CLI，用跳过所有确认的参数让它们去翻 `.env`、密钥和钱包文件，2000 多个密钥被传到了网上[^nx]。今年 2 月更离谱：有人在 GitHub 的一个 issue 标题里藏了一句指令，Cline 项目用来分类 issue 的 AI 机器人照做了，攻击者一路拿到发布凭据，以官方名义发布了被篡改的 Cline，在 npm 上挂了约 8 小时[^cline]。你给 AI 的权限越大，被人借用时能拿走的就越多。

可你看得见这些吗？打开电脑的那一刻，几十个程序就开始联网了：浏览器、聊天软件、办公套件，还有一堆你没听说过的后台助手和 AI 工具。绝大多数是在做正经事，可你看不见，也就分不出哪个不是。老派的防火墙能管，但它们说的是端口、协议、IP 地址，普通人看不懂，最后只能一路点「允许」。

Trafend 想做的事很简单：**把你电脑上每一次联网翻译成人话，摆在你眼前，让你自己做决定。** 陌生程序第一次往外连，先问你；某个工具半夜往陌生地址传了几百 MB，告诉你；AI 智能体把你的代码发去了哪里，让你看清。

它挡不住大公司的服务器被攻破，也不是杀毒软件。它守的是最后一道门：你自己的电脑往外发东西的那一刻。

[^kddi]: [The Japan Times, 2026-07-07](https://www.japantimes.co.jp/business/2026/07/07/companies/kddi-passwords-number/)，[SecurityWeek](https://www.securityweek.com/12-million-impacted-by-data-breach-at-japanese-telco-kddi/)
[^aflac]: [SecurityWeek](https://www.securityweek.com/aflac-japan-data-breach-impacts-4-38-million/)，[Aflac Form 8-K, 2026-06-30](https://www.sec.gov/Archives/edgar/data/0000004977/000162828026046124/afl-20260630.htm)
[^times]: [BleepingComputer](https://www.bleepingcomputer.com/news/security/times-car-confirms-data-breach-affecting-66-million-user-accounts/)
[^keio]: [TechnoEdge, 2026-11-24](https://www.techno-edge.net/article/2026/11/24/5804.html)，[@IT](https://atmarkit.itmedia.co.jp/ait/articles/2611/26/news035.html)
[^dk]: [ビジネス+IT](https://www.sbbit.jp/article/cont1/187367)
[^nitori]: [@IT, 2026-11-10](https://atmarkit.itmedia.co.jp/ait/articles/2611/10/news032.html)，[INTERNET Watch](https://internet.watch.impress.co.jp/docs/news/2154931.html)
[^ppc]: [nippon.com（時事通信）](https://www.nippon.com/ja/articles/-/56646)，[サイバーセキュリティ.com](https://cybersecurity-jp.com/news/117908)
[^nx]: [Socket](https://socket.dev/blog/nx-packages-compromised)，[BleepingComputer](https://www.bleepingcomputer.com/news/security/ai-powered-malware-hit-2-180-github-accounts-in-s1ngularity-attack/)
[^cline]: [Cloud Security Alliance](https://labs.cloudsecurityalliance.org/research/csa-research-note-clinejection-prompt-injection-cicd-cache-p/)，[Snyk](https://dev.to/snyk/how-clinejection-turned-an-ai-bot-into-a-supply-chain-attack-4hke)

## 理念

- **说人话。** 「Spotify 想连接 api.spotify.com」，而不是「出站 TCP 443 → 35.186.224.25」。每一次拦截都写明原因：哪个列表、哪一条。
- **你说了算，但不烦你。** 新程序第一次联网先问你；刚装好的头 15 分钟先学习，不打扰；全屏、演示、勾选专注模式或者人不在电脑前时不弹窗，回来再补问。
- **先看见，再管住。** 数据流、每个应用的流量和常去的网站、每小时的趋势，都在首页。看懂了，才谈得上管。
- **老实。** Trafend 会自检保护是不是真的生效；安全体检只给线索和证据，不替你下结论、不动你的软件；做不到的事直接说做不到。
- **数据留在本机。** 没有账号，不收集你的任何数据。Trafend 自己联网只为三件事：下载拦截列表、更新识别规则，以及把 DNS 查询加密发给你选的服务商。

## 它能做什么

**新程序联网，先问你。** 小窗口告诉你是谁、想连哪里、程序在哪个文件夹、是谁启动的。没回答之前，它的连接先被挡住。

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/media/prompt-dark.png">
  <img src="docs/media/prompt-light.png" width="340" alt="询问小窗">
</picture>

**智能体网控。** 看清 AI 编程工具在哪个项目里、把你的代码和对话发去了哪里；它们自己的统计上报一键拦掉；它们启动的命令连了不该连的地方，会提醒你看一眼。

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/media/agents-dark.png">
  <img src="docs/media/agents-light.png" width="780" alt="智能体网控">
</picture>

**安全体检。** 有人扫描本机端口或反复尝试登录时立即提醒；找出电脑上可能在监视你的东西：终端管控软件、解密你 HTTPS 的证书、远程控制工具，以及行为可疑的程序，比如每 5 分钟准时往同一个地址发一次数据，或者半夜悄悄上传了几百 MB。每一条都带证据，由你判断。

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/media/privacy-dark.png">
  <img src="docs/media/privacy-light.png" width="780" alt="安全体检：应用联网行为">
</picture>

**还有：**

- 加密 DNS（Cloudflare、Quad9、AdGuard、阿里、腾讯 DNSPod），连不上时自动退回网络自带的 DNS，拦截照常
- 广告追踪、恶意网站、成人内容三类拦截列表，一个开关一类
- 每个应用一个「允许联网」开关，也可以只拦它的某几个网站
- 用人话写的连接记录，可筛选；每条都能看到是谁、什么时候、为什么
- 识别酒店和机场 Wi‑Fi 的登录页；一键暂停；Windows 上有游戏模式，给带反作弊的游戏让路
- 菜单栏常驻、开机自启、系统通知

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/media/home-dark.png">
  <img src="docs/media/home-light.png" width="780" alt="概览">
</picture>

## 安装

**macOS 15 或更新版本：** 从 [Releases](../../releases/latest) 下载 `.dmg`，把 Trafend 拖进「应用程序」后打开。安装包已经过 Apple 公证。以后有新版本，Trafend 会提示你，点「更新并重启」就好。

第一次开启保护时，macOS 会请你确认两次：先在「系统设置」里允许 Trafend 的系统扩展，再允许它过滤网络内容。Trafend 会一步步告诉你在哪里点。

**Windows 10 / 11（预览）：** 从 [Releases](../../releases/latest) 下载 `trafend-setup-….exe` 安装，不需要管理员权限。安装包还没有代码签名，SmartScreen 会提示「Windows 已保护你的电脑」，点「更多信息」→「仍要运行」。要真实拦截时，Trafend 会请你同意一次管理员权限，安装后台服务。Windows 版还在实测中，遇到问题欢迎提 [Issue](../../issues)。

## 路线图

**已经可以用**

- [x] macOS：系统扩展（内容过滤 + DNS 代理），Developer ID 签名并公证
- [x] 新应用询问、按应用开关、按网站拦截、学习模式
- [x] 加密 DNS、三类拦截列表、强制门户识别、自检
- [x] 数据流、流量统计、人话连接记录
- [x] 智能体网控：识别 AI 编程工具和它们启动的命令，按项目区分
- [x] 安全体检：外部探测（端口扫描、反复登录）、监控软件、HTTPS 解密、远程控制、可疑联网行为
- [x] 应用内更新：签名的更新包，系统扩展跟着一起更新

**接下来**

- [x] 第一个公开版本：v0.1.0
- [ ] Windows 版正式可用：后台服务和真实拦截的实测、代码签名（安装包已有）
- [ ] 英文界面
- [ ] 更省内存：只留菜单栏时释放主窗口（约 110 MB → 85 MB）；拦截列表换成更紧凑的存法

**以后**

- [ ] 入站连接管理
- [ ] 文本规则编辑，给想自己写规则的人
- [ ] 多台设备之间同步设置
- [ ] 团队版：为一组电脑统一下发智能体和应用的联网策略

想法和问题欢迎提 [Issue](../../issues)。

## 开发

Go 写的核心（`core/`）负责 DNS、拦截列表、判定和记录；界面（`app/`）用 [MyGo](https://github.com/egoist/mygo) 和 lobe-mygo；macOS 的系统扩展在 `macos/`。没有真实拦截时，核心可以用模拟流量运行，任何系统上都能开发：

```sh
cd app && go run .
```

运行、测试、打包和代码结构见 [docs/dev.md](docs/dev.md)，macOS 打包见 [macos/README.md](macos/README.md)，设计见 [docs/design/](docs/design/00-trafend-design.md)。

## 许可证

[GPL-3.0](LICENSE)。你可以自由使用、研究、修改和分发 Trafend；分发修改后的版本时，也要以 GPL-3.0 公开源码。

第三方组件和数据的许可见 [docs/licenses/](docs/licenses/)、[app/brand/](app/brand/) 和 [app/devlogos/](app/devlogos/)。「Trafend」名称和图标不随代码授权：分叉的版本请换一个名字。
