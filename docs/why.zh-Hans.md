[← Trafend](../README.zh-Hans.md)

# 为什么做 Trafend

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
