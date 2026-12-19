<p align="center">
  <a href="README.md">English</a> · <a href="README.ja.md">日本語</a> · <b>简体中文</b>
</p>

<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/media/trafend-dark.svg">
    <img src="docs/media/trafend-light.svg" width="252" alt="Trafend">
  </picture>
</h1>

<p align="center">
  <strong>看清应用连到哪里，决定哪些连接可以放行。</strong><br>
  Trafend 流盾是适用于 macOS 和 Windows 的开源应用防火墙，无需注册。
</p>

<p align="center">
  <b><a href="https://github.com/FrankMorn/Trafend/releases/latest">下载最新版</a></b> &nbsp;·&nbsp; <a href="#安装">安装</a> &nbsp;·&nbsp; <a href="#功能一览">功能一览</a> &nbsp;·&nbsp; <a href="#开发">开发</a> &nbsp;·&nbsp; <a href="docs/why.zh-Hans.md">为什么做 Trafend</a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/media/home-dark.png">
    <img src="docs/media/home-light.png" width="880" alt="流量概览">
  </picture><br>
  <sub>文中截图均使用模拟流量。</sub>
</p>

## 安装

从 [发布页](https://github.com/FrankMorn/Trafend/releases/latest) 下载对应系统的安装包。

| 系统 | 安装包 | 开启保护 |
| --- | --- | --- |
| **macOS 15+** | 经 Apple 公证的 `.dmg` | 将 Trafend 拖入「应用程序」并打开。按引导在「系统设置」中允许系统扩展，再允许过滤网络内容。 |
| **Windows 10 / 11** （预览版） | `trafend-setup-….exe` | 安装应用无需管理员权限。首次开启拦截时，需要管理员授权安装后台服务。 |

> [!NOTE]
> Windows 安装包尚未签名，SmartScreen 可能会显示警告。

界面默认跟随系统语言，也可以在设置中切换简体中文、英文或日文。

## 功能一览

### 查看实时数据流

左侧是正在联网的应用，右侧是连接目标。线条越粗，当前传输速度越快。

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/media/flow-dark.gif">
    <img src="docs/media/flow-light.gif" width="780" alt="实时数据流展示各应用与目标网站之间的连接">
  </picture>
</p>

### 新应用第一次联网时，你来决定

比如 Docker 想连接 `production.cloudflare.docker.com`，弹窗会列出目标域名、放行建议和理由。你可以只允许或拒绝这一次，也可以勾选「记住这个选择」。

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/media/prompt-dark.png">
    <img src="docs/media/prompt-light.png" width="340" alt="Docker 联网请求">
  </picture>
</p>

### 应用

按流量排序，查看每个应用的用量和拦截次数。关闭右侧的开关，就能禁止该应用联网。

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/media/apps-dark.png">
    <img src="docs/media/apps-light.png" width="880" alt="Trafend · 应用">
  </picture>
</p>

### 网络活动

哪些网站被拦截得最多？展开统计，点击应用或网站即可筛选记录，查看每次连接的时间和拦截原因。

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/media/activity-dark.png">
    <img src="docs/media/activity-light.png" width="880" alt="Trafend · 网络活动">
  </picture>
</p>

### 按项目查看 AI 编程工具的连接

查看每个项目里 AI 编程工具访问的地址，以及它启动的命令。你可以单独拦截已识别的遥测上报，检查这些命令发起的异常连接。

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/media/agents-dark.png">
    <img src="docs/media/agents-light.png" width="880" alt="智能体网控中的项目与连接">
  </picture>
</p>

### 安全体检

Trafend 每天自动检查，也可以手动复查或导出报告。需要优先处理的发现会排在前面。

- **网络环境** · 查看网关、DNS、局域网设备和开放端口，留意端口扫描或反复登录尝试。
- **设备与隐私** · 检查监控软件、远程控制工具和 HTTPS 解密迹象，回顾近 7 天哪些应用用过摄像头或麦克风。
- **应用行为** · 查看哪些应用在向厂商上报使用统计，排查定时上报或上传量突增。展开「连接与证据」核对细节，再决定是否限制联网。

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/media/checkup-dark.png">
    <img src="docs/media/checkup-light.png" width="880" alt="Trafend · 安全体检">
  </picture>
</p>

<details>
<summary><strong>查看每 5 分钟发送一次数据的示例</strong></summary>

一个后台程序每五分钟就访问同一个地址，可能只是在检查更新。安全体检会列出连接时间、上传量和程序路径，方便你核对来源，再决定是否限制联网。

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/media/privacy-dark.png">
    <img src="docs/media/privacy-light.png" width="780" alt="安全体检中的周期性连接记录">
  </picture>
</p>

</details>

### 过滤与隐私

- **应用规则** · 可以禁止整个应用联网，也可以只拦指定网站。刚开始使用时，可开启学习模式减少弹窗。
- **拦截列表** · 广告与追踪、恶意网站、成人内容三类列表可分别开关。
- **加密 DNS** · 可自选服务商。连接失败时会回退到当前网络的 DNS，过滤规则继续生效。
- **本地记录** · 连接记录保存在本机。Trafend 会联网检查更新、下载拦截列表和识别规则。

## 路线图

- **近期** · 在更多 Windows 设备上验证拦截效果，为安装包签名，降低内存占用。
- **后续** · 入站连接管理、文本规则编辑、跨设备设置同步和团队策略。

[更新日志](CHANGELOG.md) · [反馈问题或提出建议](https://github.com/FrankMorn/Trafend/issues)

## 开发

在仓库根目录用 Go 启动应用。如果没有正在运行的核心，应用会启动内置核心，可在设置中触发「模拟联网」。

```sh
cd app && go run .
```

[Go 核心](core/) · [MyGo UI](app/) · [macOS 系统扩展](macos/) · [核心翻译](core/pkg/l10n/catalog/) · [界面翻译](app/l10n/)

[构建与测试](docs/dev.md) · [macOS 打包](macos/README.md) · [设计文档](docs/design/00-trafend-design.md)

## 许可证

[GPL-3.0](LICENSE)。你可以自由使用、研究、修改和分发 Trafend。分发修改后的版本时，也要以 GPL-3.0 公开源码。

第三方组件和数据的许可见 [docs/licenses/](docs/licenses/)、[app/brand/](app/brand/) 和 [app/devlogos/](app/devlogos/)。「Trafend」名称和图标不随代码授权。分叉的版本请换一个名字。
