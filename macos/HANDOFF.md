# macOS handoff (2026-12-12)

给在 Mac 上接手的人（或 Claude 会话）。上一次在真 Mac 上跑是 2026-12-10：扩展能激活，DNS 过滤和按应用判断连接都通了（见 [README.md](README.md)）。之后的工作都在 Windows 上做，Mac 部分只做了交叉编译（`GOOS=darwin go vet`）和用样例输出的单元测试，**没在真 Mac 上跑过**。

## 先构建

```sh
git pull
scripts/build-macos.sh --install
```

然后打开 /Applications/Trafend.app。数据和日志在 `/Library/Application Support/Trafend`（`Data/core.log`）。不想开界面时，可以用 trafendctl 直接调 API：

```sh
cd core && go build -o /tmp/trafendctl ./cmd/trafendctl
sudo /tmp/trafendctl -data '/Library/Application Support/Trafend' privacy.scan
sudo /tmp/trafendctl -data '/Library/Application Support/Trafend' privacy.get
```

## 要在 Mac 上验证的

按顺序，每项都记下结果（好的、坏的都要）。

### 1. 隐私体检（新代码，最需要验证）

- 代码：`core/internal/privacy/inventory_darwin.go`（读系统）、`mac_parse.go`（解析，无构建标签，Windows 上也能测）、`kernel.go`、`scan.go`。
- 它会跑这些命令，每个限时 10 秒：
  - `ps -axo comm=`
  - `systemextensionsctl list`
  - `kmutil showloaded --list-only`
  - `security find-certificate -a -p /Library/Keychains/System.keychain`
  - `profiles status -type enrollment`
  - `dsconfigad -show`
  - 对每个候选程序跑 `codesign -dvv`
- 它还会读这些位置：
  - `/Library/LaunchDaemons`、`/Library/LaunchAgents`、`/Users/*/Library/LaunchAgents` 里的 plist（只解析 XML plist，二进制 plist 会跳过）；
  - `/Applications/*.app` 和 `/Applications/*/*.app`（跳过 `com.apple.*`）。
- 要看的：
  - [ ] 体检能跑完，不卡住。记下耗时：`codesign` 跑多了可能很慢。
  - [ ] 一台干净的个人 Mac 应该没有发现。凡是有的都是误报，记下来是哪条特征（mark）命中了什么。
  - [ ] 装一个名单里的软件（比如 TeamViewer、AnyDesk、RustDesk 或 Chrome 远程桌面主机端），能被认出来。
  - [ ] 系统扩展：装了 Little Snitch、LuLu 之类的网络扩展（ne）时，它们显示为“系统扩展「…」”，不算误报成监控。Trafend 自己的扩展不能出现在发现里。
  - [ ] 用 MDM 登记过的 Mac（有的话），会出现“已登记到设备管理”，并带上 MDM 服务器域名。
  - [ ] 二进制 plist 很常见。如果很多 LaunchDaemon 因为是二进制 plist 被跳过，可以改用 `plutil -convert xml1 -o - <file>` 转成 XML 再解析。
- 特征名单在 `core/internal/catalog/data/privacy.json`，196 款，约 100 款有 macOS 特征：Team ID、Bundle ID、launchd 标签、安装路径。
  - 改完 JSON 必须跑 `cd core && go run ./cmd/catalogtool manifest`，否则内置名单校验失败会 panic。
  - 再跑 `go test ./internal/privacy/`，其中 `TestMacMarksMissOrdinarySoftware` 是 Mac 常见软件的误报语料。在真 Mac 上看到的常见软件路径和签名，可以补进这份语料。

**结果（2026-12-11，Apple Silicon，macOS 27，个人 Mac）**：

- 能跑完：读系统 0.28 秒，连同对 188 个程序跑 `codesign` 共约 3.3 秒（以普通用户跑 `TRAFEND_LIVE_PRIVACY=1 go test -run LiveSystem`；它现在和引擎一样在 Mac 上用 `CodeSign`）。
- 二进制 plist 不是问题：`readPlist` 读不了时已经用 `plutil` 转。跳过的只有 Google 停用后留下的空 plist（`<dict/>`），以及只有 root 能读的 LaunchDaemon（引擎以 root 运行，能读到）。
- 误报 1 条，已改：Tailscale 的网络扩展被报成「有 1 个不认识的第三方组件在内核里监视」（warn）。Mac 上的 VPN、代理、防火墙都是网络扩展，现在单列为 info「装了 N 个网络扩展」（`sysext-net`）；端点安全扩展和内核扩展仍是 warn，用词改成「系统底层」「系统扩展」。
- Trafend 自己的扩展没出现在发现里；系统钥匙串里没有多出的根证书；没登记 MDM，也没加域。
- 没验证：装了名单里的远程控制软件时能否认出、MDM 登记过的 Mac。手头没有。
- 小缺口：用 `/bin/bash -c …` 跑脚本的 launchd 任务，程序路径取到的是 `/bin/bash`，按 Apple 程序跳过了。

### 2. 智能体网控在 Mac 上是空的（要实现）

- Windows 上，`core/internal/platform/winfw/proc_windows.go` 会沿父进程链往上找，填 `Process.Agent`：是哪个 AI 编程工具的哪次运行、项目目录、从哪个程序启动的。它也会填 `Process.Responsible`，用于工具链归因（go、npm、python 是被谁启动的）。
- macOS 的 bridge（`core/bridge`、`TrafendExtension`）两样都不填，所以 Mac 上：
  - 「智能体网控」页面没有会话；
  - 开发工具发起的连接不会归到启动它的 IDE 或终端。
- 实现思路：扩展以 root 运行，可以在 Go 里做，不用改 Swift。
  - 用 `sysctl kern.proc.pid.<pid>`（`kinfo_proc.kp_eproc.e_ppid`）取父进程。
  - 用 `proc_pidpath` 取路径。
  - 用 `proc_pidinfo(PROC_PIDVNODEPATHINFO)` 取工作目录。后两个需要 cgo 和 libproc；bridge 本来就用 cgo 构建。
  - 判断逻辑尽量和 Windows 共用：`agentOf`、`toolchainParent` 里与平台无关的部分可以挪到 `platform` 包。
  - 模拟器（`platform/sim.go`）里有期望的数据形状。

**结果（2026-12-11，已实现并在真 Mac 上验证）**：

- 新包 `core/internal/platform/proctree`：沿父进程链找智能体（`Agent`）和工具链（`Responsible`）的逻辑，与平台无关，用 OS 接口一次读一个进程。Windows 的 `proc_windows.go` 仍是自己的一份，可以以后改用它。
- `core/internal/platform/darwinproc`：父进程和启动时间用 sysctl（`kinfo_proc`），路径用 `proc_pidpath`，工作目录用 `PROC_PIDVNODEPATHINFO`，命令行用 `kern.procargs2`。
- bridge 对每个连接和每次 DNS 查询调 `tree.Fill`。找到的工具链父进程由 Swift 新加的回调 `TrafendSetDescribe` 按 PID 描述（带签名），所以和它自己联网时是同一个应用。
- Mac 上的 Claude Code 是 `~/.local/share/claude/versions/2.1.337`（文件名是版本号）：`known.AgentOf` 和应用名现在都认这种「versions 目录下以版本号命名的文件」。
- 实测：在 Terminal 里的 Claude Code 会话中跑 `curl`，记录为 claude 会话，项目目录 `/Users/frank/playground/Trafend`，经由 Terminal；`go run` 出的临时程序记为 Go（`dev:go`），同样归到这个会话。另一个由 magpie 启动的 Claude Code 也认出来了。
- `Launcher` 在 Mac 上不填：它目前只服务于 Windows 的安装目录判断（`installRoot`）。
- 改名前已经建过的「2.1.341」这类应用记录，名字可能还是版本号。

### 3. 界面上新加的（在 Windows 上测过）

- [ ] 菜单栏：有两个以上应用在等你决定时，菜单里会出现「全部拒绝（N 个）」，以及「允许 某公司 的 N 个程序」（只在同一个验证过的签名下有两个以上程序时出现）。弹窗和首页也有这两个操作。
- [ ] 「记录」页的统计默认收起。
- [ ] 隐私体检页面的建议文字，在 Mac 上显示的是 Mac 版本（`adviceMac`，通过 `scan.go` 的 `pick()` 选）。

### 4. README 里还没做的

Developer ID 签名、公证和带签名的应用内更新都已接通（`scripts/build-macos.sh --release [--upload]`，2026-12-12；更新签名私钥在 `~/Library/Application Support/mygo/update-keys/`，不进仓库，务必备份）；还没做：M0 的 V3、V4、V5、V6、V10。见 [README.md](README.md) 和设计文档 §13。

### 5. Windows 包和火绒（2026-12-12，Windows 上做的）

火绒会把去掉符号表（`-s -w`，MyGo 默认）、又以 Windows 服务方式运行网络拦截的 Go 程序删掉，报 `HackTool/CoinMiner.m` 或 `Backdoor/Agent.oi`，签不签名都一样。保留符号表就不报。排除过的原因：WinDivert 驱动、`popular.txt` 里的 `2miners.com`（已删）、Authenticode 签名。

- `scripts/build-windows.sh` 现在默认保留符号表（`MYGO_LDFLAGS="-s=false -w=false"`），在 Mac 上交叉编译也一样。程序约 32 MB，安装包约 16 MB。
- 同一个脚本在 Windows 上找到 signtool 和 eToken 里的代码签名证书时会自动签名（`TRAFEND_SIGN=0` 关掉）。在 Mac 上不签。
- [x] （v0.1.1 已解决：Mac 上重新打了 Windows 包，见 [docs/HANDOFF-windows.md](../docs/HANDOFF-windows.md)）**v0.1.0 的 Windows 文件只换了一半：** `trafend-setup-0.1.0-amd64.exe` 已经换成保留符号表、没签名的新包，`SHA256SUMS` 也重新生成了；但 `trafend-0.1.0-windows-amd64.tar.gz` 和 `update-windows-amd64.json` 还是旧的（去掉了符号表）。生成这两个文件要用更新签名私钥，私钥只在 Mac 上。下次在 Mac 上执行 `scripts/build-windows.sh --upload` 会一起换掉。
- 给火绒的误报申报材料还没提交。

### 6. 弹窗的“建议允许”在 Mac 上几乎没有（要实现，2026-12-18）

Windows 上，弹窗按签名给建议（`core/internal/prompt/prompt.go` 的 `advise`）：签名者在 winget 厂商名单里（`known.Publisher`），或者签名者和“已安装的程序”里登记的发布者一致（`core/internal/installed`，只在 Windows 上有）。Mac 上这两条都用不上：`teamId` 是 10 位团队编号（如 `EQHXZ8M8AV`），不是公司名。所以 Mac 现在只有“系统组件”“建议拒绝”和少数常见软件会给建议。

Mac 上更好的依据，按效果排序。都在 `macos/TrafendExtension/ProcessInfo.swift` 的 `describe` 里读，结果随进程信息交给核心：

1. **苹果公证（最重要）**：用 `SecRequirementCreateWithString("notarized", …)`，再用 `SecStaticCodeCheckValidity(staticCode, [], req)` 检查。通过就在 info 里加 `"notarized": true`。macOS 10.15 起，App Store 以外分发的软件基本都经过公证，苹果在公证时扫描恶意软件，所以这一条相当于 Windows 上的“名单加已安装的程序”。
2. **App Store 应用**：用要求 `anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.9]` 检查，通过就加 `"appStore": true`。
3. **开发者名字**：`SecCodeCopySigningInformation` 的 `kSecCodeInfoCertificates` 第一个证书，用 `SecCertificateCopySubjectSummary` 读出名字，比如 “Developer ID Application: Google LLC (EQHXZ8M8AV)”，去掉前缀和括号得到 “Google LLC”，填进 `vendor`。弹窗显示的是名字，不是编号。用这个名字查 `known.Publisher`，winget 名单也能用上一部分。

核心要配合改的：
- `platform.Process` 加 `Notarized`、`AppStore`；
- `apitypes.App` 存这两项（`apps.describe`）；
- `advise` 里加两条：App Store →“从 App Store 安装”；已公证、位置可信 →“已通过苹果公证”。Windows 的 `installed.Store` 那一条在 Mac 上换成 `AppStore` 字段。

公证检查要读文件做签名校验，比较慢：按可执行文件路径和修改时间缓存，不要每个连接都查。

可选的补充：Homebrew Cask 名单（BSD-2）里有约 7000 个常见 Mac 软件的应用标识，可以当作名单用。有了公证检查，这一条意义不大，先不做。

验证：
- 打开一个从官网下载的应用（比如 Chrome），弹窗应该是“✓ 建议允许 · 已通过苹果公证”，显示 Google 的名字；
- App Store 的应用显示“从 App Store 安装”；
- 自己编译、没签名的程序不给建议；
- 放在“下载”文件夹里的未签名程序“建议拒绝”。

## 已知缺口

- Apple 自带的远程管理（ARD、屏幕共享）开没开，现在不检测：清单会跳过 Apple 的程序。可以检测的线索：`ARDAgent` 进程在跑、`com.apple.screensharing` 这个 launchd 任务被启用、存在 `/Library/Preferences/com.apple.RemoteManagement.plist`。这些都没核实过。
- 下面这些软件没找到 Mac 版特征，名单里只有 Windows 特征：
  - 日本：LanScope、MaLion、AssetView、i-FILTER；
  - 中国：IP-guard、天锐绿盾、亿赛通、360 企业版、奇安信天擎；
  - MDM：Mosyle、Addigy、Hexnode、FileWave；
  - 监控：Kickidler、Veriato 等。

  手头有其中某款装在 Mac 上的话，可以从 `codesign -dvv`、`systemextensionsctl list` 和 LaunchDaemons 里取特征补进名单。没核实的猜测不要放进去。
- 会同时签名无害软件的 Team ID 不能当特征（微软、Zoho、GoTo、思科、Palo Alto、Splashtop、RealVNC、赛门铁克、Code42、AhnLab）。查看器端也不能当特征：查看器是用来控制别人电脑的，装了它不代表这台电脑能被别人控制。
- 联网行为新增的检测（core/internal/risk/more.go、inbound.go）在 Mac 上只有一部分生效：
  - 被扫描和被爆破：Windows 靠 WFP 的端口扫描丢弃事件，系统防火墙丢掉的探测也能看到（`platform.DropReporter`）。Mac 的拦截器没实现它，内核只能数到经过 NE 过滤器的入站连接，也就是有程序在监听的端口。连到没人监听的端口的探测（典型的端口扫描）看不到。可以考虑读 pf 或 socketfilterfw 的日志，没核实过。
  - 新开监听端口：需要拦截器实现 `platform.ListenerLister`。Mac 可以用 `proc_pidinfo` 枚举 socket，或解析 `lsof -iTCP -sTCP:LISTEN`。还没做。
  - 系统工具联网：名单里 Mac 只有 `osascript`、`curl`。proctree 只给脚本运行时取命令行，`known.WantsCmdline` 要加上这两个，证据里才会有命令行。启动它的程序（StartedBy）已经有了。
  - 从下载或临时文件夹运行：路径规则已经包含 `~/Downloads` 和 `/private/var/folders`，没在 Mac 上验证过。

## 规矩

- 只检测和告知。不做规避；除了用户自己点的拦截，不自动拦任何东西。
- 依赖的许可证只能是 MIT、BSD、Apache 或 ISC。LGPL 只能动态链接。不要 GPL。
- 只在本地提交，攒够一批、经用户同意再推送。
- 界面文字不要让人以为是内置的 AI 聊天；那个页面叫「智能体网控」。
- 构建、目录和名单文件的说明见 [docs/dev.md](../docs/dev.md)。

### 安全体检新增项在 Mac 上的缺口（2026-12-18）

Windows 已实现，Mac 目前是空实现，界面会隐藏对应分组或显示「此平台暂不支持」：

- **对外开放**：UPnP 读取是跨平台的，可以直接用。Mac 拦截器还没实现 `platform.PortLister`，需要用 `proc_pidinfo`（`PROC_PIDLISTFDS` 和 socket 信息）列出 TCP 监听和 UDP 绑定的端口。底部「Windows 防火墙」那句提示也要换成 Mac 的说法。
- **开机启动与后台**（`internal/persist`）：需要读 LaunchAgents / LaunchDaemons（`/Library/…` 和 `~/Library/…`）、登录项（SMAppService / BTM，`sfltool dumpbtm`）、cron 和 periodic；签名沿用现有的 codesign 辅助函数。
- **网络环境与局域网设备**（`internal/netenv`）：`Read()` 现在返回空。需要读默认路由和网关（sysctl `NET_RT_DUMP`）、邻居表（`RTF_LLINFO`）、DNS（SystemConfiguration）、SSID（CoreWLAN，要定位权限）。Mac 没有网络分类，只能让用户自己标。「公共网络自动收紧入站」还要在 verdict 的 `decideScope` 里接上。
- **摄像头与麦克风**（`internal/capaccess`）：需要读 TCC 数据库或统一日志（`kTCCServiceCamera` / `Microphone`），要完全磁盘访问权限。
- **残留后台**：`installed.Products` 在 Mac 上是空的。需要 /Applications 加 receipts 作为已装清单，再查 LaunchAgents / LaunchDaemons 里的残留。
- **计费网络**：`detect_other.go` 现在永远返回非计费，需要用 NWPathMonitor 的 `isExpensive` / `isConstrained`。定时规则本身不分平台，切断已有连接要求拦截层支持 CanRetroDrop。
- **网络诊断**：`links_other.go` 返回「无法判断」，「网络连接」这一步要补上默认路由和网卡类型。
- 遥测识别与拦截、导出报告都是跨平台的。
