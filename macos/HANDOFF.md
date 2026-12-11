# macOS handoff (2026-12-11)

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

- Windows 上，`core/internal/platform/windivert/proc_windows.go` 会沿父进程链往上找，填 `Process.Agent`：是哪个 AI 编程工具的哪次运行、项目目录、从哪个程序启动的。它也会填 `Process.Responsible`，用于工具链归因（go、npm、python 是被谁启动的）。
- macOS 的 bridge（`core/bridge`、`TrafendExtension`）两样都不填，所以 Mac 上：
  - 「智能体网控」页面没有会话；
  - 开发工具发起的连接不会归到启动它的 IDE 或终端。
- 实现思路：扩展以 root 运行，可以在 Go 里做，不用改 Swift。
  - 用 `sysctl kern.proc.pid.<pid>`（`kinfo_proc.kp_eproc.e_ppid`）取父进程。
  - 用 `proc_pidpath` 取路径。
  - 用 `proc_pidinfo(PROC_PIDVNODEPATHINFO)` 取工作目录。后两个需要 cgo 和 libproc；bridge 本来就用 cgo 构建。
  - 判断逻辑尽量和 Windows 共用：`agentOf`、`toolchainParent` 里与平台无关的部分可以挪到 `platform` 包。
  - 模拟器（`platform/sim.go`）里有期望的数据形状。

### 3. 界面上新加的（在 Windows 上测过）

- [ ] 菜单栏：有两个以上应用在等你决定时，菜单里会出现「全部拒绝（N 个）」，以及「允许 某公司 的 N 个程序」（只在同一个验证过的签名下有两个以上程序时出现）。弹窗和首页也有这两个操作。
- [ ] 「记录」页的统计默认收起。
- [ ] 隐私体检页面的建议文字，在 Mac 上显示的是 Mac 版本（`adviceMac`，通过 `scan.go` 的 `pick()` 选）。

### 4. README 里还没做的

Developer ID 签名和公证，以及 M0 的 V3、V4、V5、V6、V10。见 [README.md](README.md) 和设计文档 §13。

## 已知缺口

- Apple 自带的远程管理（ARD、屏幕共享）开没开，现在不检测：清单会跳过 Apple 的程序。可以检测的线索：`ARDAgent` 进程在跑、`com.apple.screensharing` 这个 launchd 任务被启用、存在 `/Library/Preferences/com.apple.RemoteManagement.plist`。这些都没核实过。
- 下面这些软件没找到 Mac 版特征，名单里只有 Windows 特征：
  - 日本：LanScope、MaLion、AssetView、i-FILTER；
  - 中国：IP-guard、天锐绿盾、亿赛通、360 企业版、奇安信天擎；
  - MDM：Mosyle、Addigy、Hexnode、FileWave；
  - 监控：Kickidler、Veriato 等。

  手头有其中某款装在 Mac 上的话，可以从 `codesign -dvv`、`systemextensionsctl list` 和 LaunchDaemons 里取特征补进名单。没核实的猜测不要放进去。
- 会同时签名无害软件的 Team ID 不能当特征（微软、Zoho、GoTo、思科、Palo Alto、Splashtop、RealVNC、赛门铁克、Code42、AhnLab）。查看器端也不能当特征：查看器是用来控制别人电脑的，装了它不代表这台电脑能被别人控制。

## 规矩

- 只检测和告知。不做规避；除了用户自己点的拦截，不自动拦任何东西。
- 依赖的许可证只能是 MIT、BSD、Apache 或 ISC。LGPL 只能动态链接。不要 GPL。
- 只在本地提交，攒够一批、经用户同意再推送。
- 界面文字不要让人以为是内置的 AI 聊天；那个页面叫「智能体网控」。
- 构建、目录和名单文件的说明见 [docs/dev.md](../docs/dev.md)。
