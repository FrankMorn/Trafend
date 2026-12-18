# Windows handoff (2026-12-12)

给在 Windows 上接手的人（或 Claude 会话），从 Mac 那边交过来。上一份是反方向的：[macos/HANDOFF.md](../macos/HANDOFF.md)，规矩也在那份的最后一节，这里照旧。

## 先做：同步仓库（历史改过）

在 Windows 上做的 4 个提交（`lists: … 2miners.com`、`service: a file already the same …`、`build-windows.sh: keep the symbol table …`、`macos/HANDOFF.md: … Huorong …`）用的是个人邮箱，已经在 Mac 上改写成匿名邮箱并强制推送。内容没变，提交哈希变了。

1. 先看本地有没有没推送的提交：`git log origin/main..HEAD`（这时 origin/main 还是旧的）。
2. 拉取：
   - 没有没推送的提交：`git fetch origin && git reset --hard origin/main`
   - 有：`git pull --rebase`。那 4 个旧提交和远程改写后的补丁相同，rebase 会自动跳过，只把你新的提交接上去。
3. 设成匿名邮箱，以后就不会再出现个人邮箱：

   ```sh
   git config user.name "Frank"
   git config user.email "51055945+FrankMorn@users.noreply.github.com"
   ```

推送前用 `git log --format='%h %ae %ce' origin/main..HEAD` 确认一遍。

## v0.1.1：草稿已上传，等用户发布

Mac 和 Windows 的文件都在 GitHub 的 v0.1.1 发布草稿里：安装包、更新包、0.1.0 → 0.1.1 增量包、`SHA256SUMS`。Windows 安装包在 Mac 上交叉编译，保留了符号表，**没有 Authenticode 签名**。发布说明是 `CHANGELOG.md` 的 0.1.1 一节。草稿的目标是 `main`，发布时才打标签。

v0.1.0 的 Windows 文件「只换了一半」的问题（见 macos/HANDOFF.md 第 5 节），发了 0.1.1 就不用管了：0.1.0 的用户会更新到 0.1.1。

### 这一版修的，来自一位 Windows 用户的反馈

1. **欢迎页选「安静熟悉一天」，实际只学习了 15 分钟。**
   - 原因：点「开启保护」时连着的是 App 内置的临时核心，选择发给了它。之后装上的 TrafendCore 服务用自己全新的数据目录启动，用的是默认的 `learnFirstRun`（15 分钟）。
   - 改法：界面把选择记进 prefs（`LearnChosen`、`LearnUntil`）。每次 `refreshAll` 都调 `syncLearn`，让连着的核心跟上这个选择。首页手动「结束学习」会清空 `LearnUntil`。见 `app/dialogs.go`、`app/learn_test.go`。
2. **Trafend 把自己的主界面拦下，等用户审批。**
   - 原因：服务只把自己的 PID 当成 Trafend。主界面是另一个进程，在 `%LOCALAPPDATA%\Programs\Trafend`，又没有签名，于是被当成陌生的新程序。
   - 改法：服务用 `engine.Options.Self` 认出主界面：程序文件和服务自己的 exe 完全相同（SHA-256 一致），就记成 `apps.SelfID`。见 `app/internal/service/service_windows.go` 里的 `sameProgram`、`core/internal/apps` 里的 `SetSelf` 和 `TestSelfRecognized`。macOS 不用改，系统扩展本来就按 Team ID 认自己。
   - 已知空档：App 自己更新后、服务还没更新前，两边文件不同，主界面又会被当成新程序，直到用户按提示更新服务。
3. **提示弹窗不出来：原因还没确定，可能只有这位用户会遇到。**
   - 代码里会让弹窗暂停的情况：`SHQueryUserNotificationState` 报告全屏、D3D 全屏、演示或 quiet time，或者超过 3 分钟没有输入（`app/internal/quiet/quiet_windows.go`）。
   - 怀疑是某个常驻最上层的叠加层（游戏覆盖层、动态壁纸之类）让 Windows 一直报告「全屏」。也可能只是问题 2 的连带反应。
   - 「设置 → 诊断信息 → 复制」的末尾现在多了 `[window]` 一节：有几个问题在等、要不要问、弹窗显示了没有、`quiet:` 的原因。

## 要在 Windows 上验证的（需要管理员权限和真实拦截）

- [ ] **全新安装：**
  - 先卸载 0.1.0：设置里的卸载项，再在 Trafend 里卸载服务，或者 `Trafend.exe -uninstall-service`。删掉 `%LOCALAPPDATA%` 和 ProgramData 下 Trafend 的数据目录。
  - 安装 `trafend-setup-0.1.1-amd64.exe`，欢迎页选「一天」，开启保护，再按提示安装后台服务。
  - 首页的学习横幅应该显示「还剩约 24 小时」，不是 15 分钟。
- [ ] **主界面不被拦：**
  - 在「设置 → 版本」点检查更新，不应弹出关于 Trafend 自己的提问。
  - 连接记录里，主界面的连接应该写成「Trafend 自己的连接」。
  - 应用列表里不应出现第二个 Trafend。
- [ ] **从 0.1.0 更新：**
  - 装着 0.1.0 时，点「更新并重启」。
  - 重启后应该提示后台服务需要更新，同意一次 UAC。
  - 更新服务后，上面两项都要成立。
- [ ] **弹窗：**
  - 新程序第一次联网时，应该弹出小窗。
  - 如果不弹，复制诊断信息，看 `[window]` 一节里的 `asking` 和 `quiet`。
- [ ] **火绒：** 用 0.1.1 的安装包和装好的 `Trafend.exe` 各扫一次。

## 还没做的

- [ ] **给火绒提交误报申报。** 材料参考 macos/HANDOFF.md 第 5 节。
- [ ] **Authenticode 签名。** `build-windows.sh` 在 Windows 上找到 signtool 和 eToken 证书会自动签名，但更新包的签名私钥只在 Mac 上。
  - 签名会改变 `Trafend.exe` 的内容，所以 exe 必须在 Windows 上先签好，再由 Mac 打成更新包并签更新签名。否则安装包里的 exe 和更新包里的 exe 会不一样。
  - 这个流程还没设计。在那之前，发版都在 Mac 上执行 `scripts/build-windows.sh --upload`，不签名。
- [ ] **释放主窗口内存。** 只留托盘时把主窗口整个销毁，内存能从约 110 MB 降到 85 MB，已经写进 README 的路线图。

## 这次 Mac 那边顺手改的，Windows 上会用到

- `scripts/build-windows.sh`：
  - 签名那一步在不是 Windows 的系统上返回 1，`set -e` 把它当成出错退出，现在改成 `return 0`；
  - 往草稿上传后重新生成 `SHA256SUMS` 时，改用 `gh release view`。按标签调 API 找不到草稿，会 404。
- （已过时）WinDivert 的文件挪到了 `app/resources/windows-amd64/`：WFP 分支已经删掉了 WinDivert，见下一节。

## WFP 分支（2026-12-18，Windows 上做的）：不再用 WinDivert

分支 `wfp`，用户要求：WFP 做默认，WinDivert 删掉。安装包里不再有任何驱动。

- 拦截层改成 `core/internal/platform/winfw`：
  - **发现连接**用 ETW（Kernel-Network 的连接、断开、收发字节，Kernel-Process 的进程启动），不装驱动，要管理员权限，服务本来就有。
  - **拦截**用 WFP 筛选规则（程序 + 远程地址），放在动态会话里，服务停止或崩溃时 Windows 自动删掉。
  - WFP 自己的“已放行连接”事件一直收不到，开不开安全审核都一样，所以发现连接改用 ETW。
- **限制**：连接不能停住等用户回答。没决定的应用第一条连接会被切断（IPv4 TCP），允许后要程序重试或用户重开。也没有 TLS 指纹。
- **域名拦截**：服务在 `127.0.0.53:53` 跑核心的 DNS 服务器，再加一条本地 NRPT 规则，把所有域名（`.`）交给它。服务停止、启动失败、卸载或者崩溃后再启动时，规则都会删掉。组策略里有 NRPT 规则时，本地规则不生效，会记一条日志。
- 升级时服务会删掉旧的 WinDivert 文件；驱动还加载着的话，要到重启后才删得掉。
- 实测：火绒开着不报，能拦住，用户确认过。
- [x] 用新包装服务，验证 NRPT：「记录」里能看到域名，广告域名被拦（用户 2026-12-18 确认）。
- [ ] 浏览器开了“安全 DNS”（DoH）会绕过 NRPT，以前用 WinDivert 也一样。
- [ ] macOS 不受影响。

### 提前拦截（2026-12-18）

ETW 在连接建立之后才报告，晚大约 1 秒，所以没决定过或已拒绝的应用，启动时的短请求（比如查更新）可能在被切断前就完成了。现在 Kernel-Process 一报告进程启动，引擎就判断（`Prejudge`，用 `apps.Peek`，不新建记录）：这个程序是否已被拒绝，或者没决定过、按设置要询问。是的话，立即给它的 App ID 加上一条拦截所有外连的 WFP 规则。被这条规则挡下的连接会触发询问；用户允许（包括“这次允许”）后，引擎调用 `ReleaseApp` 撤掉规则。

- 实测 `TestPrejudgeLive`：一个启动 2 秒后才联网的程序被提前拦住，询问照常弹出，放行后能连上。测试时要先停掉 TrafendCore 服务，因为两者共用 ETW 会话和 WFP 规则组。
- 整个程序的拦截规则不拦本机回环（127.0.0.1、::1），本机程序之间的通信不算联网。
- ETW 会话的 FlushTimer 用毫秒（`EVENT_TRACE_USE_MS_FLUSH_TIMER`，100 ms）。原来是 1 秒，启动 2 秒后就联网的程序有时会比进程启动事件先连出去。
- 在装了 Trafend 的机器上跑测试：后台服务会把测试程序当成没决定过的应用，提前拦截。跑 winfw 实测和 app 测试前，先停掉 TrafendCore。
- 仍然拦不住的情况：启动后几十毫秒内就联网的命令行工具，因为进程启动事件也有延迟。开发工具不提前拦截：开发者模式会放行它们的部分连接。

### 入站拦截实测（2026-12-18）

从局域网另一台机器（Ubuntu，`nc -z`）连本机正在监听的 magpie(3425)、MobaXterm(6000)、Logi Options+(59869)：

- 修复前：每个程序第一次入站会被拦下，之后的入站全部放行。原因是 WFP 丢包事件里的方向值是 0x3900（`FWP_DIRECTION_IN`，日志里是 14592），代码写成了 0x306a。入站被当成外连重新判断，结果放行，还删掉了入站拦截规则。现在丢包事件的方向以拦下它的规则为准，常量也已改正。
- 修复后：每个新来源地址的第一次连接会短暂接通，大约 0.1 秒后被切断；之后 5 轮全部被挡住。
- 测试方法：停掉 TrafendCore，用管理员权限运行 `trafend-core -wfp -v -offline -dns "" -data <临时目录>`。临时目录里的 settings.json 写 `{"filter.blockInbound": true, "filter.newApps": "allow"}`。不设 newApps 的话，测试机自己的 ssh 也会被当成没决定过的应用拦掉。

### 入站提前拦截（2026-12-18）

每 2 秒读一次 TCP 监听表（IPv4 和 IPv6，只绑在回环地址上的不算）。对每个正在监听的程序，问核心 `BlockInbound`：系统组件不挡；已拒绝联网的应用挡；其余按“阻止外部设备主动连进来”的设置，应用自己的设置优先。要挡的程序，在 `ALE_AUTH_RECV_ACCEPT` 的 V4 和 V6 两层各加一条只按 App ID 匹配的拦截规则，本机回环除外。这类规则标记为 `guard`：不会因为 10 分钟没被触发就过期，`ReleaseApp` 也不会删它；程序不再监听或设置关掉后，下一轮同步时删除。

- 实测（从 192.168.0.190 用 `nc -z`）：设置打开时，magpie、MobaXterm、Logi Options+ 的第一次连接就被挡住；关掉设置，3 秒内全部能连；再打开，又全部连不上。
- 仍有的缝隙：程序刚开始监听、下一轮同步还没到的那 2 秒内，入站按原来的方式处理：先接通，约 0.1 秒后切断。
- IPv6 没有实测：两台机器的 Tailscale IPv6 之间，不开 Trafend 也连不上。
