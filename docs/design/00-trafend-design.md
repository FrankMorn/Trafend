# Trafend（流盾）设计文档 v0.1

> 状态：草案（2026-12-10；界面技术栈改为 MyGo 原生 ui）
> 这是 Trafend 实现的**唯一依据**。写代码时只看本文件和 01–05 号笔记，不打开参考源码（见 [README](README.md) 的净室规则）。
> 标记说明：🔬 = 需要在 M0 阶段用原型验证的假设；❓ = 待决定事项。

---

## 1. 产品定位

**一句话**：给普通人用的应用级防火墙。它能看到并管住"哪个程序在联网、连去了哪里"，同时自动挡掉广告、追踪和恶意网站。

| 维度 | 决定 |
|---|---|
| 平台 | **macOS 优先**（macOS 14+，🔬 最低版本待 API 验证），Windows 放到第二阶段 |
| 用户 | 小白用户。默认配置开箱即用，专业设置全部收进"高级" |
| 功能范围 | 对标参考实现的免费功能 + Plus 功能（网络历史、流量统计），**不做** SPN 和分应用隧道 |
| 许可 | 自有代码。依赖只用 MIT/BSD/Apache-2.0/ISC，LGPL 只允许动态链接。Trafend 自己用 GPL-3.0（2026-12-12 定） |
| 用途 | 当前用于个人研究和自用 |

### 1.1 v1 范围

**做：**
1. 加密 DNS：DoH/DoT 上游、缓存、主备切换，提供服务商预设
2. 拦截列表：广告追踪、恶意网站、成人内容三个开关
3. 每个应用一个"允许联网"开关，新应用联网时弹窗询问
4. 三档预设：宽松、标准、严格
5. 连接记录：用人话写的列表，可筛选
6. 统计：今日拦截次数、今日流量最多的应用、按小时的趋势
7. 状态与自检：一个红黄绿状态指示，能检测"保护是否真的生效"，能识别酒店、机场 Wi‑Fi 的登录页（强制门户）
8. 菜单栏常驻、开机自启、一键暂停保护

**不做（列入远期）：** 分应用隧道和透明代理、SPN 和 VPN、国家地图、文本规则编辑器、DGA 检测、入站连接管理、多设备同步、Windows 版（v2）。

---

## 2. 总体架构

### 2.1 macOS 进程模型

```
┌─────────────────────────── /Applications/Trafend.app ───────────────────────────┐
│                                                                                  │
│  Trafend（主程序，用户权限）                                                    │
│   ├─ MyGo 外壳（Go）：菜单栏图标、窗口、系统通知、开机自启、自动更新             │
│   ├─ 原生界面（MyGo ui 包 + Glass 插件，纯 Go，Metal 渲染）                      │
│   ├─ API 客户端：直接 import core/pkg/client（与核心共用数据类型）               │
│   └─ 扩展管理：安装和激活系统扩展，开关过滤器和 DNS 代理配置                       │
│        │                                                                         │
│        │  本地 API（请求/响应 + 主题订阅），见 §6                                   │
│        ▼                                                                         │
│  Contents/Library/SystemExtensions/TrafendExtension.systemextension（root）       │
│   ├─ Swift 外层（薄）                                                            │
│   │   ├─ FilterProvider  : NEFilterDataProvider  → 新连接、数据统计、连接结束      │
│   │   └─ DNSProvider     : NEDNSProxyProvider    → 接管系统 DNS                  │
│   │        │  C ABI 调用（同进程，微秒级）                                         │
│   │        ▼                                                                     │
│   └─ Go 核心（编译成 c-archive 静态库，链接进扩展）                                │
│       DNS 引擎 · 拦截列表 · 判定流水线 · 应用识别 · 记录与统计 · 本地 API 服务      │
└──────────────────────────────────────────────────────────────────────────────────┘
```

**关键决定：Go 核心直接嵌进系统扩展，同一个进程运行。** 理由：
- 每个新连接都要同步判定，延迟预算只有毫秒级。同进程调用可以省掉跨进程通信的开销和失败模式
- 一个系统扩展可以同时声明内容过滤和 DNS 代理两种 Provider。🔬 两者是否运行在**同一进程**、能否共享 Go 核心，需要验证
- 少一个 LaunchDaemon，就少一套安装、升级和权限问题

**备选方案（验证失败时采用）**：Go 核心作为独立的 LaunchDaemon 运行，系统扩展只做转发，两者通过 XPC 或 Unix socket 通信。Go 核心的代码不受影响，只是"传输层"换一种实现。

### 2.2 Windows 进程模型（v2，先占位）

```
Trafend.exe（MyGo 界面，用户权限，Direct3D 11 渲染） ⇄ 命名管道 ⇄ trafend-core.exe（Windows 服务，SYSTEM 权限，同一份 Go 核心）
                                                     ├─ WFP 用户态 API：已决定的应用放行和阻止（持久过滤器）
                                                     ├─ WinDivert（LGPL，动态加载）：新连接询问、DNS 重定向（🔬 许可证核实）
                                                     └─ ETW：DNS Client 事件、字节统计
```
对应 05 号文档 §6.5 的组合方案。v1 阶段核心代码要保证不依赖 macOS 专属的东西。

### 2.3 开发模式（与平台无关）

Go 核心还提供一个**独立运行的命令行程序** `trafend-core`：
- 在 `127.0.0.1:53`（或高位端口）启动本地 DNS 服务，没有系统扩展也能跑。可以把系统 DNS 指过来，在 Mac 或 Windows 上直接测试 DNS 引擎和拦截列表
- 带一个"模拟拦截层"，通过命令行或测试注入假的连接事件，用来单测判定流水线
- 本地 API 用 `127.0.0.1` 加随机令牌，界面程序可以连接它独立开发和调试（不需要系统扩展）

这是第 1 个里程碑（M1）的载体。

---

## 3. 代码仓库结构

```
Trafend/
├─ core/                      Go 模块（纯 Go，无 cgo 依赖，可跨平台单测）
│  ├─ cmd/trafend-core/       开发模式和 Windows 服务的入口
│  ├─ bridge/                 c-archive 导出层（只有这里用 cgo），供 Swift 调用
│  ├─ internal/
│  │  ├─ runtime/             模块管理器、后台任务、日志、事件总线
│  │  ├─ config/              设置项注册和元数据、预设、持久化
│  │  ├─ store/               SQLite 封装、迁移
│  │  ├─ api/                 本地 API（请求/响应 + 主题订阅），传输层可替换
│  │  ├─ status/              各模块状态汇总、自检
│  │  ├─ netenv/              网络变化、强制门户检测、系统 DNS 配置读取
│  │  ├─ dns/                 本地 DNS 服务（处理查询）、上游解析器、缓存
│  │  ├─ ipmap/               IP → 域名表（按应用分作用域 + 全局兜底）
│  │  ├─ lists/               拦截列表下载、编译、匹配
│  │  ├─ apps/                应用识别（指纹）、应用配置
│  │  ├─ verdict/             判定流水线
│  │  ├─ prompt/              询问弹窗（通知对象、去重、超时）
│  │  ├─ netlog/              连接记录、统计汇总
│  │  ├─ features/            功能开关（预留付费门控接口，v1 全部开启）
│  │  └─ platform/            拦截层抽象接口 + 模拟实现
│  └─ pkg/                    对外公开的包（界面程序会 import）
│     ├─ apitypes/            API 的数据类型（应用、连接、询问、统计…）
│     ├─ client/              本地 API 客户端（传输层可替换）
│     └─ engine/              把各模块组装成一个核心
├─ macos/                     Xcode 工程（xcodegen）：系统扩展（Swift）、签名配置
├─ app/                       Go 模块：MyGo 主程序（原生 ui 界面 + 菜单栏 + 扩展管理）
│  └─ modules/sysext/         MyGo native module（Swift）：激活系统扩展、开关过滤器和 DNS 代理
├─ scripts/                   构建、打包、签名、公证（build-macos.sh）
└─ docs/design/               本目录
```

---

## 4. 核心模块设计

### 4.1 runtime：模块管理器
- 每个模块只有三件事：**名字、启动、停止**。按有序列表启动，某个模块启动失败时，把已启动的按逆序回滚；停止时逆序进行
- **后台任务统一托管**：每个任务有名字，崩溃会被捕获并记日志，停止时等待任务退出（带超时）。第一天就要做
- 事件总线：模块之间用"主题 + 事件"通信，比如"设置已变""应用配置已变""网络已变"。本地 API 的订阅推送也复用这套总线
- "暂停保护"等于停掉判定和 DNS 拦截相关的模块，但扩展仍然在运行（放行一切），见 §7

### 4.2 config：设置与预设
- 设置项在代码里注册，带元数据：键、类型、默认值、分类、**可见级别**（普通或高级）、能否按应用覆盖、需要的功能 ID。界面根据元数据生成高级设置页
- **两层取值**：先看应用自己的值，没有就用全局值。全局值由**预设**加用户改动叠加而成
- 持久化：`settings.json` 只存和默认值不同的项，写入时用原子替换（先写临时文件再改名）

**预设定义（v1）：**

| 设置 | 宽松 | 标准（默认） | 严格 |
|---|---|---|---|
| 新应用联网 | 自动允许 | **弹窗询问** | 弹窗询问 |
| 弹窗超时后 | — | 本次拒绝，不记住 | 本次拒绝，不记住 |
| 无法识别的进程 | 允许 | 允许 | 拒绝 |
| 拦截恶意网站 | ✅ | ✅ | ✅ |
| 拦截广告与追踪 | ❌ | ✅ | ✅ |
| 拦截成人内容 | ❌ | ❌ | ❌（单独开关） |
| 阻止应用绕过 DNS（硬编码 DNS、DoH） | ❌ | ✅ | ✅ |

签过名的苹果系统组件和系统服务在三档里都默认允许（见 §4.6）。

### 4.3 dns：DNS 引擎

**查询处理流程**（"处理" = 由 Go 核心完成）：

```
DNSProvider 收到一个 DNS 流（带发起应用的身份）
  → 交给 Go：解析报文（miekg/dns）
  → ① 查询不合法（不是单个问题、不是 IN 类）       → 返回拒绝
  → ② 特殊域名：
       · 联网检测域名（captive.apple.com 等）     → 直接用系统原 DNS 解析，不经过过滤
       · 本地域（.local、局域网搜索域）           → 交给局域网或系统 DNS
       · 金丝雀域名 use-application-dns.net        → NXDOMAIN（让 Firefox 关掉自带的 DoH）
       · trafend 自检域名                          → 返回自检应答（见 §4.10）
  → ③ 判定：把这次查询当作"判定对象"（应用 + 域名）走 §4.6 的流水线
       · 拒绝 → 按设置返回 0.0.0.0 / :: 或 NXDOMAIN，在附加段放一条 TXT 记录写明拦截原因，然后记录
  → ④ 查缓存 → 没命中就问上游（失败时切换到下一个，见下）
  → ⑤ 检查上游是否拦截了这个域名（返回 0.0.0.0、空结果或 REFUSED），命中就当作"上游拦截"记录
  → ⑥ CNAME 链上的每个域名都要再查一遍拦截列表
  → ⑦ **先**把结果写进 IP→域名表（作用域是发起的应用），**再**回包
  → ⑧ 把返回给应用的 TTL 改短（默认 15 秒），让系统缓存频繁回来查，IP→域名表就一直是新的
```

**上游解析器：**
- 配置格式：`dot://host?bootstrap=1.1.1.2&name=…&blocked=zeroip` 和 `doh://host/path?…`，只接受白名单里的参数。`bootstrap` 给出服务器 IP，免得先要解析 DNS 服务器自己的域名
- 预设：Cloudflare（安全版）、Quad9、AdGuard、阿里 DNS、"系统默认"、自定义。小白界面只显示下拉框
- 主备切换：按顺序尝试；失败的解析器排到最后但仍会尝试；后台定时探测恢复
- 熔断：同一个查询持续失败时，短时间内直接返回失败，防止应用一直重试刷爆
- 同一查询短时间内连续来 3 次，就清掉这条缓存（应用在暗示结果不对）
- 读取系统 DNS 配置时，要把 `scutil --dns` 里**按域生效的解析器**一起读进来（企业 VPN 常用）。命中这些域的查询交给对应解析器，否则会断内网
- DNS 重绑定保护默认开启（公网域名不允许解析到内网 IP），局域网域名例外

**防绕过**（预设为"标准"及以上时开启）：
- 过滤扩展里，发往 53 和 853 端口的连接，如果不是 Trafend 自己发的，就**丢弃**，逼应用退回系统 DNS
- 发往"已知 DoH 服务器"的连接丢弃（需要自己维护数据源，许可证要核实）

**实现**：`miekg/dns`（BSD-3）解析报文并实现 DoT；DoH 用 Go 标准库 `net/http` + HTTP/2；缓存放在内存里，用 LRU 加 TTL 淘汰。

### 4.4 ipmap：IP → 域名表
- 按 `(应用ID, IP)` 存放 `{域名, CNAME 链, 过期时间}`。查不到时退回全局作用域（给系统代理进程发起的查询用）
- 同时收录 A、AAAA 和 SVCB/HTTPS 记录里的 IP 提示
- 全部放在内存里，带过期清理。新连接判定时要同步查，必须是 O(1)
- 新连接如果自带 `remoteHostname`，优先用它（🔬 实际能拿到的比例需要实测）

### 4.5 lists：拦截列表
- **数据源**（引入前逐个核实许可证，记进 `docs/licenses/lists.md`）：

  | 类别 | 候选来源 | 许可证 |
  |---|---|---|
  | 恶意 | URLhaus | CC0 |
  | 恶意/钓鱼 | Phishing Army 等 | 待核实 |
  | 广告追踪 | StevenBlack hosts（基础版） | MIT（上游子列表待核实） |
  | 成人 | StevenBlack 扩展版 | 同上 |
  | 修正误拦 | **Trafend 自己维护的允许列表** | 自有 |

  GPL 许可的列表（AdGuard、HaGeZi）先不用。

- **v1 在客户端编译**：定时下载原始列表 → 校验 → 去重 → 编译成内存哈希集合（按类别打标）→ 原子替换并热加载。远期再考虑"服务端编译 + 签名分发"
- **匹配**：先做域名规范化，再一级一级往上查父域，查到可注册域（eTLD+1，用 `golang.org/x/net/publicsuffix`）为止；CNAME 链上的每个域名都要查；命中"修正误拦"类别就不拦
- **列表还没加载好时**：一律放行，状态显示黄色"保护尚未就绪"

### 4.6 verdict：判定流水线

DNS 查询和网络连接统一建模成"**判定对象**"：`{应用, 方向, 协议, 目标域名?, 目标 IP?, 端口}`，走同一条流水线。规则只按**有序决策器列表、首个结论生效**的方式实现：

| 顺序 | 决策器 | 结论 |
|---|---|---|
| 1 | Trafend 自身、本机回环、DHCP、系统联网检测 | 允许 |
| 2 | 全局"紧急断网"开关 | 拒绝 |
| 3 | 应用的"允许联网"开关是关的 | 拒绝 |
| 4 | 应用的显式规则（预留给高级模式，v1 为空） | 按规则 |
| 5 | 防绕过：53、853 端口，或已知 DoH 服务器 | 拒绝 |
| 6 | 拦截列表（按预设和开关启用的类别） | 拒绝 |
| 7 | 应用的状态是"未决定" | 按预设：允许，或**询问** |
| 8 | 兜底 | 允许 |

- 每个结论都带**原因**：`{决策器 ID, 人话说明, 命中的列表或规则}`，供记录页显示
- **缺数据时的原则**：允许类规则因为缺数据无法判断时，跳过；拒绝类规则缺数据时，也不误拦（列表要有域名才能匹配）
- **应用开关变化后**：给这个应用的修订号加 1，对它所有还在活动的连接重新判定，结果推给拦截层（🔬 macOS 上对已放行的连接能做到什么程度，见 §5.1）

### 4.7 apps：应用识别

**指纹优先级（macOS）：**
1. **代码签名**：Team ID + 签名标识符（Bundle ID）。由连接的 audit token 取得。应用更新、换位置都不受影响，被篡改则签名失效
2. 苹果平台二进制：签名标识符（如 `com.apple.Safari`）
3. 没签名的程序：可执行文件路径 + 文件哈希（文件被替换时重新询问）

**归属到"真正的应用"**：
- 辅助进程和 XPC 服务（比如 WebKit 的联网进程）通过"责任进程"（responsible process）归到主应用。🔬 API 可行性需要验证
- 系统代理进程（`nsurlsessiond`、`mDNSResponder` 等）代表其他应用联网，做成一个特殊的"系统服务"应用。它们发起的 DNS 查询用全局 IP→域名作用域

**应用配置**：`{应用ID, 指纹, 显示名, 图标, 首次出现时间, 状态: 未决定|允许|拒绝, 覆盖的设置{}, 修订号}`。
"忘记这个应用"等于删除配置，下次联网时重新询问。

**进程缓存**：键是"PID + 进程启动时间"，防止 PID 被复用后认错进程。识别失败时归到"未知进程"，**绝不能让连接挂起等待**。

### 4.8 prompt：询问弹窗
- **粒度是应用**：一个应用只弹一个询问，这个应用同时发起的连接共享同一个弹窗（按应用 ID 去重）
- macOS 的流程：

  ```
  新连接判定结果是"询问"
     → FilterProvider 返回"暂停"裁决（pause），把连接挂起
     → 核心创建询问对象，通过 API 推给主程序，主程序弹出通知或窗口
     → 用户点"允许"或"拒绝"：
          写入应用状态（"记住"）→ 恢复这个应用所有挂起的连接（resume），给出裁决 → 记录
     → 超时（🔬 暂停时限待验证，先按 30 秒设计）：
          按预设的超时动作恢复连接（本次拒绝，不记住），弹窗保留，用户事后点了照样生效
     → 主程序没在运行：直接按超时动作处理，下次打开时在"待处理"里列出
  ```
- 选项："允许" / "拒绝" / "仅这次允许"（不记住）
- 重新判定时**不再重复弹窗**：只对状态是"未决定"、而且还没有挂起中询问的应用发起询问

### 4.9 netlog：连接记录与统计

**存储**：使用一个磁盘 SQLite 文件 `history.db`（`modernc.org/sqlite`，开 WAL，`synchronous=NORMAL`）。实时数据放在内存里，不额外用 SQLite 内存库。

| 存放位置 | 内容 | 保留期 |
|---|---|---|
| 内存：活动连接表 | 当前所有连接（实时列表用） | 连接结束 + 5 分钟 |
| 内存：环形缓冲 | 最近 15 分钟、每秒的总收发字节（实时图） | 15 分钟 |
| `connections` 表 | 连接明细：应用、域名、远端 IP 和端口、协议、方向、结论、原因、开始时间、结束时间、收发字节 | 默认 30 天，可设 7/30/90 天 |
| `dns_events` 表 | 被拦截的 DNS 查询（放行的不存，太多） | 同上 |
| `hourly_stats` 表 | `(小时, 应用ID) → 收发字节, 连接数, 拦截数` | 1 年 |

- **写入策略**：连接结束时写一行；长连接每分钟更新一次快照；统计在内存里累加，**每分钟**合并写入。字节数用原子计数，不允许"拿不到锁就丢掉这次更新"
- **字节来源**：FilterProvider 的连接报告（🔬 能否周期上报，还是只有结束时的总量）。统一按"累计值 → 自己算增量"来处理
- **"拦截次数"的口径**：DNS 拦截加连接拦截；同一个应用对同一个域名，**每分钟只算 1 次**
- **历史默认开启**，首页的"今日拦截"靠它。设置页显示占用的空间，提供"清空记录"
- 清理任务每小时跑一次；数据库开 `auto_vacuum=INCREMENTAL`，空闲时回收空间

**查询接口**：不做通用查询语言，只提供面向场景的固定接口：
- `summary.today`：今日拦截数（和昨天对比）、今日流量最多的 5 个应用、最近 5 条拦截
- `stats.hourly(range)`：按小时统计
- `apps.list` / `apps.detail(id)`：应用列表、单个应用的流量和最常连的域名
- `log.query{filter: 全部|仅拦截, app?, range: 今天|7天, search?, cursor}`：游标分页（按开始时间和 ID），每页 50 条

### 4.10 status：状态与自检
- 各模块上报"正常 / 降级 / 故障 + 原因"，汇总成一个**红黄绿**指示和一句人话
- **端到端自检**（启动时和网络变化后各做一次）：随机生成一个子域 `<随机>.check.trafend.invalid` 发查询，查询必须被 Trafend 应答，才能证明 DNS 确实经过了我们。失败时提示"有其他程序在接管网络（比如 VPN），保护可能不完整"
- 检查过滤器和 DNS 代理的配置是否启用（用户可能在系统设置里把它们关了）
- **强制门户检测**：检测到需要在网页上登录的 Wi‑Fi 时，提示"请先登录这个 Wi‑Fi"，并暂时让门户的域名直接放行

### 4.11 features：功能门控（预留）
- 业务代码只问"能不能用功能 X"，不关心套餐。v1 全部返回"可以"
- 接口为将来留着：签名的离线授权（包含到期时间和功能 ID 列表），在本地验签；门控在**核心**生效，不是只把界面置灰

---

## 5. 平台层

### 5.1 拦截层抽象接口（核心 ⇄ 平台）

以**连接（flow）**为单位，不以数据包为单位：

```
平台 → 核心
  NewFlow    { flowID, 方向, 协议, 本地地址端口, 远端地址端口, 远端主机名?, 进程{pid, 启动时间, 路径, 签名ID, TeamID, 责任进程?} }
  FlowStats  { flowID, 累计收字节, 累计发字节 }
  FlowClosed { flowID }
  DNSQuery   { queryID, 原始报文, 进程{...} }           // 来自 DNSProvider
核心 → 平台
  Verdict    { flowID, Allow | Drop | Pause, 是否继续观察数据 }
  Resume     { flowID, Allow | Drop }
  DNSAnswer  { queryID, 原始报文 }
平台能力声明
  { 能否暂停, 能否追溯改判已放行连接, 统计粒度, 能否区分拒绝和静默丢弃 }
```

核心根据"能力声明"选择降级策略，判定代码里不写平台分支。

### 5.2 macOS 系统扩展（Swift 外层，要尽量薄）
- **FilterProvider**：`handleNewFlow` 把连接信息交给 Go，同步拿回裁决。需要统计流量或需要能改判的连接，用"继续观察"类裁决；连接报告转成 `FlowStats` 和 `FlowClosed`
- **DNSProvider**：接收 UDP 和 TCP 的 DNS 流，按报文交给 Go，再把应答写回去
- **Go 桥接**：`core/bridge` 导出很少几个 C 函数，比如初始化、新连接、连接事件、DNS 查询、设置回调。Swift 侧把回调注册给 Go，用来恢复挂起的连接
- **失败策略**：Go 核心在 50ms（🔬 待调）内没给出裁决，就**放行**并记一条"降级"状态。核心崩溃或还没启动时，默认放行全部流量。宁可漏拦，也不能让用户断网
- **签名与权限**：Developer ID 签名；系统扩展需要 `com.apple.developer.networking.networkextension` 权限（取值 `content-filter-provider-systemextension` 和 `dns-proxy-systemextension`）和 System Extension 权限；需要公证；首次使用时引导用户在系统设置里批准

### 5.3 Windows（v2）
沿用 05 号文档 §6.5 的方案：WFP 用户态持久过滤器 + WinDivert 交互层 + ETW。核心代码不变，只新增一个 `platform/windows` 实现。

---

## 6. 本地 API（核心 ⇄ 界面）

- **模型**：JSON 消息，分两类：
  - **请求/响应**：`{id, method, params}` → `{id, result | error}`
  - **主题订阅**：`subscribe(topic)` 之后，服务端推送 `{topic, event, data}`
- **主题**：`status`、`settings`、`apps`（列表变化）、`apps/<id>`、`flows.live`（实时连接，节流到每秒一次）、`prompts`（询问请求）、`stats.live`（实时速率）
- **传输层（可替换）**：
  - macOS：系统扩展在 App Group 共享容器里监听一个 Unix domain socket；主程序连接后，服务端通过对端的 audit token 校验**代码签名**（必须是同一个 Team ID 的 Trafend）。🔬 系统扩展的沙盒里能否这样监听需要验证，不行就改用 XPC（扩展声明 Mach 服务）
  - Windows：命名管道，校验客户端进程的签名
  - 开发模式：`127.0.0.1` 上的 WebSocket + 启动时生成的随机令牌
- 界面程序是 Go 写的，直接 import `core/pkg/client` 和 `core/pkg/apitypes`：核心和界面共用同一份数据类型，没有跨语言的类型同步。订阅推送进来的数据通过 `Window.Update` 写进界面状态，下一帧自动重绘（MyGo v0.10 即时模式）
- 消息格式仍然用 JSON（不用 Go 专属的序列化格式），方便调试，也给以后的其他客户端（命令行工具、网页界面）留余地

---

## 7. 关键流程

### 7.1 首次安装
打开 Trafend → 欢迎页（三句话说明它做什么）→ 选预设（默认"标准"）→ 点"开启保护" → 系统提示批准系统扩展 → 引导用户打开"系统设置 → 隐私与安全性"点允许 → 再批准网络过滤配置 → 自检通过 → 首页变绿。
每一步失败都要有对应的图文指引。

### 7.2 新应用联网
见 §4.8。弹窗文案示例："**Zoom** 想要连接网络（zoom.us）。允许吗？ [允许] [拒绝] ⌄仅这次"

### 7.3 暂停保护
首页大开关或菜单栏 →"暂停 15 分钟 / 1 小时 / 直到我手动恢复"→ 核心停掉判定和拦截模块（扩展放行一切）→ 状态变黄 → 时间到自动恢复。

### 7.4 网络切换
netenv 检测到变化 → 清掉 DNS 缓存，重新读取系统 DNS 配置 → 检测强制门户 → 重新自检。

---

## 8. 界面（v1）

**技术**：**MyGo**（MIT，`github.com/egoist/mygo`）的原生 `ui` 包，纯 Go 编写，由框架在 GPU 上自绘（macOS 用 Metal，Windows 用 Direct3D 11）。
- 声明式写法 + Signal 响应式状态，只重绘变化的部分
- 外观：**Glass 插件**（MyGo 的着色器按 macOS 26 的液态玻璃还原，所有平台效果一致；系统的 NSGlassEffectView 只在网页上方可用，自绘界面上不用）、窗口毛玻璃（vibrancy）、深色模式跟随系统、系统强调色、SF Symbols 插件
- **当前定稿（2026-12-10）：组件库用 lobe-mygo**（MIT，`github.com/lobehub/lobe-mygo`，LobeHub 出品，把 Lobe UI 设计语言搬到 MyGo 原生 ui），**黑白配色，没有品牌色**；只有“已拦截”等状态用它自带的语义色（红）。页面结构照它的 `examples/desktop`：左侧导航 + 右侧圆角内容卡片。外观设置只有“跟随系统 / 浅色 / 深色”。原型（`prototypes/ui-lobe/`、MyGo 默认组件版 `prototypes/ui-spike/`）2026-12-11 已删除，需要时从 git 历史找回；更早三版自定义视觉（玻璃卡片、青绿主题、浮动玻璃导航）已被否决
- **品牌**：应用名 Trafend 不翻译；logo 两版（浅色背景 / 深色背景）按深浅色切换；文字标志用 Satoshi Bold 转成矢量路径，不带字体文件。素材和许可说明见 `app/brand/`
- **界面语言要标明**：根元素设 `Lang("zh-Hans")`（以后随界面语言切换）。不标的话，日语系统会用日文字体画汉字，缺的简体字再回退到别的字体，同一行粗细不一。Windows 的微软雅黑没有中粗（500），中粗标题会显示成常规
- **版本约束**：lobe-mygo 目前基于 MyGo **v0.10.0**（即时模式：每帧调用 view，状态是普通变量），不兼容 MyGo 1.0 beta（Signal 写法、颜色移到 style 包）。所以界面先锁定 MyGo 0.x + lobe-mygo `301314e`（2026-12-04）；等 lobe-mygo 适配 1.0 再一起升级。2026-12-12 升到 MyGo v0.11.1（同属 0.x，不用改代码）。lobe-mygo 额外依赖 gozxing（Apache-2.0）和 rsc.io/qr（BSD-3），都在许可白名单内
- 要用的控件：Switch、List（虚拟滚动）、Charts（柱状、折线、环形）、Tabs、Search field、Dialog、Toast、Form、Segmented
- **锁定版本**：MyGo 正处在 1.0 之前到 1.0 的过渡期（版本号在几个来源里不一致），`go.mod` 固定到验证通过的那个版本，升级前先读它的 migration 文档

**备选**（按顺序）：
1. MyGo + 网页界面（React + Liquid Glass UI，MIT）：同一个外壳，只换界面层
2. SwiftUI：只做 macOS，用系统真正的液态玻璃；Windows 另写界面

🔬 采用前要通过 M0 的 V8、V9、V11、V12。

| 页面 | 内容 |
|---|---|
| **首页** | 大开关（保护中 / 已暂停）+ 状态的一句话 · 今日拦截数（和昨天对比）· 今日流量前 5 的应用（横条）· 最近 3 条拦截（人话） |
| **应用** | 列表：图标、名字、今日流量、"允许联网"开关；搜索框；"待处理"分组（被询问过但没回应的应用）。详情：今日和本周流量、最常连的域名、最近记录、"忘记这个应用" |
| **记录** | 按时间倒序的人话列表，比如"微信 访问了 weixin.qq.com · 已允许"、"某应用 想连接 广告服务器 ads.x.com · 已拦截（广告追踪列表）"。筛选：全部/仅拦截、应用、今天/7 天。点开一条显示详情，技术信息折叠起来 |
| **设置** | 预设三选一 · 三个拦截类别开关 · DNS 服务商下拉框 · 记录保留期、占用空间、清空 · 开机自启 · **高级**（自动生成：所有高级设置项、自定义 DNS 地址、诊断信息导出） |
| **菜单栏** | 状态图标（绿/黄/红）· 今日拦截数 · 暂停保护 · 打开主窗口 · 待处理的询问 |

文案原则：不出现 IP、端口、PID、CNAME 这类术语，技术信息只在详情的"更多信息"里显示。

---

## 9. 数据与文件

| 文件 | 位置（macOS） | 内容 |
|---|---|---|
| `settings.json` | 扩展的数据目录（🔬 系统扩展可写目录待确认） | 和默认值不同的设置 |
| `trafend.db` | 同上 | 应用配置、规则、授权 |
| `history.db` | 同上 | 记录与统计 |
| `lists/` | 同上 | 下载的原始列表和编译结果 |
| 日志 | 同上 + 系统统一日志（os_log） | 按天滚动，保留 7 天 |

数据库表结构的版本由 `store` 模块的迁移机制管理（只能往前迁移）。

---

## 10. 依赖清单（v1）

| 组件 | 依赖 | 许可证 |
|---|---|---|
| Go 核心 | `github.com/miekg/dns` | BSD-3 |
| | `modernc.org/sqlite` | BSD-3 |
| | `golang.org/x/net`（publicsuffix、http2） | BSD-3 |
| 界面 | MyGo v0.11.1（`ui` 包）+ lobe-mygo（组件、Lucide 图标） | MIT；lobe-mygo 的依赖 gozxing Apache-2.0、rsc.io/qr BSD-3 |
| 程序更新 | Sparkle（macOS） | MIT |
| Windows（v2） | WinDivert | LGPLv3（🔬 核实，动态加载） |

CI 里用 `go-licenses` 扫描 `core` 和 `app` 两个 Go 模块，出现不在白名单内的许可证就让构建失败。

---

## 11. 里程碑

| 阶段 | 目标 | 完成标准 |
|---|---|---|
| **M0 验证原型** | 消掉 §12 里的高风险假设 | 每个 🔬 项都有结论，写进本文档 |
| **M1 DNS 引擎** | 开发模式下 `trafend-core` 可用：加密上游、缓存、主备切换、拦截列表、IP→域名表 | 把 Mac 的 DNS 指向它，日常使用一周没问题；单测覆盖查询处理的每个分支 |
| **M2 系统扩展接入 DNS** | DNSProvider + Go 桥接，按应用识别 DNS 查询 | 不改系统 DNS 设置也能拦截广告，能看到"哪个应用查了什么" |
| **M3 防火墙** | FilterProvider、判定流水线、应用识别、预设、询问弹窗（先用简易界面） | 新应用会弹窗；关掉开关后连接立即被拦 |
| **M4 记录与统计** | netlog、固定查询接口、字节统计 | 首页数据准确，和系统"活动监视器"里的流量大致一致 |
| **M5 正式界面** | MyGo 原生界面的四个页面和菜单栏 | 给一位非技术用户试用，能独立完成安装和日常操作 |
| **M6 打磨与发布** | 自检、强制门户、程序更新、签名公证、安装引导 | 在全新的 Mac 上从下载到绿灯不超过 3 分钟 |
| v2 | Windows | — |

### M0 要验证的项目（1–2 周）

| # | 验证什么 | 方法 |
|---|---|---|
| V1 | 同一个系统扩展里的 FilterProvider 和 DNSProvider 是否运行在同一进程 | 最小扩展，两边都打印 PID |
| V2 | Go c-archive 嵌入 Swift 系统扩展：能否构建、签名、启动，调用延迟多少 | 空判定函数，测 1 万次调用的 P99 |
| V3 | 暂停裁决的时限，以及超时后的系统行为 | 暂停后不恢复，观察多久后、以什么方式结束 |
| V4 | 连接报告里的字节统计：能否周期上报，最低系统版本 | 下载一个大文件观察回调 |
| V5 | 对已放行的连接能否追溯切断（继续观察数据 + 改判丢弃） | 持续下载时关掉应用开关 |
| V6 | 新连接里 `remoteHostname` 的覆盖率；音频视频、浏览器进程的责任进程能否归属到主应用 | 日常使用一天，统计覆盖率 |
| V7 | 系统扩展能否在 App Group 容器里监听 Unix socket，并取到对端的 audit token | 最小示例 |
| V8 | MyGo 打出的 .app 能否内嵌系统扩展（`Contents/Library/SystemExtensions`）、使用自定义 entitlements、调用 `OSSystemExtensionRequest` 激活，签名和公证能否通过。先看 MyGo 的 Native modules（实验性）能否调苹果接口；不行就打包后用脚本放入扩展并重新签名，激活交给一个很小的 Swift 辅助程序 | 空 MyGo 应用 + 空扩展 |
| V9 | Glass 插件的观感（和系统真正的液态玻璃对比）；1,000 行带开关的 List 滚动是否流畅；常驻时的 CPU、GPU 和内存占用 | 界面原型 |
| V10 | 扩展崩溃时，系统对过滤器是放行还是阻断 | 在扩展里故意让程序崩溃 |
| V11 | MyGo 输入框的中文输入法：拼音候选框位置、组字中的文字显示、确认上屏 | 在界面原型的搜索框里打中文 |
| V12 | MyGo 界面能否被 VoiceOver 读出（按钮、开关、列表行） | 打开 VoiceOver 操作界面原型 |

**第一个原型**一次覆盖 V8、V9、V11：MyGo 空应用 + 内嵌一个空系统扩展 + Glass 效果首页 + 1,000 行应用列表（带搜索框）。

---

## 12. 风险与对策

| 风险 | 影响 | 对策 |
|---|---|---|
| V1/V2 失败：Go 没法嵌进扩展，或两个 Provider 不在同一进程 | 架构要调整 | 改用 §2.1 的备选方案（LaunchDaemon + XPC）。核心代码和传输层是分开的，所以影响可控 |
| V8 失败：MyGo 没法内嵌或激活系统扩展 | 打包不了 | 打包后用脚本放入扩展并重新签名；激活交给 Swift 辅助程序。实在不行再换 Tauri 或 SwiftUI 外壳 |
| V9/V11/V12 失败：自绘界面观感、中文输入或读屏不达标 | 体验差 | 换用备选界面：MyGo + 网页界面（WebView 的输入法和读屏由系统负责），或 SwiftUI |
| MyGo 还没到 1.0，API 可能变化 | 升级成本 | 锁定版本；界面代码只通过 `core/pkg` 访问核心，界面层可以整体替换 |
| 苹果审核和权限变化 | 不能分发 | 现在只是自用；分发前再做完整的权限申请和公证检查 |
| 拦截列表误拦导致网站坏掉 | 用户体验差 | 自己维护的"修正误拦"列表；记录页提供"这个网站坏了？一键放行" |
| 过滤器卡死导致断网 | 严重 | 超时放行、崩溃放行、状态告警（§5.2） |
| 和其他 VPN 或 DNS 工具冲突 | 保护失效 | 自检 + 人话提示（§4.10） |
| 净室被污染 | 许可证风险 | README 的规则 + 小步提交 + 依赖许可证检查 |

---

## 13. Implementation status (2026-12-10)

| Area | Status | Notes |
|---|---|---|
| §4.1 runtime | ✅ | Ordered start with reverse-order rollback, task hosting (panic capture, timed stop), event bus |
| §4.2 config | ✅ | Settings registered with metadata, three presets, per-app overrides, atomic writes. The settings page builds the Advanced section from this metadata |
| §4.3 dns | ✅ | DoT, DoH and plain upstreams, presets, failover with probing, circuit breaker, LRU+TTL cache, clearing a name after 3 repeats, per-domain resolvers (scutil), special domains, CNAME check, rebinding protection, short TTLs, TXT block reason |
| §4.4 ipmap | ✅ | Scoped per app, with a global fallback; includes SVCB/HTTPS hints |
| §4.5 lists | ✅ | Download, compile, parent-domain matching up to eTLD+1, fix list, user allow list. **Change:** abuse.ch retired its keyless exports, so the malicious-site list now comes from malware-filter's urlhaus-filter (see docs/licenses/lists.md) |
| §4.6 verdict | ✅ | Eight deciders in order. Changing an app switch or a setting re-judges live connections |
| §4.7 apps | ✅ (Go side) | Fingerprint by signature, platform ID, or path plus hash; process cache. Responsible-process lookup waits on V6 |
| §4.8 prompt | ✅ | Deduplicated per app; timeout denies this time only; with no UI the prompt goes straight to Pending; a synchronous answer path |
| §4.9 netlog | ✅ | **Change:** blocked DNS queries are stored in the `connections` table (`kind='dns'`) instead of a separate `dns_events` table, so one query serves the log. Counting rule: every log row is one connection and every blocked row is one block (deduplicated per app, domain and minute), so "今日拦截" always equals the "仅拦截" row count |
| §4.10 status | ✅ | Traffic light plus a sentence, end-to-end self-check, captive portal detection with temporary allow |
| §4.11 features | ✅ | Interface reserved; everything is enabled for now |
| §5.1 platform | ✅ | Interface with capability declaration; the simulator implements pause and retroactive cut |
| §5.2 macOS | ✅ Runs (Apple Development signing) | Built, activated and filtering on macOS 27 (2026-12-10). **V1** ✅ filter and DNS proxy run in one process sharing the Go core. **V2** ✅ the c-archive links into the Swift extension and starts (latency not measured yet). **V7** changed: the extension runs as root, so an App Group container is root's own; data and the API socket live in `/Library/Application Support/Trafend` instead, and clients are checked by audit token + code signature (same Team ID). **V8** ✅ via the fallback: `mygo build` makes the app, `scripts/build-macos.sh` puts the Xcode-built extension and the provisioning profile into it and signs it again; activation is a MyGo native module (`app/modules/sysext`, Swift), no cgo in the app. If the core is not running, flows are allowed and DNS is forwarded unfiltered. Minimum macOS 15 (item 6). Bundle ID `app.otosan.trafend` (item 5). Open: Developer ID + notarization, V3–V6, V10. `CanRetroDrop` stays false |
| §6 API | ✅ | WebSocket + token (dev mode) and Unix socket + signature-check hook (macOS); client in `core/pkg/client` |
| §7 flows | ✅ | Welcome page, prompts, pause for 15 minutes / 1 hour / until resumed, network-change handling |
| §8 UI | ✅ | Every page plus the menu bar. On Windows it runs in dev mode with a built-in core and simulated traffic |
| §7.2 prompts (changed) | ✅ | **Change:** the prompt is no longer a dialog inside the main window. It is a standalone floating panel in the bottom-right of the screen (above every app, on every desktop, does not take keyboard focus), so the main window does not have to be open. It counts down 15 seconds (`prompt.timeout` default changed from 30 to 15); at zero it denies this one connection and the app stays in "待决定". "稍后决定" denies this time too and moves on to the next app. The panel shows the program location; clicking it reveals the program in Finder / Explorer |
| §7.2 remember (added) | ✅ | "记住我的选择" checkbox in the panel, ticked by default. Unticked, 允许 / 拒绝 apply to this one connection only (new decision `deny-once` next to `once`), and the app is asked again next time. The panel no longer has "仅这次允许". The checkbox state is remembered |
| Dev simulation | ✅ | Only when the interception layer is the simulator: `dev.scenarios` / `dev.simulate {key}`. The tray menu and the settings page have "模拟联网": new app, Telegram, Notion, Chrome opening GitHub, ads, malicious site, adult site, bypassing DNS |
| Advanced settings (added 2026-12-10) | ✅ | Four new network-scope settings, each settable per app (new decider `scope`, after rules and before bypass; system components exempt): block inbound connections (default on in strict), block LAN, block internet, block connecting straight to an IP without a lookup. Number settings have a range and unit, checked by both the core and the UI. The custom DNS address is checked with the upstream parser when saved, and it now appears under the DNS group only when "自定义" is chosen. Changed advanced items get a "恢复默认" link. Every advanced item has help text |
| App icon | ✅ | `app/tools/genicon` generates `resources/icon.png` from the logo. `mygo build` embeds it in the Windows exe and the macOS bundle |
| §5.3 Windows (added 2026-12-10, rebuilt 2026-12-18) | 🔬 Live-tested on Windows 11, branch `wfp` | `core/internal/platform/winfw`, no driver of Trafend's (WinDivert was removed: antivirus kept quarantining it). ETW real-time session on Microsoft-Windows-Kernel-Network reports each TCP connect/accept/disconnect and every send/receive with its process ID and byte count; Microsoft-Windows-Kernel-Process process starts name programs already gone when their connection is judged. Blocking: WFP filters (app ID + remote address) in a dynamic session, gone when the service stops or dies; IPv4 TCP is cut at once (SetTcpEntry). A connection cannot be held while the user decides: the first one of an undecided app is cut, and the app must try again after "允许". WFP's own net events of allowed connections never arrived (auditing on or off), hence ETW. DNS: the service runs the core's DNS server on 127.0.0.53:53 and adds a local NRPT rule sending every name (".") there; the rule goes when the service stops, fails to start, or starts after a crash. Live tests (administrator): `TRAFEND_WFP_LIVE=1 go test -run 'TestWFPLive|TestETWLive' ./internal/platform/winfw/`, `TRAFEND_NRPT_LIVE=1 go test -run TestNRPTLive ./internal/service/` (app) |
| Real-world fixes (2026-12-10) | ✅ Code done; the service and real interception are still waiting for an elevated live test | 1/15 **Windows service** `TrafendCore` (LocalSystem, starts automatically, restarts on failure). It runs a copy of Trafend.exe in `%ProgramFiles%\Trafend\Service`, which only administrators can write to; data lives in `%ProgramData%\Trafend`. The app installs it once (`-install-service`, elevated), then connects as a client and starts it if it is stopped (users may only start it). When the app is updated, the service is flagged "needs update". 2 **First-run learning**: for the first 15 min, new apps are allowed and marked `Learned`; the user can end it early. 3/7 **App identity**: a signed exe is identified by its Authenticode signer plus its install folder (helper programs are merged, updates keep the identity); an unsigned exe by its path with version folders removed; old IDs are migrated with their decisions. 4/5 **DNS**: when encrypted DNS is unreachable, the network's own DNS is used (still filtered) and the status turns yellow; an NXDOMAIN is retried against the network's DNS (intranet names, exempt from the rebind check, not cached). 6 Owner lookup checks the system tables before waiting; byte counting receives in batches and skips bare ACKs. 8 Blocked-connection notifications show the app's icon; an app the user denied that keeps trying triggers one notification per 6 h; the tray lists recently denied apps to re-allow. 9 Sites can be blocked per app (`apps.blockSite`, `decideRules`, subdomains and CNAMEs included); browsers get a hint. 10/12 The prompt panel is not shown during full screen, presentations, Focus, or after 3 min idle. 11 "Remember my choice" applies to one prompt only. 13 Quarantine or a refused driver load is detected (`ErrFilesMissing`/`ErrDriverBlocked`) and the user is told how to add Trafend to the antivirus trust zone. 14 **Game mode**: interception stops completely (handles closed), timed or until resumed by hand. 16 **Watchdog**: a call into the core that runs longer than 15 s closes the diverting handle (traffic passes) and the service exits for a restart. Not solved: code signing (needs a certificate). |

## 14. 待决定事项 ❓

1. ~~Trafend 自己的许可证~~：GPL-3.0（2026-12-12 定）
2. 是否用 `.invalid` 以外的自有域名做自检和内部域名（发布时要有一个自己的域名）
3. 被拦截的 DNS 查询返回 `0.0.0.0` 还是 NXDOMAIN（暂定 `0.0.0.0`，响应更快，应用也不会反复重试）
4. 历史和统计将来是否收费（建议不收，它是首页的核心价值）
5. 程序的 Bundle ID 前缀和 App Group ID（取决于你的开发者账号）
6. 最低支持的 macOS 版本（M0 之后根据 API 情况确定）
