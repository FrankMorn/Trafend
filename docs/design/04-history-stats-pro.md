# 04 · 连接历史、流量统计与付费功能（Portmaster 设计研读）

> 净室说明：本文只描述 Portmaster（GPLv3）的**设计思路与数据流**，不包含其源码、SQL 建表语句或逐行翻译。文中路径仅作为"出处"标注，Trafend 实现须从零编写。
>
> 参考版本：本地 `C:\playground\_ref\portmaster`（只读）。

---

## 0. 一图看懂

```
 拦截层（内核扩展 / eBPF / nfqueue）
   │  ① 每个新连接 → 产生 Connection 对象（含 verdict、进程、域名、地理信息…）
   │  ② 每秒一次 → 字节计数上报（BandwidthUpdate）
   ▼
 network 模块（内存里的连接表，存于内部"network:"数据库树）
   │  订阅变更
   ▼
 netquery 模块
   ├─ 内存 SQLite（"live" 库）  ← 所有连接 + 每秒带宽采样表
   └─ 磁盘 SQLite（"history" 库，history.db）← 仅开启历史功能的应用
   │
   ▼  HTTP JSON API（/netquery/query、/batch、/charts/*、/history/*）
 Angular UI：首页仪表盘 / 网络活动（Monitor）/ 应用详情页
```

关键词：**同一张"连接"表结构在内存库和磁盘库各有一份**，查询时用 UNION 合并；带宽时间序列**只存在内存库**。

---

## 1. 连接历史的存储（service/netquery）

出处：`service/netquery/database.go`、`manager.go`、`module_api.go`

### 1.1 内存库 vs 磁盘库

| 项目 | Live 库（内存） | History 库（磁盘） |
|---|---|---|
| 位置 | SQLite 内存 URI（共享缓存模式），进程退出即消失 | `<数据目录>/databases/history.db`，目录权限仅管理员 |
| 内容 | 所有"数据完整"的连接（不管有没有开历史） | 只有 `HistoryEnabled=true` 的连接 |
| 带宽采样表 | 有（每秒一行/连接） | **没有**，只在连接行上累加总字节 |
| 存活时间 | 连接结束后约 10 分钟即删除（`service/network/clean.go` 的阈值） | 按"保留天数"清理，默认 30 天，0=永久 |
| 用途 | 实时视图、首页仪表盘、近 10 分钟图表 | 历史搜索（UI 中选了日期范围才查询） |

实现方式要点：

- 一个**写连接**（独占，进程内加互斥锁串行化）打开内存库，再把磁盘库以别名 `history` 挂载（ATTACH）上去，这样一条 SQL 就能同时写 `main.connections` 和 `history.connections`。
- 一个**只读连接池**（上限 10 个），每个连接也挂载 history 库（只读模式），供 API 查询并发使用。
- 磁盘库开 WAL + synchronous=NORMAL。源码注释明确说明原因：带宽更新每秒每连接一次，若每次都 fsync 会拖垮性能；NORMAL 在断电时可能丢最后几笔事务，但库本身保持一致，对历史记录可接受。注释还提到一个坑：在共享缓存下 ATTACH 会把 synchronous 重置回 FULL，所以每个读连接挂载后都要再设置一次。
- 使用的 SQLite 驱动是 `zombiezen.com/go/sqlite`（它底层就是 modernc.org/sqlite 的纯 Go 移植），连接池用 `jackc/puddle`。
- Schema 不是手写 SQL，而是由一个小型 ORM（`service/netquery/orm/`）根据 Go 结构体标签自动生成建表语句，并负责编码/解码行。迁移机制目前只有"若表不存在则创建"，没有数据迁移（源码 TODO 自承）。
- 索引：按 profile（应用）、按开始时间（转成 Unix 秒的表达式索引）、按开始+结束时间（只对已结束连接的部分索引）。带宽表按连接 ID 建索引。

### 1.2 "连接"表的概念性字段

| 字段 | 含义 |
|---|---|
| id | 设备内唯一 ID = 进程键 + 网络层连接 ID（避免连接 ID 复用冲突） |
| profile / profile_name / path | 所属应用配置（来源/ID）、当时的应用名、可执行文件路径 |
| type | `dns`（DNS 请求）或 `ip`（IP 连接） |
| direction | inbound / outbound |
| ip_version / ip_protocol | IPv4/6；TCP/UDP/ICMP… |
| local_ip / local_port / remote_ip / remote_port | 四元组 |
| domain | 关联域名（来自 DNS 缓存的反查） |
| country / asn / as_owner / latitude / longitude | GeoIP 与 ASN 信息 |
| scope | IP 范围分类：本机、局域网、组播、互联网… |
| verdict / worst_verdict / firewall_verdict | 当前判决、历史上最差判决、防火墙给出的判决 |
| allowed | 连接是否真正建立（布尔，可空） |
| started / ended / active | 开始、结束时间（文本时间）；是否仍活跃（为了查询方便的冗余列） |
| tunneled / encrypted / internal | 是否走 SPN 隧道、是否加密、是否 Portmaster 自身内部连接 |
| exit_node | SPN 出口节点（可空） |
| profile_revision | 判决时所用应用配置的版本号（配置变更后可判断是否需要重新评估） |
| bytes_received / bytes_sent | 累计字节，默认 0，由带宽更新单独累加 |
| extra_data | JSON 杂项：PID、进程创建时间、CNAME 链、命中的拦截列表、拦截原因、DNS 上下文、隧道/分流上下文 |

带宽采样表（仅内存库）的概念字段：`连接ID, Unix 秒时间戳, 本次入站字节, 本次出站字节`。设计上声明了外键级联删除，但源码注释承认连接上没开外键，所以清理时要手动先删带宽行再删连接行。

### 1.3 写入路径（伪流程）

```
network 模块中连接创建/更新
  → 内部数据库发出变更通知
  → netquery 订阅 "network:" 前缀，过滤出 Connection 对象，塞进容量 1000 的通道
  → 单个消费协程依次处理：
       若连接数据尚不完整 → 跳过（等下一次更新）
       转换成"表行模型"（拍平实体信息、拼 extra_data JSON）
       UPSERT 到 live 库；若该连接 HistoryEnabled → 同样 UPSERT 到 history 库
         （UPSERT 时刻意不覆盖两个字节列，字节只由带宽路径累加）
       同时把行模型以 JSON 推送到运行时数据库 "netquery/data/<id>"，供 UI 订阅实时更新
```

注意：每次连接状态变化都会写一次两库，源码 TODO 也在考虑"只在连接结束时写 history"以减少 INSERT。

### 1.4 保留期与清理策略

| 任务 | 频率 | 做什么 |
|---|---|---|
| Live 库清理 | 每 10 秒 | 删除"已结束且结束早于 10 分钟前"的连接及其带宽采样 |
| History 清理 | 启动 10 分钟后首次，之后每小时 | 遍历 history 中出现过的每个应用，取该应用的"保留天数"（可按应用覆盖，读不到配置则用全局值）；0 表示永久保留；否则删除早于阈值的非活跃连接 |
| 退出时 | 服务停止 | 把 history 中仍标记为活跃的连接统一标为已结束；关闭库后执行 VACUUM 回收空间 |
| 手动 | API | 清空全部历史 / 按应用清空；手动触发保留期清理 |
| 应用合并 | 事件回调 | 应用配置被合并迁移时，把 history 中旧 profile ID 批量改成新 ID |

配置项说明文案里也提示用户"着急清空间就重启 Portmaster"——因为 VACUUM 只在退出时做。

### 1.5 历史功能开关

- 配置键 `history/enable`（默认关）和 `history/keep`（默认 30 天），**均可按应用单独设置**，并带"需要付费功能 history"的注解（UI 据此置灰）。出处：`service/profile/config.go`。
- 每条连接在判决时计算标志位（出处：`service/network/connection.go` 中计算"功能可用性"的方法）：
  - Portmaster 内部连接 → 不记历史；
  - 仅本机（localhost）连接 → 不记历史；
  - 否则：用户账户包含 `history` 功能 **且** 该应用的有效配置启用了历史 → 记历史。
- 同一处还计算 `BandwidthEnabled`：账户包含 `bw-vis` 功能即为真。

### 1.6 对 Trafend 的启示

1. **双库模型值得借鉴但可简化**：内存库做"最近 N 分钟实时视图"，磁盘库做"历史"。Trafend 面向小白，可以考虑**只用一个磁盘库 + 内存中的环形缓冲**（实时列表用内存结构即可，不必再起一个 SQLite 内存库），降低复杂度。
2. modernc.org/sqlite 与 Portmaster 实际用的引擎同源，WAL + synchronous=NORMAL 的取舍可以直接采用；注意 ATTACH/共享缓存下 PRAGMA 被重置的坑（如果不用 ATTACH 就不会遇到）。
3. **不要每次状态变化都写盘**：Trafend 建议"连接结束时写一行 + 进行中只在内存累加"，字节数在结束时一次写入；长连接每隔 1 分钟落一次快照即可。
4. 字段可以裁剪：经纬度、ASN、profile_revision、exit_node 对小白无用；保留 应用、域名、远端 IP/端口、国家、判决、拦截原因、开始/结束、收发字节。
5. 历史默认**开启**、默认保留 7～30 天并给出"占用磁盘 xx MB"提示；Portmaster 默认关闭是因为它是付费功能，Trafend 首页"今天拦截多少次"本质上依赖历史，必须默认开。
6. 清理放在后台定时任务，VACUUM 改为"空闲时 / 删除量超过阈值时"做，或使用 `auto_vacuum=INCREMENTAL`，避免只能靠重启回收空间。

---

## 2. 查询接口（UI 如何查）

出处：`service/netquery/query.go`、`query_request.go`、`query_handler.go`、`module_api.go`

### 2.1 HTTP 端点一览

| 端点 | 作用 |
|---|---|
| `netquery/query` | 单条 JSON 查询，POST body 或 GET 的 `q` 参数 |
| `netquery/query/batch` | 一次提交多条命名查询，共享一个只读连接执行，结果按名字返回 |
| `netquery/charts/connection-active` | 近 10 分钟"活跃连接数 / 被拦截数"时间序列（10 秒一桶） |
| `netquery/charts/bandwidth` | 带宽时间序列（可指定桶宽、过滤条件、按列分组） |
| `netquery/history/clear` | 清空全部或指定应用的历史 |
| `netquery/history/cleanup` | 立即执行保留期清理 |
| 运行时库 `netquery/data/*` | 推送单条连接的实时更新（WebSocket 订阅） |
| 运行时库 `netquery/query/*` | 仅开发者模式：直接执行原生 SQL，调试用 |

权限均为"普通用户"级别（本机 UI 可调用）。

### 2.2 JSON 查询格式（类 MongoDB 风格）

一个查询请求由以下部分组成（概念说明）：

| 部分 | 含义 |
|---|---|
| select | 要返回的列；可以是列名，或聚合：计数（可去重、可起别名）、求和（对某列，或对"满足某条件"的布尔表达式求和——用来算"被拦截的条数"）、最小值、去重、列别名 |
| query | 过滤条件：`列名 → 匹配器` 或 `列名 → 匹配器数组`；同一列的多个匹配器之间是 **OR**，不同列之间是 **AND**；直接给标量等价于"等于" |
| 匹配器运算符 | 等于、不等于、属于集合、不属于集合、LIKE、>、>=、<、<= |
| textSearch | 在若干文本列上做 `%关键词%` 模糊匹配（OR 连接），只允许文本类型列 |
| groupBy | 分组列；若没指定 select，默认返回分组列 |
| orderBy | 若干 (列, 是否降序) |
| page / pageSize | 分页，pageSize 缺省或超过 100 时强制为 100；用 LIMIT/OFFSET 实现 |
| databases | 要查的库：live、history 或两者；**缺省只查 live** |

服务端执行流程：

```
解析 JSON → 校验每个列名是否在表结构白名单内（或是 select 中定义的别名）
→ 所有值都走命名参数绑定（防注入）
→ 对每个目标库生成 "从该库 connections 表按 WHERE 过滤" 的子查询，用 UNION 合并
→ 外层再做 SELECT/GROUP BY/ORDER BY/LIMIT
→ 返回 {results: [...]}；开发者模式下额外回显生成的 SQL 与参数
```

已知局限（源码 TODO）：不支持 NOT 逻辑（因此冗余了 active 列）；LIMIT/OFFSET 分页在新数据插入时会"页漂移"，计划用带时间戳的 page token 解决。

### 2.3 UI 侧的"文本查询语言"（textql）

出处：`desktop/angular/src/app/shared/netquery/textql/`

用户在搜索框输入类似 `domain:example.com !country:US groupby:profile orderby:started 关键词` 的文本：

- `键:值` → 条件；前缀 `!` → 不等于；
- `groupby:` / `orderby:` 是关键字；
- 剩余的裸词 → 自由文本搜索（在 domain、path、profile_name、remote_ip 等字段上模糊匹配）；
- 前端把它编译成 2.2 的 JSON 查询再发给后端。还带输入建议（按当前键补全已有值）。
- 非开发者级别用户自动追加"排除内部连接"条件。
- UI 允许的分组键：domain、as_owner、country、direction、path、profile；排序键再加上 started、ended。

### 2.4 对 Trafend 的启示

1. "白名单列 + 命名参数 + 有限运算符"的 JSON 查询 DSL 是好设计：UI 灵活，后端安全。但对小白产品而言**过于通用**，建议 Trafend 后端暴露**面向场景的固定接口**（如"今日摘要""应用排行""某应用的记录列表"），内部再复用一个小型条件构造器。
2. batch 接口很实用：首页一次请求拿齐所有卡片数据，Trafend 可以做一个"首页摘要"单接口代替。
3. 分页建议直接用**游标分页**（按 started+id），一开始就避开 OFFSET 漂移问题。
4. 文本查询语言是高级用户功能，小白版不需要；保留一个简单搜索框（应用名/域名模糊匹配）即可。

---

## 3. 带宽/流量统计

出处：`service/firewall/packet_handler.go`（带宽更新处理）、`service/firewall/interception/*`、`service/netquery/database.go`、`bandwidth_chart_handler.go`、`active_chart_handler.go`

### 3.1 字节数从哪里来

拦截层统一往一个"带宽更新"通道投递消息，消息包含：连接 ID、收字节、发字节、**更新方式**（绝对值 / 增量）。

| 平台 | 来源 | 频率 | 方式 |
|---|---|---|---|
| Windows（旧内核扩展 v1） | 用户态轮询内核扩展的统计 | 每 1 秒 | 增量 |
| Windows（内核扩展 v2） | 每秒向内核发"请求统计"，内核在包处理通道里回传 | 每 1 秒 | 增量 |
| Linux | eBPF sockops 程序，在内核 map 里按 socket 累计收发字节；用户态每秒读取 | 每 1 秒 | 绝对值（累计） |

处理流程（伪）：

```
收到更新 → 两个值都是 0 则丢弃
→ 按连接 ID 找到内存中的连接；找不到就丢弃
→ 尝试加锁，锁不到就直接丢弃这次更新（源码 TODO：改原子操作）
→ 绝对值模式：用新值减去连接上已记录的值得到增量，并更新已记录值
   增量模式：直接累加到连接上
→ 若该连接 BandwidthEnabled（付费 bw-vis）：
     live 库连接行 bytes 累加增量；若 HistoryEnabled，history 库同样累加
     live 库带宽表插入一行 (连接ID, 当前秒, 入增量, 出增量)
```

注意：**未授权 bw-vis 时，内核仍在统计、连接对象上也有字节数，只是不写进数据库**（因此 UI 无从查询）。

### 3.2 按连接 / 按应用统计

- 按连接：直接读连接行的 bytes_received / bytes_sent（详情面板"Data Usage"）。
- 按应用：对连接表按 profile 分组，对两个字节列求和。首页"Top Consumers"就是这条查询（排除内部连接，按 profile 分组，不按名称分组——源码注释解释了应用改名后会出现重复行的问题）。
- 按国家：按 country 分组，计数 + 收发字节求和。

### 3.3 时间序列图表如何产出

- **带宽图**：从内存带宽表 JOIN 连接表，把时间戳按"桶宽"（默认 10 秒，首页和应用页用 60 秒）取整，按桶（可再加分组列，如 profile）对收发字节求和，按时间升序返回。因为带宽表只在内存库且连接结束 10 分钟后被删，**这个图实际只覆盖最近约 10 分钟 + 仍活跃连接**。
- **活跃连接图**：用递归 CTE 生成"最近 600 秒每一秒"的时间轴，与连接表按"该秒落在 [started, ended] 内"连接，统计允许的数量和被拦截的数量，再按 10 秒一桶聚合。同样只查 live 库。
- UI 每 10 秒重新拉一次（轮询，不是推送）。

### 3.4 对 Trafend 的启示

1. macOS NEFilterDataProvider 可以在 flow 结束/定期报告时拿到每个 flow 的收发字节，天然是**累计值**模式；Trafend 采用"绝对值→自算增量"的同一套归一化逻辑即可兼容将来其他平台的增量源。
2. Portmaster 的"每连接每秒一行"带宽表写放大很严重，只能放内存。Trafend 若要做"今天哪个应用流量最多"和多日趋势，建议**预聚合**：维护 `(日期或小时, 应用) → 收/发字节, 连接数, 拦截数` 的汇总表，实时累加，按小时落盘。首页查询变成 O(应用数)，不依赖原始明细是否已被清理。
3. 明细保留期和汇总保留期分开：明细 7～30 天，汇总可留 1 年（体积很小）。
4. 实时图（最近几分钟）完全可以在内存里用环形数组生成，不需要 SQL。
5. "锁不到就丢弃更新"会导致统计偏低，Trafend 应用原子计数或无锁累加。
6. "拦截次数"最好也走计数器而非 COUNT 明细——DNS 拦截和连接拦截都要算，口径要在文档里定义清楚（同一应用对同一域名的重复尝试是否去重）。

---

## 4. Split Tunnel（分应用隧道，service/splittun）

出处：`service/splittun/`（含 `proxy/README.md`）、`service/firewall/split-tunnel.go`、`service/profile/config.go`

### 4.1 是做什么的

让**指定应用（或指定目标）的流量绕开系统默认路由，从指定网卡出去**。典型场景：开着全局 VPN 时，让某些应用（如银行、本地流媒体）直连物理网卡，不走 VPN。

### 4.2 是否依赖 SPN

**不依赖 SPN**。它是独立模块，在功能目录里被归为 **Free（免费）** 包（出处：`spn/access/features.go`），没有付费功能检查。它与 SPN 只是共享了"把连接重定向到本地代理入口"这一拦截层机制（SPN 用的是另一个判决值和端口）。

### 4.3 实现原理（伪流程）

```
全局开关 splittun/enable（默认关）开启 → 在本机端口 719 启动 TCP 与 UDP 四层透明代理
防火墙对每个出站连接判决为"允许"后，额外检查是否需要分流：
   排除：本机连接、入站、被拦截的、非 TCP/UDP、Portmaster 自己的连接
   应用配置 splittun/use 未开 → 不分流
   应用的 splittun/usagePolicy（端点规则列表）明确拒绝 → 不分流；允许或无匹配 → 分流
   → 判决改为"重定向到分流代理"
拦截层（Windows 内核扩展 / Linux nfqueue）把该连接改写到本地 719 端口
在重定向之前，登记一个"待处理请求"：键 = 原连接的本地 IP:端口，值 = 原目的地址 + 要绑定的网卡
   网卡来源：应用配置 splittun/networkInterface，可填 IP / 网卡名 / MAC；
            留空则自动探测"最佳物理默认网卡"（源码自认不完全可靠）
代理收到连接 → 按对端地址查表得到真实目的地与绑定参数
   → 以该网卡的源 IP 建立上行连接（Linux 还用 SO_BINDTODEVICE 绑定网卡）
   → 双向转发；会话统计收发字节
待处理请求 30 秒内未被代理接走则过期清理
代理自己发起的上行连接会被防火墙识别为"自己的分流代理连接"并放行，避免死循环
```

连接记录里会把"绑定的网卡名和 IP"写入 extra_data，UI 详情显示"Split Tunnel"。

### 4.4 对 Trafend 的启示

1. 分流对小白价值有限，且 macOS 上 NEFilterDataProvider **只能放行/拦截，不能重定向**；要做分应用路由需要 NETransparentProxyProvider 或 NEAppProxyProvider，属于另一类扩展。建议 Trafend v1 **不做**，列入远期。
2. 如果将来做，Portmaster 的"本地透明代理 + 待处理请求表 + 绑定源地址"思路是平台无关的通用做法，可作为参考架构。

---

## 5. 付费功能清单与授权检查位置

出处：`spn/access/account/types.go`（功能 ID 与判定）、`spn/access/features.go`（功能目录/套餐归属）、`spn/access/module.go`、`spn/access/client.go`、`spn/access/database.go`、`desktop/angular/projects/safing/portmaster-api/src/lib/features.ts`

### 5.1 功能清单

| 功能 ID | 名称 | 套餐 | 对应代码模块 | 服务端是否有强制检查 |
|---|---|---|---|---|
| `history` | Network History（网络历史） | Plus | `service/netquery`（history 库）、`service/profile/config.go`（history/* 配置） | 有：决定每条连接是否写入磁盘历史库 |
| `bw-vis` | Bandwidth Visibility（带宽可视化，Beta） | Plus | `service/firewall/packet_handler.go` 带宽处理、`service/netquery` 带宽表与图表 | 有：决定字节数是否写入数据库 |
| `spn` | Safing Privacy Network | Pro | `spn/`（captain、access、crew…） | 有：SPN 客户端启动与登录时检查（不在本文范围） |
| `support` | 优先支持 | — | 仅账户信息展示 | 无运行时功能 |
| `vpn-compat` | VPN 兼容 | — | 只在功能 ID 枚举中定义（Go 与 TS 各一处），未发现服务端使用 | 未发现 |

免费包：Secure DNS、Privacy Filter、Split Tunneling。

### 5.2 授权检查的机制位置（仅说明位置与影响）

- **账户数据来源**：用户在 UI 登录 Safing 账户后，账户服务返回用户记录（状态、订阅、当前套餐及其功能 ID 列表），缓存在本地内部数据库并定期刷新（正常 24 小时一次，订阅临近到期/续费日改为每小时）。
- **统一判定函数**：位于 `spn/access/account/types.go`。逻辑：需要已登录、账户已审核、有订阅、订阅未过期、有当前套餐，且套餐功能列表包含目标功能 ID。
- **服务端生效点**：
  1. `service/network/connection.go`：每条连接判决时计算 HistoryEnabled 和 BandwidthEnabled 两个标志（调用点在 `service/firewall/packet_handler.go` 和 DNS 连接创建处）。影响：未授权时连接只进内存库，不进历史库；字节数不入库。
  2. `service/profile/config.go`：history 配置项带"需要功能"注解（`base/config/option.go` 定义该注解）。影响主要在 UI 展示（置灰/提示），服务端读配置本身不受限。
  3. SPN 相关检查在 `spn/access`、`spn/captain`（不在本文范围）。
- **UI 生效点**：仪表盘、Monitor 页、应用详情页、连接列表组件、通用设置组件、feature-scout 组件读取当前套餐的功能列表，决定是否显示历史/带宽区块或显示"Available in Portmaster Plus"引导链接。
- **影响面**：查询接口本身（/netquery/query）没有授权检查——只要库里有数据就能查；授权实质上是"控制数据是否被写入"。

### 5.3 对 Trafend 的启示

1. Trafend 若有付费策略，Portmaster 的模式说明：**把门控放在"数据采集/写入"侧比放在"查询/展示"侧更简单**，一个集中判定函数 + 在连接判决时一次性打标志，热路径成本极低。
2. 但对小白产品，"历史"和"流量统计"正是首页核心价值（"今天拦截多少次""谁流量最多"），**不宜收费**；若要付费，可考虑长期保留、导出报表、多设备等增值项。
3. Trafend 是纯本地产品时，授权数据缓存 + 定期刷新 + 离线宽限期的设计可借鉴，但须自行实现，不复用其账户协议。

---

## 6. 桌面 UI 中与历史/统计相关的信息架构

出处：`desktop/angular/src/app/pages/dashboard/`、`pages/monitor/`、`pages/app-view/`（含 `app-insights/`、`qs-history/`）、`shared/netquery/`

### 6.1 视图总览

| 视图 | 位置 | 展示的维度 | 数据来源 |
|---|---|---|---|
| 首页 · Features | 仪表盘 | 各功能卡片及是否已授权/启用 | 功能目录 + 账户 |
| 首页 · Recent Activity | 仪表盘 | 近 10 分钟活跃连接数折线、被拦截数；SPN 隧道连接折线 | 活跃连接图接口 |
| 首页 · Recently Blocked Applications | 仪表盘 | 按应用统计被拦截/丢弃次数 | batch：live 库按 profile 计数 |
| 首页 · Recent Connection Countries / per Country | 仪表盘 | 国家分布（连接数、收发字节），世界地图 | batch：live 库按 country 分组 |
| 首页 · Recent Top Consumers | 仪表盘（需 bw-vis） | 按应用的收/发字节环形条形图，可点进应用页 | batch：按 profile 求和 |
| 首页 · Recent Bandwidth Usage | 仪表盘（需 bw-vis） | 收/发字节随时间（60 秒一桶） | 带宽图接口 |
| 首页 · Exit nodes / News | 仪表盘 | SPN 出口节点统计、新闻 | 不在本文范围 |
| Network Activity（Monitor） | 独立页面 | 顶部提示"历史数据从何时起、共多少条"及启用/购买入口；下方是通用连接查看器 | live（+ 选日期时 history） |
| 应用详情页 · 概览 | App view | 该应用连接数、拦截数、收/发字节；历史条数及"清空该应用历史" | history 库按 profile 计数 |
| 应用详情页 · Insights | App view | 该应用的连接折线、国家分布、流量折线 | 图表接口带 profile 过滤 |
| 应用详情页 · 快捷设置 | App view | 开关：联网、使用 SPN、使用分流、记录历史 | 应用配置 |

### 6.2 通用连接查看器（sfng-netquery-viewer）

- 顶部：搜索栏（textql）+ 标签栏（已选条件以 chip 展示）+ 日期范围选择 + 自动刷新（不刷新 / 10 秒 / 1 分钟 / 5 分钟）。
- 主体：
  - 未分组：按时间排序的连接行列表（应用图标、域名/IP、国家、判决颜色、方向、时间、字节数）。
  - 分组时（如按应用/域名/国家）：每组一行显示总数与"允许数"，组内嵌一个小折线，展开后懒加载组内连接。
- 行展开为详情面板：判决与原因、命中的拦截列表、DNS/CNAME、进程 PID 与路径、IP 范围标签（LAN/组播/互联网）、地理位置、SPN 隧道或 Split Tunnel 信息、Data Usage、"复制 JSON"、"添加为过滤条件"、按此创建规则。
- 选了日期范围才会同时查询 history 库，否则只看最近（live）。

### 6.3 对 Trafend 的启示（小白版取舍）

| Portmaster 视图 | Trafend 建议 |
|---|---|
| 仪表盘多图卡 | **精简为 3 块**：今日拦截次数（大数字 + 与昨日比较）、今日流量 Top 5 应用（横条）、最近拦截事件（3～5 条人话描述） |
| 活跃连接折线 / 带宽折线 | 可选，放到"流量"二级页；默认展示"今天按小时"柱状图而不是 10 分钟折线 |
| 国家地图 | 小白价值低，v1 去掉，可在应用详情中用"主要连接到：美国、中国"一句话代替 |
| Monitor + textql + 分组 | 改为"记录"页：按时间倒序的人话列表（"微信 访问了 xx.qq.com，已允许"/"某某 试图连接 广告服务器 xx，已拦截（命中广告列表）"），筛选只保留：全部 / 仅拦截、按应用、时间（今天/7 天） |
| 连接详情面板 | 默认显示：应用、目标（域名优先）、结果及原因的人话解释、时间、流量；技术细节（IP、端口、协议、PID）折叠到"更多信息" |
| 应用详情页 Insights | 保留"该应用今天/本周流量与拦截次数"和"它最常连接的域名 Top N" |
| 历史开关与保留期 | 设置页一个开关 + 保留天数选择 + "清空记录"按钮，显示占用空间 |

---

## 7. 不确定 / 未深入的点

- Linux 的 eBPF 带宽程序只确认了挂载点类型（sockops）和"绝对值"上报方式，未细读其 map 键设计与 socket 生命周期处理。
- Windows 内核扩展内部如何按连接累计字节（属于 `windows_kext/` Rust 代码）未阅读。
- `vpn-compat` 功能 ID 在后端未找到使用点，可能是遗留或由账户服务/其他仓库使用。
- 活跃连接图把"允许"定义为 accept / 重定向到 DNS / 重定向到 SPN 隧道三种判决，未包含"重定向到分流"，可能是遗漏，Trafend 定义口径时注意。
- UI 中 feature-card、dashboard-widget 的具体文案与交互细节、app-view 中"清空历史"的确认流程未逐一核对。
