# 05 平台拦截层（Interception Layer）设计分析

> 范围：Portmaster 的操作系统拦截层（Windows 内核驱动 + 用户态适配，Linux nfqueue/iptables/eBPF）。
> 目的：讲清楚拦截层**向核心提供了什么能力、以什么契约提供**，以便 Trafend 在 macOS / Windows 上用别的技术实现同等能力。
> 净室声明：本文只描述行为与设计，不包含源码或逐行翻译。文件路径仅作出处。对 Apple/微软 API 的描述基于已有知识，标"待验证"处需实测确认。

---

## 0. 一句话总结

Portmaster 的拦截层把操作系统的网络流量变成一串**"待裁决事件"**（连接首包 / 每个包），每个事件携带五元组、方向、PID、可选的原始包内容和一个请求 ID；核心对每个事件回一个**裁决码**（接受/阻止/丢弃，分"临时"和"永久"，另有三种"重定向"）。永久裁决被缓存进内核（Windows 驱动的连接表 / Linux 的 conntrack mark），之后同一连接的包走内核快速路径，不再上送用户态。字节统计、连接结束事件、DNS 查询归属（PID→域名）是旁路通道，与裁决路径解耦。

---

## 1. 总体结构

```
          +---------------------------- 用户态 (Go 核心) ----------------------------+
          |  firewall (裁决逻辑)  <---- Packets 通道(容量1000) ----+                  |
          |        |                                            |                  |
          |        +-- issueVerdict --> packet.Accept()/Block()...|                  |
          |                                                    |                  |
          |  BandwidthUpdates 通道  <----------------+           |                  |
          |  dnsmonitor (系统解析器旁听)               |           |                  |
          +------------------------------------------|-----------|------------------+
                  Windows 适配                       |           |      Linux 适配
          service/firewall/interception/windowskext2  |           |  nfqueue_linux.go / nfq / ebpf
                         |  ReadFile/WriteFile/IOCTL  |           |  netlink(nfqueue), iptables, ringbuf
          +--------------v---------------+            |   +-------v-------------------------+
          |  windows_kext (WFP callout)  |            |   | iptables mangle/filter/nat 链    |
          |  - ALE 连接授权               |            |   | NFQUEUE 17040/17140/17060/17160 |
          |  - IP 包层                    |            |   | CONNMARK 保存永久裁决             |
          |  - Stream/Datagram 统计       |            |   | eBPF: tcp_connect/udp_connect PID |
          |  - 连接表 + 待决包表           |            |   | eBPF: sockops/udp_*msg 字节统计   |
          +------------------------------+            |   +---------------------------------+
```

出处：`service/firewall/interception/module.go`、`interception_windows.go`、`interception_linux.go`、`interception_default.go`（其他平台为空实现）。

---

## 2. windows_kext：Rust 编写的 WFP Callout 驱动

### 2.1 使用的 WFP 层与 callout

驱动在启动时注册一个**自有 sublayer**，然后在下列层各注册一个 callout + 一个过滤器（出处：`windows_kext/driver/src/callouts.rs`、`wdk/src/filter_engine/mod.rs`）：

| 用途 | WFP 层（公开名称） | 是否做裁决 | 说明 |
|---|---|---|---|
| 出站连接授权 | `FWPM_LAYER_ALE_AUTH_CONNECT_V4/V6` | 是 | 出站 TCP/UDP 连接的入口；可 pend（挂起）`connect()` 直到用户态给出裁决 |
| 连接结束 | `FWPM_LAYER_ALE_ENDPOINT_CLOSURE_V4/V6` | 否 | 标记连接结束（实际主要 TCP 触发），并向用户态发"连接结束"事件 |
| 端口释放 | `FWPM_LAYER_ALE_RESOURCE_RELEASE_V4/V6` | 否 | socket 释放端口时，把该端口上的连接全部标记结束（UDP 主要靠它） |
| 端口分配 | `ALE_RESOURCE_ASSIGNMENT` | — | 代码中已注释掉，未使用 |
| TCP 字节统计 | `FWPM_LAYER_STREAM_V4/V6` | 否 | 只计数据长度，按五元组累加 tx/rx |
| UDP 字节统计 | `FWPM_LAYER_DATAGRAM_DATA_V4/V6` | 否 | 同上 |
| 逐包处理 | `FWPM_LAYER_OUTBOUND_IPPACKET_V4/V6`、`FWPM_LAYER_INBOUND_IPPACKET_V4/V6` | 是 | 入站新连接的入口；非永久裁决下的逐包询问；重定向改写；非 TCP/UDP 协议 |

注意：驱动 README 提到 "AleLayerInbound"，但实际注册列表里**没有** `ALE_AUTH_RECV_ACCEPT`。入站连接完全由 IP 包层处理（`windows_kext/PacketFlow.md` 也确认 "There is no defined ALE layers for inbound connection"）。

使用到的内核 WFP 关键能力（公开 API 名）：`FwpsPendOperation0` / `FwpsCompleteOperation0`（挂起与恢复 ALE 授权）、`FwpsInjectTransportSendAsync1` / `FwpsInjectTransportReceiveAsync0` / `FwpsInjectNetworkSendAsync0` / `FwpsInjectNetworkReceiveAsync0`（重新注入包）、`FwpsQueryPacketInjectionState0`（识别自己注入的包，避免回环处理）。出处：`wdk/src/filter_engine/packet.rs`、`callout_data.rs`。

### 2.2 拦截的事件与包的旅程

（主出处：`windows_kext/PacketFlow.md`、`driver/src/ale_callouts.rs`、`packet_callouts.rs`）

**出站 TCP/UDP 新连接（ALE 层）**

```
应用 connect()/sendto()
   |
   v
ALE_AUTH_CONNECT callout
   |-- 是自己注入的包? ----------------------------> 放行
   |-- 非 TCP/UDP? --------------------------------> 放行（交给 IP 包层处理）
   |-- 连接表中已有记录?
   |      Undecided -> 再次挂起并再发一次事件
   |      Accept/PermanentAccept/Redirect* -> 放行（重定向由包层完成）
   |      PermanentBlock/Undeterminable/Failed -> 硬阻止
   |      PermanentDrop -> 静默吸收
   |      Block/Drop(临时) -> 出站放行，交给包层逐包处理
   |-- 无记录:
          驱动正在关闭? -> 放行
          1) 若非"重新授权"调用，则 pend 该 ALE 操作（应用的 connect 被挂起）
             否则 pend_filter_rest（仅暂存包）
          2) 克隆包/包列表存入"待决包表"，分配自增 ID
          3) 生成"连接事件"放入事件队列 → 用户态
          4) 在连接表插入 Undecided 记录（含 PID）
          5) 当前包 block+absorb
```

**入站新连接 / 非 TCP、UDP 协议（IP 包层）**

```
INBOUND/OUTBOUND_IPPACKET callout
   |-- 默认动作先设为 block+absorb（fail-closed 的写法）
   |-- IP 分片 -> 一律丢弃
   |-- 自己注入的包 -> 放行
   |-- 源地址==目的地址（本机自连）-> 快速放行
   |-- TCP/UDP 且连接表有记录:
   |      PermanentAccept -> 放行；PermanentBlock -> 硬阻止
   |      PermanentDrop/Undeterminable/Failed -> 吸收
   |      Redirect* -> 克隆、改写地址端口、注入；原包吸收
   |      Undecided/Accept/Block/Drop(临时) -> 继续上送
   |-- TCP/UDP 无记录 -> 插入 PID=0 的记录
   |-- 驱动正在关闭? -> 放行
   |-- 克隆包存入待决包表，发事件给用户态；原包吸收
```

即：**临时裁决 = 每个包都问一次用户态**；只有**永久裁决**才让内核自己处理后续包。ICMP/IGMP 等无连接协议永远走逐包询问、不建缓存。

**连接结束**：Endpoint Closure / Resource Release 层把连接表记录打上结束时间，并发 `ConnectionEndEvent`。

### 2.3 把包交给用户态并等待裁决

```
内核 callout                   事件队列(IOQueue)          用户态(Go)
   | 包克隆→待决包表[id]           |                           |
   | push(ConnectionIpv4/6{id..}) |                           |
   |----------------------------->|  ReadFile(阻塞, overlapped)|
   |                              |-------------------------->| 解析 → packet.Packet
   |                              |                           | 进入 Packets 通道 → 核心裁决
   |  WriteFile(Verdict{id, code}) <--------------------------|
   | 从待决包表按 id 取出包                                     |
   | 更新连接表 verdict                                         |
   | Accept  → 重新注入原包 / 完成 pend 的 ALE 操作              |
   | Redirect→ 改写后注入                                       |
   | 其余    → 仅完成 ALE 操作（让 WFP 执行阻止）；包层直接丢弃     |
```

要点：
- 一个连接在裁决前到达的多个包，**每个都会单独产生一个事件和一个 ID**（PacketFlow.md 明确说明）。核心需要能处理"同一连接多个待决请求"。
- 待决包表是按 ID 有序的队列，**内核侧没有超时**：用户态不回复，包就一直挂着（见 §5 fail 策略）。
- 完成一个被 pend 的 ALE 操作后，驱动会**重置全部过滤器**，因为 WFP 会缓存 ALE 分类结果，没有"只重置一个连接"的接口（出处：`wdk/src/filter_engine/callout_data.rs` 注释）。`ClearCache` 命令同样做"清连接表 + 重置全部过滤器"，用于规则变更后强制所有连接重新授权。
- 驱动记录打开设备句柄的进程 PID（Portmaster 自身）。对该 PID 的出站连接在放行时会清除写标志，使后续低优先级过滤器无法再改写（意在保护自身连接，详细语义"待验证"）。

### 2.4 裁决码与裁决缓存

裁决码（内核与 Go 两侧需保持一致，出处：`driver/src/connection.rs`、`windows_kext/kextinterface`）：

| 值 | 名称 | 含义 |
|---|---|---|
| 0 | Undecided | 新连接的默认状态 |
| 1 | Undeterminable | 无法判定，按阻止处理 |
| 2 / 3 | Accept / PermanentAccept | 临时 / 永久放行 |
| 4 / 5 | Block / PermanentBlock | 临时 / 永久拒绝（硬阻止，应用会立刻收到错误） |
| 6 / 7 | Drop / PermanentDrop | 临时 / 永久静默丢弃（应用会超时） |
| 8 | RedirectNameServer | 重定向到本地 DNS（端口 53） |
| 9 | RedirectTunnel | 重定向到本地隧道入口（端口 717，SPN） |
| 10 | Failed | 处理失败，按阻止处理 |
| 11 | RedirectSplitTunnel | 重定向到本地分流端口 719（为兼容旧版本而放在最后） |

连接缓存（`connection_cache.rs`、`connection_map.rs`）：
- 键：协议 + 本地地址/端口 + 远端地址/端口（非 TCP/UDP 端口记 0）；值：裁决、PID、方向、最后活跃时间、结束时间。
- 回收：结束后 **1 分钟**删除；**10 分钟无活动**删除。回收由用户态每 30 秒发 `CleanEndedConnections` 触发。
- ALE 查找时：已结束的记录或 PID=0（由包层创建）的记录视为不存在、按新连接处理，避免端口复用继承旧裁决；活跃记录不校验 PID（多个进程可能共享五元组，如 SO_REUSEADDR 组播）。
- 用户态可用 `UpdateV4/V6` 按五元组**直接改写**某连接的缓存裁决（规则变化时不必等下一个包）。

### 2.5 重定向（DNS 重定向到本地解析器）

（出处：`driver/src/connection.rs` 的重定向信息、`packet_util.rs`）
- 只在 **IP 包层**实施；ALE 层对 Redirect 裁决只"放行"，让包流到包层再改写。
- 出站包：目的地址改为 `127.0.0.1` / `::1`，目的端口改为 53 / 717 / 719；目的为回环时源地址也改为回环；重算 IP 与 TCP/UDP 校验和；克隆注入，原包吸收。
- 入站回包：把源地址改回原远端地址、源端口改回原远端端口（反向 NAT），让应用以为是原服务器回复。
- 对 SPN/分流（"unify" 标记）还会做地址统一处理，细节与 Trafend 无关。
- 触发场景（核心侧，`service/firewall/packet_handler.go`）：开启 DNS 拦截时，任何**出站目的端口 53 且目的地址不是 Portmaster 自身解析器**的包，裁决为 RedirectNameServer —— 即"流氓 DNS 查询"被强制送到本地解析器。

### 2.6 字节统计上报

- Stream（TCP）/ Datagram（UDP）层回调里只读取数据长度与方向，按 (本地IP, 本地端口, 远端IP, 远端端口) 累加 tx/rx，分 TCP/UDP × v4/v6 四张表。
- 用户态每 **1 秒**发 `GetBandwidthStats`，驱动把四张表各打包成一条 `BandwidthStats` 事件后清空 → 用户态生成 **增量（Additive）** 形式的 `BandwidthUpdate`。
- 该功能与裁决路径完全独立，可单独开关。

### 2.7 驱动 ↔ 用户态通信协议（概念）

传输：用户态以 `CreateFile("\\.\<驱动名>")`（overlapped）打开控制设备；**事件**通过 `ReadFile` 拉取（无事件时阻塞，一次可批量多条）；**命令**通过 `WriteFile` 下发；版本查询与关闭请求另走 `DeviceIoControl`（两个 IOCTL：取版本、请求关闭）。出处：`windows_kext/kextinterface/kext.go`、`kext_file.go`、`ioctl.go`、`driver/src/device.rs`、`entry.rs`。

事件帧格式：`[类型 1B][长度 4B 小端][负载]`。

| 方向 | 消息 | 内容（概念字段） |
|---|---|---|
| 内核→用户 | LogLine | 日志级别 + 文本 |
| 内核→用户 | ConnectionIpv4 / ConnectionIpv6 | 请求ID、PID、方向、协议、本地IP、远端IP、本地端口、远端端口、负载层级（网络层/传输层）、负载长度、原始包字节 |
| 内核→用户 | ConnectionEndEventV4 / V6 | PID、方向、协议、五元组 |
| 内核→用户 | BandwidthStatsV4 / V6 | 协议 + 数组{五元组, 收字节, 发字节} |
| 用户→内核 | Shutdown | 进入关闭状态 |
| 用户→内核 | Verdict | 请求ID + 裁决码 |
| 用户→内核 | UpdateV4 / UpdateV6 | 五元组 + 新裁决码 |
| 用户→内核 | ClearCache | 清空连接表并重置过滤器 |
| 用户→内核 | GetLogs | 触发驱动把缓冲日志推入事件队列（每 1 秒） |
| 用户→内核 | GetBandwidthStats | 见 §2.6（每 1 秒） |
| 用户→内核 | PrintMemoryStats | 已停用 |
| 用户→内核 | CleanEndedConnections | 回收连接表（每 30 秒） |
| IOCTL | Version / ShutdownRequest | 取驱动版本；请求关闭 |

设计特点：**请求/响应完全异步**（拉取式 Read + 推送式 Write，以请求 ID 关联），而不是每个事件一个同步 IOCTL；统计与日志是**用户态轮询触发**的。

### 2.8 生命周期

- 启动（`windowskext2/kext.go`）：用服务控制管理器（SCM）创建并启动内核服务 → 打开设备 → 读取版本；主版本 < 2 时切换到旧版驱动适配（`windowskext/`，旧 C 驱动，源码不在本仓库）。
- 停止：发关闭命令 → 停止并删除内核服务。
- 驱动关闭流程（`device.rs`）：置"关闭中"标志 → 唤醒阻塞的读请求 → 把所有待决包标记 PermanentBlock 并完成其 ALE 操作 → 之后的新连接/新包**直接放行**（不再挂起等待永远不会来的裁决）。

---

## 3. windows_core_dll 是做什么的

一个很小的 C++ DLL（`windows_core_dll/dllmain.cpp`），**与拦截无关，是 DNS 旁听**：
- 创建一个实时 ETW 会话，订阅 Windows **DNS Client** 事件提供者（Microsoft-Windows-DNS-Client）。
- 每个 DNS 事件回调把 **(查询域名, 发起进程 PID, 解析结果字符串)** 交给 Go。
- 导出函数：创建状态、初始化会话、开始（阻塞）/ 刷新 / 停止 / 销毁、清理同名旧会话。
- 用途（`service/firewall/interception/dnsmonitor`）：当应用不经过 Portmaster 的解析器（例如系统解析器、DoH 绕过不了的部分）时，仍能把"IP→域名"的映射与 PID 关联起来，供规则按域名匹配。Linux 对应实现是连接 systemd-resolved 的 varlink 监控接口 `io.systemd.Resolve.Monitor`。

---

## 4. 用户态拦截实现

### 4.1 Windows（`interception/windowskext2`）

| 职能 | 做法 |
|---|---|
| 启动 | 从更新器取得 `.sys` 路径 → SCM 创建/启动服务 → 打开设备 → 版本检查 → 启动 4 个工作协程：事件读取、带宽请求(1s)、日志请求(1s)、清理结束连接(30s) |
| 停止 | 发关闭命令、停止并删除服务；核心另有 `EmergencyStop(超时)`，进程异常退出前尽力停拦截，否则"OS 会一直扣住新连接" |
| 收事件 | 循环读事件：连接事件 → 构造 Packet（PID=0 时改为"未定义进程"）→ 推入 Packets 通道；日志 → 写日志；带宽 → 推入 BandwidthUpdates |
| 发裁决 | Packet 的 Accept/Block/.../RerouteToNameserver 方法各对应一个裁决码，写 `Verdict{请求ID, 码}`；同一包只发一次 |
| 改缓存 | `UpdateVerdictOfConnection` → UpdateV4/V6；`ResetVerdictOfAllConnections` → ClearCache |
| 取 PID | 出站：ALE 层元数据直接带 PID。入站/包层建的连接：PID=0，由核心通过 IP Helper 表（`service/network/iphelper`，即系统 TCP/UDP 连接表）反查 |
| 取包内容 | 事件自带原始字节，按"负载层级"区分网络层（含 IP 头）或传输层，按需解析 |

### 4.2 Linux（`nfqueue_linux.go`、`nfq/`、`ebpf/`）

**iptables 布局（IPv4/IPv6 各一套）**

```
mangle OUTPUT -> PORTMASTER-INGEST-OUTPUT : 恢复 connmark→mark；mark==0 的包 → NFQUEUE(17040 / v6:17060, --queue-bypass)
mangle INPUT  -> PORTMASTER-INGEST-INPUT  : 同上，队列 17140 / v6:17160
filter OUTPUT/INPUT -> PORTMASTER-FILTER  : 按 mark 执行：0→DROP；接受类→RETURN/ACCEPT；
                                            Block→REJECT(icmp admin-prohibited)；Drop→DROP；保存 mark→connmark
nat OUTPUT -> PORTMASTER-REDIRECT         : mark=1799 的 UDP → DNAT 127.0.0.17:53；
                                            1717 → 127.0.0.17:717；1719 → 127.0.0.17:719
```

**裁决 = 打 mark**：用户态对 nfqueue 里的包一律回 `NF_ACCEPT` 但附带 mark，真正的放行/拒绝/丢弃/DNAT 由后续 iptables 规则执行。mark 分三组：临时（1700 接受 / 1701 阻止 / 1702 丢弃）、永久（1710 / 1711 / 1712，经 CONNMARK 保存在连接上，后续包在 mangle 阶段恢复 mark 后不再入队 = 快速路径）、特殊（1709 自身连接最终放行、1799/1717/1719 重定向）。

**缓存失效**：规则变化时通过 conntrack 删除带 Portmaster mark 的连接项（全部或单个），下一个包重新入队（`nfq/conntrack.go`）。

**超时与失败**：
- 包交给处理通道 1 秒内塞不进去 → 立即 Drop。
- 20 秒内无裁决 → 默认 Drop。
- 包解析失败 → Drop。
- nfqueue 读/写超时 1 秒，出错会重启队列。

**PID**：nfqueue 本身没有 PID。补充手段：
1. eBPF `fentry/tcp_connect`、`fexit/udp_connect`、`fexit/udpv6_connect` 通过 ringbuf 上报 {PID, 五元组, 方向}，作为 **InfoOnly（仅信息）包** 注入同一 Packets 通道；核心对首包会等待最多约 1ms 以"拉前"处理信息包，从而拿到 PID。
2. 兜底：核心读 `/proc/net/*` 与 `/proc/<pid>/fd` 反查 socket inode → PID（`service/network/proc`）。

**字节统计**：eBPF `sockops`（TCP）+ `fentry/udp_sendmsg/recvmsg`（含 v6）维护 map，每 1 秒读取，上报 **绝对值（Absolute）**。

另有 `ebpf/exec`（`tracepoint sys_enter_execve`）用于进程执行信息，非拦截主路径。

---

## 5. 拦截层与核心之间的"契约"

### 5.1 输入：Packet 抽象（`service/network/packet/packet.go`、`packetinfo.go`）

| 字段/能力 | 说明 |
|---|---|
| Inbound | 方向 |
| InTunnel | 是否来自隧道（拦截层一般置 false） |
| Version | IPv4 / IPv6 |
| Protocol | TCP / UDP / ICMP / ICMPv6 / IGMP 等 |
| Src, Dst, SrcPort, DstPort | 五元组（本地/远端由方向推导） |
| PID | 进程 ID；未知时为"未定义进程"常量，由核心后续补全 |
| SeenAt | 拦截时间 |
| 连接 ID | 由协议+五元组生成，用于把包归并到连接 |
| 原始数据 | 可选、按需加载：整包 / 解析后的分层 / 应用层负载（用于 DNS 包检查、ICMP 处理） |
| InfoOnly | 仅信息事件（如 eBPF 的 connect 通知），不需要裁决 |
| ExpectInfo | 提示核心"稍后会有信息包" |
| FastTrackedByIntegration | 平台层已自行放行（不需要裁决） |
| VerdictSet | 是否已发过裁决（防重复） |

旁路输入：
- BandwidthUpdate {连接 ID, 收字节, 发字节, 方法=增量/绝对值}
- 连接结束事件（Windows）
- DNS 旁听事件 {域名, PID, 结果}（dnsmonitor）

### 5.2 输出：裁决

核心只调用 Packet 上的方法：

| 核心裁决 | 临时版本 | 永久版本 | 平台语义 |
|---|---|---|---|
| 放行 | Accept | PermanentAccept（Linux 另有 PermanentAcceptFinal 给自身连接） | 永久版可进入内核快速路径 |
| 拒绝 | Block | PermanentBlock | 主动拒绝（RST / ICMP 不可达 / connect 立即失败） |
| 丢弃 | Drop | PermanentDrop | 静默丢包 |
| 重定向 DNS | RerouteToNameserver | （天然按连接生效） | 改写到本地解析器 |
| 重定向隧道/分流 | RerouteToTunnel / RerouteToSplitTun | 同上 | 改写到本地 717/719 |
| 失败/不可判定 | → 按阻止 | | |

是否发"永久"取决于核心配置（permanentVerdicts）；需要逐包检查（如 DNS 内容检查、ICMP 过滤）时保持临时裁决。

控制接口：Start / Stop / EmergencyStop(超时)、ResetVerdictOfAllConnections、UpdateVerdictOfConnection(conn)、GetKextVersion。

### 5.3 性能要点

1. **永久裁决下沉内核**：首包问一次，后续包在内核（WFP 连接表 / conntrack mark）直接处理，是最重要的快速路径。
2. **ALE 挂起**：Windows 用 pend 挂起 `connect()`，应用无感知地等待裁决，不需要丢首包后靠重传。
3. **内核内的快速放行**：自注入包、本机自连（源==目的地址）、驱动关闭中。
4. **核心内的快速放行**：fastTrackedPermit（网络关键/内部连接）在规则引擎之前判定。
5. **批量读**：一次 ReadFile 可拿多条事件；通道缓冲 1000。
6. **统计异步化**：字节统计在独立层累加、1 秒轮询，不阻塞裁决。
7. **规则变更**：按连接 Update 或全局 ClearCache/conntrack 删除，而不是常驻逐包询问。

### 5.4 超时与失败策略（fail-open 还是 fail-closed）

| 场景 | Windows kext | Linux nfqueue |
|---|---|---|
| 正常等待裁决 | 内核侧**无超时**，无限挂起 | 20 秒无裁决 → Drop |
| 用户态来不及接收 | —（事件队列积压） | 1 秒塞不进处理通道 → Drop |
| 包解析失败 | 包层默认吸收（丢） | Drop |
| IP 分片 | 一律丢弃 | 未特殊处理（待验证） |
| 用户态主动关闭 | 待决的→永久阻止；之后**新流量放行**（fail-open） | 删除 iptables 规则 → 不再拦截（fail-open） |
| 用户态崩溃、未发关闭 | 关闭句柄只清除 owner PID，不触发关闭 → 新连接被**挂起等待**，实质 fail-closed，直到服务被停/驱动卸载（我的阅读结论，待验证） | iptables 规则残留：无监听者时 `--queue-bypass` 让包继续，但后续 filter 链中 mark==0 → DROP，实质 **fail-closed**（推断，待验证） |
| 核心询问用户（弹窗） | 核心最多等 10 秒（decisionTimeout，且不超过 askTimeout）；超时先给"拒绝"（临时），弹窗继续异步等待，用户回应后改写裁决 | 同左 |

结论：Portmaster 总体倾向 **fail-closed（安全优先）**，只在"有序关闭"时显式转为 fail-open，并提供 EmergencyStop 尽量避免崩溃时断网。

---

## 6. 在 Trafend 中的替代映射

### 6.1 能力清单（来自上文，作为对照基准）

| # | Portmaster 能力 |
|---|---|
| C1 | 出站连接首包裁决，裁决期间挂起应用 |
| C2 | 入站连接裁决 |
| C3 | 每个事件带 PID（及进程路径） |
| C4 | 永久裁决缓存在内核，后续包快速路径 |
| C5 | 临时裁决：逐包询问 / 逐包检查（DNS 内容、ICMP） |
| C6 | 已建立连接的裁决可被动态改写（规则变更后立即生效） |
| C7 | 全局清缓存，强制所有连接重新授权 |
| C8 | Block（主动拒绝）与 Drop（静默）区分 |
| C9 | DNS 重定向到本地解析器（拦截"流氓 DNS"） |
| C10 | 重定向到本地代理/隧道端口 |
| C11 | 每连接字节统计（收/发） |
| C12 | 连接结束事件 |
| C13 | 非 TCP/UDP（ICMP 等）过滤 |
| C14 | DNS 旁听：域名↔PID↔IP 关联 |
| C15 | 等待用户弹窗决定 |
| C16 | 有序关闭时 fail-open，崩溃时 fail-closed |

### 6.2 macOS：NetworkExtension（系统扩展）

主要组件：`NEFilterDataProvider`（内容过滤，flow 级）、`NEDNSProxyProvider`（DNS 代理）、必要时 `NETransparentProxyProvider` / `NEAppProxyProvider`（透明代理，用于重定向类需求）。均需 System Extension + 相应 entitlement + 用户在系统设置中批准。

| # | macOS 方案 | 覆盖度 | 说明 / 变通 |
|---|---|---|---|
| C1 | `NEFilterDataProvider.handleNewFlow(_:)` 返回 allow / drop / 需要更多数据；或返回 `pauseVerdict()`，之后用 `resumeFlow(_:with:)` 给出最终裁决 | 可 | flow 级而非包级；对应 Portmaster 的 ALE pend。pause 有时间限制，超时行为与时长"待验证" |
| C2 | 入站 flow 同样进 `handleNewFlow`（`NEFilterSocketFlow.direction`） | 部分 | 监听 socket 上的入站连接可见；纯原始包层面的入站（无 socket）不可见（待验证） |
| C3 | `NEFilterFlow.sourceAppAuditToken` → PID / 签名标识；`sourceAppIdentifier`（bundle ID / 签名 ID） | 可，且更强 | 不需要事后反查连接表；audit token 可换取 PID 与路径（需 libbsm 等，`audit_token_to_pid`）。macOS 11+ 还有 `sourceProcessAuditToken`（待验证版本） |
| C4 | 系统在 flow 级保存裁决；新 flow 才回调 | 可（天然） | 无需自建内核缓存；用户态要自己维护"连接表"做展示 |
| C5 | `filterDataVerdict(withFilterInbound:peekInboundBytes:...)` 让后续数据回调 `handleInboundData` / `handleOutboundData`；`NEFilterPacketProvider` 可做包级（但看不到进程信息、只能 allow/drop/delay） | 部分 | 无法像 Portmaster 那样任意改写包；DNS 内容检查改由 C9 的 DNS 代理完成 |
| C6 | 对已放行 flow 不再回调；需在放行时选择"继续观察数据"的裁决，才能在后续数据回调里改判 drop | 需变通 | "规则变更立即切断已有连接"只对仍在观察中的 flow 生效；纯放行的 flow 无法回溯（待验证） |
| C7 | 无"清缓存重新授权"接口 | 做不到 | 只能对新 flow 生效，或在保持观察的 flow 上改判；可提示用户重启应用 |
| C8 | 只有 allow / drop | 做不到区分 | 无法发 RST / ICMP 拒绝；drop 时应用通常收到错误（具体是立即失败还是超时"待验证"） |
| C9 | `NEDNSProxyProvider`：系统所有 DNS 查询交给扩展，自行转发到本地/上游解析器，可拿到发起者信息（`NEAppProxyFlow.metaData` 的签名标识/audit token） | 可，方式不同 | 不是"改写包"，而是"系统 DNS 走我"。绕过系统解析器的硬编码 DNS（直连 8.8.8.8:53）不经过 DNS 代理，需在 Filter 里对 53 端口 flow 做 drop（相当于逼其回退到系统 DNS）；DoH/DoT 无法重定向，只能按目的拦截 |
| C10 | `NETransparentProxyProvider` 接管 TCP/UDP flow 后由扩展自建上游连接 | 需变通 | 与 Filter 不同组件，复杂度高；Trafend 若无隧道需求可不做 |
| C11 | `NEFilterFlow` 报告：`NEFilterReport` 中带 `bytesInboundCount` / `bytesOutboundCount`（macOS 10.15+/11+，`handle(_ report:)` 回调，在 flow 关闭或周期性上报）| 部分 | 周期上报需在裁决中设置 statistics report frequency（待验证 API 细节与最低系统版本）；否则只有结束时总量 |
| C12 | `NEFilterReport` 的 flow closed 事件 | 可（待验证） | 同上 |
| C13 | `NEFilterPacketProvider` 可看到 ICMP 等原始包（无 PID） | 部分 | 只能 allow/drop/delay，不能问用户也无法归属进程 |
| C14 | DNS 代理本身拿到域名+发起者；或统一由 DNS 代理生成 IP→域名映射 | 可 | 比 ETW 旁听更直接 |
| C15 | `pauseVerdict` + 弹窗 + `resumeFlow` | 可 | 必须在暂停时限内回复，超时后建议先回默认裁决，再对后续新 flow 应用用户选择（与 Portmaster 的"10 秒后先拒绝、继续异步等待"同思路） |
| C16 | 扩展崩溃时系统行为由 `NEFilterManager`/系统决定 | 需验证 | 内容过滤崩溃期间是放行还是阻断"待验证"；可通过 `NEFilterProviderConfiguration` 的相关选项影响（待验证） |

关键差异：macOS 给的是**flow 级、进程身份可靠、不可改写包**的模型。Portmaster 的"包改写类"能力（C9 改写式 DNS 重定向、C10）在 macOS 上要换成"代理类"组件实现。

### 6.3 Windows 方案 A：WFP 用户态 API（不写驱动）

用户态通过 `FwpmEngineOpen0`、`FwpmSubLayerAdd0`、`FwpmFilterAdd0`、`FwpmNetEventSubscribe*` 等管理过滤器；可在 `FWPM_LAYER_ALE_AUTH_CONNECT_*` / `FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_*` 上按 `FWPM_CONDITION_ALE_APP_ID`（由 `FwpmGetAppIdFromFileName0` 得到的应用路径）、远端地址/端口、协议添加 permit/block 过滤器。

| # | 覆盖度 | 说明 |
|---|---|---|
| C1 | 不能逐连接询问 | 用户态过滤器只能是静态 permit/block，**无法 pend 等待裁决**（callout 必须在内核）。变通：默认 block 未知应用 + 订阅 net event（`FWPM_NET_EVENT_TYPE_CLASSIFY_DROP`）得知"被拦了谁"→ 弹窗 → 添加 permit 过滤器 → 应用重试才成功（首次连接必失败） |
| C2 | 同上（RECV_ACCEPT 层） | 同上 |
| C3 | 可 | 过滤条件按应用路径；net event 中含 app id（路径）、可能含 PID（待验证） |
| C4 | 可（天然） | 过滤器即"永久裁决"，由 BFE 在内核执行 |
| C5 | 做不到 | 无逐包询问 / 内容检查 |
| C6/C7 | 部分 | 增删过滤器只影响新连接；已建立连接不被追溯切断（ALE 授权已缓存，待验证是否可通过强制重授权） |
| C8 | 部分 | 只有 block；拒绝形式由系统决定 |
| C9/C10 | 做不到（直接）| 用户态无法改写包；可用 `FWPM_LAYER_ALE_CONNECT_REDIRECT_*` 但那需要内核 callout。变通：阻止非本地解析器的 53 端口出站，迫使应用使用系统 DNS，再把系统 DNS 指向本地解析器（修改网卡 DNS 设置） |
| C11 | 做不到（直接）| 需改用 ETW（如 Microsoft-Windows-Kernel-Network 提供者，含 PID 与字节数）或 `GetPerTcpConnectionEStats`（仅 TCP，需启用）（待验证） |
| C12 | 部分 | ETW 或轮询 `GetExtendedTcpTable` |
| C13 | 部分 | 可按协议加静态过滤器 |
| C14 | 可 | 同 Portmaster：ETW DNS Client 提供者 |
| C15 | 需变通 | 见 C1，首连接必失败 |
| C16 | 天然 fail-closed/持久 | 过滤器可设为持久（重启后仍生效）或动态（会话句柄关闭即消失，等于 fail-open）；可组合实现策略 |

适合场景：**Trafend Windows 的"规则型防火墙"基础版**（按应用允许/阻止），实现简单、稳定、无需驱动签名；不适合"交互式首次询问"体验。

### 6.4 Windows 方案 B：WinDivert（LGPL v3，用户态库 + 已签名驱动）

WinDivert 本身是一个 WFP callout 驱动，用户态以过滤表达式打开句柄，`WinDivertRecv` 拿到被**移出网络栈**的包，`WinDivertSend` 决定是否（修改后）重新注入。支持多个层：`NETWORK`（逐包）、`FLOW`（连接建立/删除事件，含 PID，只观测）、`SOCKET`（bind/connect/listen/accept/close，含 PID，可选阻止 —— 待验证是否可阻止）、`REFLECT`。

| # | 覆盖度 | 说明 |
|---|---|---|
| C1 | 可（变通） | NETWORK 层收到 SYN/首个 UDP 包后暂不重新注入，即等于挂起；应用侧表现为重传等待（非 ALE pend，TCP 重传超时约 1s 起，长时间不回裁决会影响体验）。SOCKET 层的 connect 事件可提前拿 PID |
| C2 | 可 | 入站包同理 |
| C3 | 需组合 | NETWORK 层包无 PID；需配合 FLOW/SOCKET 层事件建立五元组→PID 表（与 Linux eBPF InfoOnly 方案同构），或 IP Helper 反查 |
| C4 | 需自建 | 已放行连接的每个包仍会进入用户态，除非过滤表达式排除。变通：维护动态过滤表达式（有长度限制）或接受用户态快速路径开销；这是相对 Portmaster 内核缓存的**主要性能代价** |
| C5 | 可 | 逐包可见、可检查内容 |
| C6/C7 | 可 | 用户态连接表直接改判，下一个包即生效 |
| C8 | 可 | Drop = 不注入；Block = 自行构造 RST / ICMP 不可达注入 |
| C9 | 可 | 改写目的地址/端口为 127.0.0.1:53 并重算校验和后注入，回包反向改写（与 Portmaster 包层做法同构）。回环注入的细节（出站改为入站方向注入）需实测（待验证） |
| C10 | 可 | 同上 |
| C11 | 可 | 用户态逐包累加，或 FLOW 层事件 + 计数 |
| C12 | 可 | FLOW 层 deleted 事件 |
| C13 | 可 | 任意 IP 协议 |
| C14 | 同 Portmaster | ETW DNS Client，或因已重定向 DNS 而由本地解析器直接获得 |
| C15 | 可（有体验代价） | 持包等待弹窗期间 TCP 会重传；可设内部超时后先 Drop |
| C16 | 默认 fail-open | 进程退出/句柄关闭后 WinDivert 停止拦截，流量恢复正常；如需 fail-closed 需配合 WFP 用户态持久 block 过滤器 |

许可：WinDivert 为 LGPL v3（也有 GPLv2 双许可，待验证），以动态链接方式使用、允许用户替换 DLL，即不会传染 Trafend 的主代码；驱动为官方已签名二进制。

### 6.5 Windows 组合建议

- **基础层**：WFP 用户态持久过滤器做"已知规则"的永久 permit/block（对应 C4 快速路径 + 崩溃时 fail-closed 能力）。
- **交互层**：WinDivert（NETWORK + SOCKET/FLOW 层）只拦截"尚无规则的新连接"和 DNS 53 端口流量，实现首包询问、DNS 重定向、逐包检查；做出永久决定后下沉为 WFP 过滤器，并在 WinDivert 侧放行该连接后续包。
- **旁路**：ETW DNS Client（C14）、ETW Kernel-Network 或 WinDivert 计数（C11/C12）。
- 若将来自写 WFP callout 驱动，则能完全复刻 Portmaster 的 ALE pend + 包层改写模型（需 EV 证书与微软签名）。

### 6.6 Trafend 抽象接口建议（平台无关）

把核心与平台之间的契约收敛为：

```
平台 → 核心:  FlowEvent{ id, 方向, 协议, 五元组, pid?, 进程路径?, 签名标识?, 是否可挂起, 首包/负载? }
              InfoEvent{ 五元组 → pid }              （用于 Windows/Linux 的 PID 补全）
              StatsEvent{ flowKey, rx, tx, 增量|绝对 }
              FlowClosed{ flowKey }
              DnsObservation{ 域名, pid, 结果IP[] }
核心 → 平台:  Verdict{ id, Allow|Block|Drop|RedirectDNS|RedirectProxy, 是否永久, 是否继续观察 }
              UpdateFlow{ flowKey, 新裁决 }   ResetAll()
平台能力声明: { 可挂起首包, 可逐包, 可改写, 可区分Block/Drop, 可回溯改判, 统计粒度 }
```

核心根据"平台能力声明"选择降级策略（例如 macOS 无 Block/Drop 区分、WFP 用户态方案无法挂起首包），而不是在核心里写平台分支。

---

## 7. 不确定 / 未覆盖之处

- 旧版 Windows 驱动（`interception/windowskext`，C 实现）源码不在仓库，仅看到 Go 适配层，未分析。
- Windows 用户态崩溃时的实际表现（是否所有新连接挂起）为根据代码路径的推断，需实测。
- Linux 下规则残留时 `--queue-bypass` + `mark 0 → DROP` 的组合效果为推断。
- "owner PID 出站连接清除写标志"的确切意图未深究。
- macOS `NEFilterReport` 字节统计、`pauseVerdict` 时限、扩展崩溃时的系统默认行为；WFP net event 是否含 PID；WinDivert SOCKET 层是否可阻止 —— 均标注"待验证"。
