# CXL Trace Simulator GUI 优化提升方案

**建议产品名** CXL Trace Studio · **适用页面** `cxl32-sim.html` · **版本** v1.0

面向协议学习、架构分析、RTL 调试和 VIP 验证。保留架构图、事务演示、故障注入与协议解读，优先降低跨窗口查找事务、关联数据和定位异常的成本。本文基于现有页面源码和交互逻辑，浏览器视觉验收及性能指标仍待实施后验证。

## 1. 业界工具与设计取舍

| 对标工具 | 借鉴能力 | 在本项目中的应用 |
|---|---|---|
| [Teledyne LeCroy Summit / CATC Trace](https://cdn.teledynelecroy.com/files/manuals/pciesummitm64_exerciser_analyzer_usermanual.pdf) | 分层分析、触发与搜索 | 在事务、消息、Flit 之间定位 |
| [Wireshark](https://www.wireshark.org/docs/wsug_html_chunked/ChUsePacketListPaneSection.html) | 报文列表、字段树、字节联动 | 选中事件，同步显示解码和原始数据 |
| [Perfetto UI](https://perfetto.dev/docs/visualization/perfetto-ui) | 浏览器时间轴缩放、平移与选择 | 通道分组、时间选区和快捷键 |
| GTKWave / Verdi | 波形分组、游标与标记 | 对照 RTL 周期、Tracker 和状态变化 |
| Chrome DevTools | 多面板调试 | 可调节工作区和常驻详情 |

## 2. 现状与改进方向

| 当前实现 | 使用障碍 | 改进方向 |
|---|---|---|
| 场景按钮与参数滑块平铺 | 场景增加后占用首屏 | 左侧分类树与配置抽屉 |
| 大幅架构图位于 Trace 上方 | 观察不同视图时反复滚动 | 架构图可停靠、折叠或放大 |
| 时间纵向、通道横向 | 长 Trace 与并发事务难追踪 | 保留现有图，增加横向 Timeline |
| openEvent() 直接调用 openTx() | 弹窗中断连续调试 | 单击选中并刷新 Inspector，双击展开事务 |
| 协议分类过滤和折叠 JSONL | 难按地址、ID、异常查找 | 表达式过滤、虚拟表格、原始行定位 |
| 自检消息集中在侧栏 | 需要手工寻找首个错误 | 时间标记、前置请求和错误事件联动 |
| 基础统计 | 难判断指定区间的瓶颈 | 选区统计与资源占用分析 |

## 3. 工作区布局

```mermaid
flowchart TB
    A["顶部 · 文件、场景、搜索、播放、导出"] --> B["Trace 工作区"]
    B --> C["左侧 · 场景树、通道、设备、收藏"]
    B --> D["中央 · Timeline、Sequence、Architecture"]
    B --> E["右侧 · Inspector、字段、状态、关联"]
    D --> F["底部 · 分析面板"]
    F --> G["事件列表"]
    F --> H["错误"]
    F --> I["Tracker"]
    F --> J["区间统计"]
```

| 区域 | 1920 × 1080 建议尺寸 | 操作 |
|---|---:|---|
| 顶部工具栏 | 48 px | 固定 |
| 场景及过滤栏 | 42 px | 固定 |
| 左侧导航 | 230 px | 折叠、拖动 |
| 中央工作区 | 自适应 | 缩放、平移、全屏 |
| 右侧 Inspector | 340 px | 折叠、拖动 |
| 底部事件区 | 260 px | 拖动、最大化 |
| 状态栏 | 24 px | 显示采集范围、命中数和检查状态 |

1440 × 900 屏幕默认收起场景树，优先显示时间轴与详情。首次进入使用 Learn，后续记忆上次工作模式。模式切换保留选中事件、过滤条件和时间范围。

| 模式 | 用户 | 默认展示 |
|---|---|---|
| Learn | 协议学习、培训 | 架构图、事务步骤、协议解释 |
| Debug | RTL、DV、VIP | 时间轴、事件表、详情与错误 |
| Performance | 架构与性能分析 | 带宽、延迟、Outstanding、资源占用 |

## 4. 核心交互

### 4.1 Timeline Viewer

按方向分组显示 D2H / H2D 的 Req、Rsp、Data，M2S 的 Req、RwD、BIRsp 及 S2M 的 NDR、DRS、BISnp。可选轨道包括 Host 的 HA、SF、Snoop、Tracker，设备的 DCOH、HDM Decoder、Media、Bias，以及链路层 Flit、Credit、Retry。只展示有数据来源的轨道。

事件块显示 Opcode、关联 ID、时间、Cacheline 地址、数据长度和错误标记。缩小时优先保留异常和选中事件，放大后显示关联线与字段。

| 操作 | 功能 |
|---|---|
| 滚轮 / Shift + 滚轮 | 缩放时间 / 水平平移 |
| 拖动空白处 / 拖动时间标尺 | 平移 / 选区统计 |
| 单击 / 双击事件 | 刷新详情 / 聚焦完整事务 |
| F / Esc | 聚焦所选事务 / 取消选择 |
| A、D / W、S | 平移 / 缩放 |
| Space / ↑、↓ | 播放暂停 / 上一事件、下一事件 |

为 A/B 游标显示 ΔT = Tᵦ − Tₐ，支持 MemRd → MemData、RdOwn → GO、BISnp → BIRsp 等延迟测量。明确时间单位、时钟域和观测点。

### 4.2 Transaction Follow

单击 RdOwn 后，高亮 requester 请求及其关联的 peer snoop。下图采用 GO 先到的示例顺序。

```mermaid
sequenceDiagram
    participant A as Device A
    participant H as Host HA
    participant B as Device B
    A->>H: RdOwn · CQID=0x2A
    H->>B: SnpInv · UQID=0x11
    B-->>H: RspIFwdM · UQID=0x11
    B-->>H: Data · UQID=0x11
    H-->>A: GO-E · CQID=0x2A
    H-->>A: Data · CQID=0x2A
```

详情示例为 TXN-0042、Device A → Host HA、地址 0x3F2A1C40、CQID 0x2A、关联 UQID 0x11、GO 已到、Data 64/64 B、最终状态 E。关联依据包括端点、ID 作用域和事务代次。父子关系缺少证据时标注推断或未知。

右键菜单提供跟踪事务、Cacheline、CQID、UQID、BI、父子事务、隐藏无关事件及事务对比。

### 4.3 Protocol Inspector

| Tab | 内容 |
|---|---|
| Overview | 发起方、接收方、时间、完成条件 |
| Fields | 位宽、编码、解码及协议含义 |
| Raw Data | Hex、Binary、Flit 与字段高亮 |
| State | Tracker 和 Cacheline 状态变化 |
| Spec | 规范章节、表号及适用约束 |

以 M2S.Req MemRd 为例，字段树显示 Valid 1 bit、MemOpcode 4 bit（0001b）、SnpType 3 bit、MetaField 和 MetaValue 各 2 bit、Tag 16 bit、Address[51:6] 46 bit。适用时显示 LD-ID 4 bit。字段值标明线上采集、模型生成、上下文推导或未采集。

复用 fields.csv、opcodes.csv 和 slot_bits.csv。选择字段后高亮对应字节和位段，反向选择原始数据时同步定位字段树。

### 4.4 Flit Bit Viewer

按 68B、256B Standard、Latency-Optimized 及 HBR/PBR 适用组合选择布局。区分 H/G/HS 槽、Header、Data、Trailer、CRC 和 FEC。TX/RX 对比前确认采样层级、方向、位序和相同 Flit 的关联依据。

| Field | TX | RX | XOR | 结果 |
|---|---|---|---|---|
| Slot0 Format | 100 | 110 | 010 | 中间位不同 |
| Slot1 Format | 001 | 001 | 000 | 一致 |
| Slot2 Format | 011 | 011 | 000 | 一致 |
| Slot3 Format | 000 | 000 | 000 | 一致 |

点击差异后定位 Byte/Bit、Slot、字段、TX/RX 原文、规范图号及关联事务。对图 4-51、4-60、4-61 的五处待核标注保留原始标签与推测标签。

### 4.5 Trace Filter

提供可视化条件选择和下列表达式。每行是一条独立查询。

```text
ch == "M2S.Req"
op == "MemRd" && tag == 0x1F
cqid == 0x2A || uqid == 0x11
addr == 0x3F2A1C40
protocol == "CXL.mem" && latency > 100ns
status == "ERROR"
state == "PENDING" && age > 200ns
```

快捷过滤包括 All、Cache、Mem、BI、Internal、Error、Pending、Data。支持仅显示命中项、淡化无关事件、保留完整事务、保存过滤条件和导出结果。零命中显示空状态与清除入口，区分原始事件字段与事务派生指标。

### 4.6 Error Analyzer

| 等级 | 时间 | 规则 | 事件 | 诊断示例 |
|---|---:|---|---|---|
| Error | 32 ns | CQ-001 | E12 | CQID 提前复用 |
| Error | 48 ns | BI-003 | E18 | BITag 不匹配 |
| Warning | 65 ns | PERF-002 | E22 | 超过配置的延迟阈值 |
| Unknown | 89 ns | DATA-004 | E30 | 数据版本证据不足 |

点击 CQ-001 时，定位首次可判定的 E12 与原请求 E05。显示 CQID 0x2A 已收到 GO、仍缺数据，预期继续等待，实际接受了新请求。展示当时的活动表、检查规则和规范出处。区分协议错误、性能阈值和证据不足。

## 5. 工程专用视图

### 5.1 Outstanding Tracker

以时间游标为快照边界，追踪 Allocate、Update、Retire，以及占用峰值和 ID 复用。

| 类型 | ID | 地址 | 响应 | 数据 | 已等待 | 状态 |
|---|---|---|---|---|---:|---|
| RdOwn | CQ:2A | X | GO-E | 0/64 | 28 ns | WAIT_DATA |
| MemRd | Tag:31 | Y | — | 0/64 | 46 ns | WAIT_DRS |
| BISnpInv | BI:51 | Z | — | — | 32 ns | WAIT_BIRSP |
| SnpInv | UQ:11 | X | FwdM | 0/64 | 12 ns | WAIT_DATA |

### 5.2 Cacheline State

按地址展示状态、最新数据位置和证据来源。下表假设期间无其他写入，最后一行假设已观察到介质更新。

| 时间 | Host | Device A | Device B | Media | 最新数据 |
|---|---|---|---|---|---|
| 0 ns | I | I | M | V0 | Device B |
| 10 ns | Pending | Pending | M | V0 | Device B |
| 30 ns | Pending | Pending | I | V0 | 在途 V1 |
| 50 ns | 已解决 | E | I | V1 | Device A / Media |

### 5.3 Performance Dashboard

统计随时间选区更新。显示延迟均值、P50/P95/P99、最大值，读写带宽、Outstanding 均值与峰值、Flit 打包效率、Credit 停顿、Snoop 率、Dirty Hit、BI Conflict、Cache 命中与驱逐、Retry、Poison 和协议错误。各指标标明样本数、统计范围和采集限制。

## 6. 视觉规范

| 元素 | 色值 | 用途 |
|---|---|---|
| Background | #0B1018 | 工作区 |
| Panel | #121A26 | 面板 |
| CXL.cache | #F2A65A | Cache 通道 |
| CXL.mem | #36C7B6 | Mem 通道 |
| CXL.io | #A78BFA | IO 通道 |
| BI | #F472B6 | 反向探测 |
| Internal | #94A3B8 | 内部事件 |
| Selection | #60A5FA | 当前选中 |
| Error | #F87171 | 错误 |
| Warning | #FBBF24 | 警告 |

中文用 PingFang SC，英文用 Inter，协议字段用 JetBrains Mono，十六进制数据用 SF Mono。提供系统字体回退。用文字、图标和颜色共同表达错误。

## 7. 前端架构

```mermaid
flowchart TB
    A["生成器 / JSONL / RTL / VIP"] --> B["Trace Adapter"]
    B --> C["统一事件库"]
    C --> D["事务关联"]
    C --> E["协议检查"]
    C --> F["性能统计"]
    D --> G["选中事件、过滤和时间窗口"]
    E --> G
    F --> G
    G --> H["Timeline"]
    G --> I["Inspector"]
    G --> J["Architecture"]
    G --> K["事件表"]
    G --> L["诊断"]
```

架构图和时序图采用 SVG。Timeline 使用 Canvas 2D 按可见区绘制，事件表使用虚拟滚动，Web Worker 承担大文件解析。协议解码、检查和过滤采用独立模块，IndexedDB 保存布局和收藏。保留离线 HTML 及 GitHub Pages 发布方式。

## 8. 分阶段实施与验收

| 编号 | 优先级 | 修改项 | 验收条件 |
|---|---|---|---|
| GUI-001 | P0 | 多面板工作区 | 可拖动、折叠，刷新后恢复布局 |
| GUI-002 | P0 | 场景分类树 | 搜索并直达现有 15 条流程 |
| GUI-003 | P0 | 横向 Timeline | 缩放、平移和定位后保持事件身份 |
| GUI-004 | P0 | 常驻 Inspector | 单击事件更新详情，连续选择无需关弹窗 |
| GUI-005 | P0 | Event Table | 表格、时间轴、拓扑双向联动 |
| GUI-006 | P0 | Transaction Follow | 正确追踪 RdOwn、BI、Fwd，已复用 ID 不串单 |
| GUI-007 | P0 | Filter | 支持地址、ID、Opcode 组合及空结果 |
| GUI-008 | P0 | Error Analyzer | 一次点击定位原请求和违规事件 |
| GUI-009 | P1 | Flit Viewer | 按方向、格式展示位图及待核标记 |
| GUI-010 | P1 | TX/RX Compare | 100 与 110 的 XOR 为 010，定位实际差异位 |
| GUI-011 | P1 | Tracker Viewer | 游标前后移动可还原活动表 |
| GUI-012 | P1 | Cacheline Viewer | 按地址追踪状态及数据版本来源 |
| GUI-013 | P1 | 双时间游标 | 时间差与已知事件时间戳一致 |
| GUI-014 | P1 | JSONL Import | 可导入外部 Trace，错误行给出位置和原因 |
| GUI-015 | P1 | 规范联动 | 字段跳转至对应规范表或图号 |
| GUI-016 | P2 | Performance Dashboard | 选区变化时同步刷新统计及样本数 |
| GUI-017 | P2 | 大规模 Trace | 以 10 万事件测量导入、滚动、过滤和内存占用 |
| GUI-018 | P2 | Trace Compare | 支持两次仿真的事件和延迟差异定位 |
| GUI-019 | P2 | Bookmark | 恢复事件、时间区间和过滤条件 |
| GUI-020 | P2 | Report Export | 可导出 Markdown、CSV、SVG 并重新打开 |

## 9. 首轮联调场景

优先串联 Timeline、Inspector、Transaction Follow 和 Error Analyzer。使用 RdOwn 加 peer dirty snoop 的基准流，依次验证 GO 先到、Data 先到、缺 requester 数据、缺 peer 数据、活动 CQID 重用。核对选中事件、时间窗口、关联 ID、状态快照和诊断结果是否一致。保留一条合法复用对照，防止同值 ID 造成错误高亮。
