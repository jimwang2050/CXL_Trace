# CXL Trace

CXL 3.2 的**模型解剖 + 事务流图谱 + 浏览器内可视化仿真器**。主体是两个自包含的 HTML 页面（无构建、无外部依赖、无网络请求），外加一个命令行生成/校验器、一组按规范抽取的核对表，以及一个回归测试。

| 页面 | 内容 |
|---|---|
| `cxl32-trace-atlas.html` | 13 章图谱：概念基座 / 分层模型 / 一致性 / 拓扑 / CXL.cache 流 / CXL.mem 流 / 字段解码 / 建模方法 / 消息格式 / 链路打包 / CXL.io / 速查，共 38 幅图 |
| `cxl32-sim.html` | **CXL Trace · Sim**：15 条事务流、可标定延迟、状态机自检、错误注入、按通道过滤、事务解读 |
| `cxl_trace_gen.py` | 同一套模型的命令行版：生成 JSONL trace 并独立校验 |

在线访问（GitHub Pages）：

- 首页：<https://jimwang2050.github.io/CXL_Trace/>
- 图谱：<https://jimwang2050.github.io/CXL_Trace/cxl32-trace-atlas.html>
- 仿真：<https://jimwang2050.github.io/CXL_Trace/cxl32-sim.html>

本地使用：直接双击 HTML 即可，不需要服务器（页面之间用相对路径互相跳转，保持两个文件同目录）。

---

## CXL Trace · Sim 使用方法

### 1. 页面分区

```
┌ 顶部：面板开关 · 15 个流程按钮 · 错误注入 · 重新生成 ──────┐
│ 左侧场景树（可搜索 / 可收起 / 可拖动改宽）                 │
├ 时间调整（默认隐藏，点顶部按钮展开）：ser / prop / dev_q / media / snoop / bi / host_q ┤
├ 场景说明：场景 · 流程步骤 · 典型载体 / 应用解读 · 初始状态 ─┤
├ 设备类型条：Type 1 / Type 2 / Type 3（按类型淡化构件）───┤
├ 系统架构视图：HOST（一致性总线 / RC / HA / 内存）⇄ 设备 ─┤
├ 播放条：按通道过滤 · ◀ 播放 ▶ · 当前步 · 当前事件 ───────┤
├ 时间图 ──────────────────────────────────────────────┤
├ 事件表：可滚动 · 支持 ch= / op= / addr= / tag= 过滤 ──────┤
└ 原始日志（JSONL，默认折叠）──────────────────────────────┘
  右侧 Inspector（常驻）：字段 · 关联事务 · 自检与统计
```

### 2. 常用操作

1. **选流程**：点顶部流程按钮，或在左侧场景树按分类/搜索选中；两处高亮同步，时间图、事件表、自检、日志同时重算。顶栏 15 个按钮按 6 类虚线分组（组名居中压在虚线上）：基础 · HDM-H 内存扩展 / 设备一致性 · HDM-D / HDM-DB / Bias · 偏向翻转 / CXL.cache 流 / 异常与并发 / 设备内部。
2. **标定延迟**：参数滑块默认隐藏，点顶部控制条的「▸ 时间调整」展开 / 收起；默认值 `ser 2 / prop 8 / dev_q 10 / media 55 / snoop 25 / bi 30 / host_q 6`（ns），拖任一滑块立即重算时间戳（`t` 是**发送点**，接收与处理另计）。
3. **播放 / 单步**：`▶ 播放` 按事件顺序高亮经过的构件；`◀ / ▶` 单步；也可用 `↑↓ / ←→` 步进、`空格` 播放暂停。
4. **只看某一类通道**：`全部 / .cache / .mem / 设备内部` 四个过滤钮，单步与播放都只在剩下的通道里走。
5. **选中事件**：单击事件块或事件表一行 → 右侧 Inspector 显示该事件的通道、方向、地址、Tag/CQID/UQID/BI、状态与说明，并列出**同事务的关联事件**（可继续点）；时间图同步用虚线框标出关联块。
6. **事务解读**：双击事件块，或点 Inspector 里的「事务解读 ↗」→ 弹出该事务的「时序形状 + 逐行字段表 + 一句话结论」；点通道名 → 弹出该通道的发起侧、方向与语义。
7. **事件表过滤**：输入框支持 `ch=M2S.Req`、`op=MemRd`、`addr=0x80000000`、`tag=0x1f` 这类条件（空格分隔表示同时满足），也可直接输入关键字；未命中的行与时间图块同时淡出，右上角显示 `命中 / 总数`。
8. **错误导航**：自检里的违规项变成可点击链接，点一次跳到首个可判定事件，违规事件块在时间图上描红。
9. **看原始日志**：展开底部的「原始日志 · JSONL」，每行一个事件，与 `cat *.jsonl` 的输出逐字一致，可直接复制去跑校验器；Inspector 也可一键复制当前事件行。
10. **调整工作区**：拖动两侧分隔条改宽，`☰ 场景` / `ⓘ 详情` 收起或展开面板，宽度与开合状态会被记住（`localStorage`）。

### 3. 底部工作台（七个标签）

| 标签 | 用途 |
|---|---|
| 事件表 | 全部事件 + 表达式过滤；与时间图、Inspector 三向联动 |
| Tracker | 选中时刻的在途事务快照：mem / cache / snoop / BI 四类表项的 ID、地址、已收响应与数据、已等待、状态 |
| 性能 | 事件数、端到端、事务样本、平均 / P50 / P95 / 最大延迟、Outstanding 峰值；设了 A/B 游标则只统计窗口内 |
| Flit 位图 | 按 68B / 256B HBR / 256B PBR 三种布局画消息头字段位条（位宽与偏移来自 `fields.csv`），点字段看位域、起始字节与规范表号 / 页码 |
| Cacheline | 同一地址的事件序列，点行可选中；只列证据事件，不臆造 MESI 状态 |
| 对比 / 导入 | 当前参数 vs 默认参数的逐事件 `Δ`；粘贴 JSONL 导入外部 trace 并按同一套规则校验 |
| 导出 | 事件表 CSV、报告 Markdown、时间图 SVG；书签保存场景 / 注入 / 过滤 / 选中 / A/B |

双时间游标：`设 A` / `设 B` 把当前选中事件记为游标，时间图叠加两条虚线并显示 `ΔT`，性能面板同步只在窗口内统计。

### 4. 参数含义

| 参数 | 含义 | 调大后的效果 |
|---|---|---|
| `ser` | 串行化 / 主机侧排队 | 请求进入链路的时刻整体后移 |
| `prop` | 链路传播（可当多跳交换机用） | 所有往返时间同比变长，`+94 ns` 这类间隔变大 |
| `dev_q` | 设备侧排队 | 设备收到请求到开始处理之间的空档变大 |
| `media` | 设备内存访问（DDR / HBM） | 读数据返回前的最大一段延迟变长 |
| `snoop` | 主机 snoop / SF 查找 | CXL.cache 的 GO 与 BISnp 的响应变慢 |
| `bi` | BI 计数与 BIRsp 往返 | HDM-DB 的 BISnp → BIRsp 闭环变长 |
| `host_q` | 主机侧完成队列 | 完成消息回给请求方的尾部延迟变大 |

### 5. 设备类型切换

Type 1 / 2 / 3 三档会按设备实际实现的协议**淡化不存在的构件**（Type 1 没有设备内存与 `.mem` 通道，Type 3 没有 `.cache` 与设备侧缓存），并与通道过滤叠加生效。类型说明的出处见图谱 §2.0 的三张架构图（对照规范 Figure 2-2 / 2-3 / 2-6）。

### 6. 错误注入

下拉里只列**当前场景适用**的注入；没有结构的注入会明确标「未生效」。生效时给出命中规则、被改的事件编号与实际违规文本，用来验证校验器真的能抓到：

| 注入 | 命中规则 | 说明 |
|---|---|---|
| `tag` | 规则 3 | `MemRdFwd` 的 Tag 必须等于在途 CQID |
| `bisnp` | 规则 1 | 同一地址不得同时用 `MemRdFwd` 与 BISnp |
| `flit` | 规则 4 | 68B Flit 不支持 BISnp |
| `orphan` | 规则 5 | 删掉 BISnp，留下孤立的 BIRsp |
| `dup` | 规则 7 | 同一事务重复完成 |
| `idreuse` | 规则 6 | 复用在途 CQID |

### 7. 结果怎么读

- **PASS**：17 条规则全过，且 mem / cache / snoop / BI 四类在途事务全部闭合；括号里给出各类型事务数量。
- **FAIL**：逐条列出违规的规则号、涉及的事件编号与原因。
- **不可判定**：事件缺 `Tag / CQID / BI-ID` 时无法闭环，会单独标注，而不是默认通过。

### 8. URL 直达

页面支持用 hash 定位到具体场景，便于分享与写进文档：

```
cxl32-sim.html#flow=hdm_h_read
cxl32-sim.html#flow=hdm_db_read&inject=tag
cxl32-sim.html#flow=sf_victim&filter=mem
```

`flow` 取值为：`hdm_h_read` `hdm_h_write` `hdm_db_read` `hdm_db_dirty` `hdm_d_read` `sf_victim` `bias_flip` `bias_device_hit` `bias_flip_back` `cache_rd_own` `cache_data_first` `cache_evict_clean` `write_pull` `concurrent_id` `mem_spec_rd`；`inject` 为 `none|tag|bisnp|flit|orphan|dup|idreuse`；`filter` 为 `all|cache|mem|io|int`。

---

## 命令行工具

```bash
python3 cxl_trace_gen.py list                        # 15 条内置流程
python3 cxl_trace_gen.py gen hdm_h_read --out a.jsonl # 生成一条 trace
python3 cxl_trace_gen.py check a.jsonl                # 独立校验（PASS / FAIL）

# 窗口 / 作用域：截断采集或显式声明 HDM 等级
python3 cxl_trace_gen.py check a.jsonl --partial
python3 cxl_trace_gen.py check a.jsonl --hdm DB

# 错误注入：校验器必须抓到
python3 cxl_trace_gen.py gen hdm_d_read --inject tag --out bad.jsonl
python3 cxl_trace_gen.py check bad.jsonl              # FAIL [规则3] ...
```

`gen` 与 `check` 不共享判断逻辑：生成器只产生合法骨架，校验器独立复核规则 1–7、9–17，因此两端标准场景的结论可以互相印证。

回归测试（需要 Node.js，用来跑浏览器模型）：

```bash
python3 -B test_atlas.py     # CLI + 内嵌 checker + 15 条浏览器流程 + 版本/注入/图谱标记
```

---

## 目录结构

```
.
├── cxl32-trace-atlas.html      # 图谱（13 章 / 38 幅图，§9 字段表与 §10 槽图对照规范表号）
├── cxl32-sim.html              # CXL Trace · Sim（15 条流程 / 17 条规则）
├── cxl_trace_gen.py            # 命令行生成 + 校验
├── test_atlas.py               # 回归测试（CLI / 内嵌 checker / 浏览器模型）
├── opcodes.csv                 # 85 个操作码（含规范表号、页码）
├── fields.csv                  # 111 行消息头字段（68B / 256B / PBR 位宽 + 位域 / 字节偏移）
├── encoding_space.csv          # 10 类通道的 168 个码点枚举
├── slot_bits.csv               # 57 张槽图的字节 × 位坐标
├── exceptions.csv              # 5 处原图标注与格宽冲突的记录
├── CXL32_Encoding_Audit.md     # 编码 / 字段 / 槽位核对说明与已知限制
└── README.md
```

**内容来源**：正文与图形按 CXL 3.2 规范（Rev 3.2 / Ver 1.0，2024-10-02）逐节核对；
§9 字段位宽、§10 槽图与 §12.1 操作码由该版 PDF 抽取后人工复核，冲突处记在 `exceptions.csv`，
未核项在 `CXL32_Encoding_Audit.md` 里明确标注，不作为解码依据。


---

## 说明

- 参考基线：CXL 3.2（Rev 3.2 / Ver 1.0，2024-10-02）。术语尽量贴规范原文，翻译有歧义处保留英文（如 `Bias`、`Evict`、`flit`）。
- 时间为**示意参数**（ns），用于讲清先后与量级，不代表任何具体硅实现的实测值。
- 这是教学 / 建模用的图解与仿真工具，**不是**官方规范，也不能替代规范文本。
