# AegisAgent: 基于 eBPF 的多智能体运行时监测与异常归因系统

## 项目简介

`AegisAgent` 是一套面向多智能体（AI Agent）场景的非侵入式运行时安全监测系统。项目通过 eBPF 在内核态实时采集关键系统行为，并在用户态完成异常检测、告警归因与结构化审计输出，形成可复现、可演示、可交付的完整闭环。

该项目适用于：

- eBPF 可观测性平台
- 云原生运行时安全
- 系统故障定位与归因分析

---

## 核心能力

### 1) 多层级数据捕获（基础 + 进阶）

- 基础 syscall 采集：`fork` / `execve` / `openat` / `unlinkat` / `connect`
- 网络连接提取：IP、端口、协议族
- 进阶语义采集：OpenSSL uprobes (`SSL_write` / `SSL_read` / `_ex`) 捕获 HTTPS 明文片段
- 跨层关联字段：`pid/tid/ppid`、`cgroup_id`、`pid_ns/mnt_ns`、`process_key`、`socket_fd`、`time_bucket`

### 2) 异常监测与检测增强

- 规则检测：异常 Shell 执行、敏感文件访问、越界删除、高频 API + 重复 I/O、重复文件循环
- 基线画像：per-agent 统计基线（mean/std/p50/p95）
- 分布建模：Top-K 路径/IP 与新颖度评分
- 自适应调参：RL + 遗忘机制（轻量 contextual bandit）

### 3) 告警输出与归因定位

- 结构化告警（JSONL）包含：时间戳、PID/TID、对象、规则、触发事件、证据链
- 因果链生成：发起者（initiator）/放大者（amplifier）/受害者（victim）
- 可审计产物：`events.jsonl`、`alerts.jsonl`、`causal_chains.jsonl`

---

## 目录结构

```text
tools/agent_ebpf_monitor/
├─ ebpf_program.c            # eBPF 程序（tracepoint + uprobes）
├─ monitor.py                # 主监控程序（采集/检测/归因）
├─ baseline_profile.py       # per-agent 基线画像
├─ adaptive_policy.py        # RL + 遗忘调参策略
├─ causal_chain.py           # 因果链生成器
├─ summarize_demo.py         # 演示结果汇总器
├─ run_demo.sh               # 一键演示脚本
├─ simulate_agents.py        # 基础并发行为模拟
├─ simulate_anomalies.py     # 异常行为模拟
├─ simulate_ssl_traffic.py   # SSL 明文触发模拟
├─ profiles.json             # demo/production 参数模板
└─ samples/                  # 固定样例数据
```

---

## 环境依赖

- Linux（建议 Ubuntu）
- Python 3.8+
- BCC：`python3-bpfcc` / `bpfcc-tools`
- root 权限

示例安装：

```bash
sudo apt update
sudo apt install -y python3 python3-pip jq bpfcc-tools python3-bpfcc linux-headers-$(uname -r)
```

---

## 快速开始

### 方式一：一键演示（推荐）

```bash
cd tools/agent_ebpf_monitor
sudo bash run_demo.sh demo
```

脚本将自动完成：

1. 启动监控
2. 触发基础行为 + 异常行为 + SSL 流量
3. 停止并落盘
4. 自动输出“3基础 + 2进阶”汇总结果

### 方式二：手动运行

监控端：

```bash
sudo python3 monitor.py --json --detect-anomaly --baseline-enable --enable-ssl-uprobes
```

触发端：

```bash
python3 simulate_agents.py
python3 simulate_anomalies.py
python3 simulate_ssl_traffic.py --count 3
```

---

## 关键输出字段说明

### 事件（event）

- `ts`：时间戳
- `event`：事件类型（如 `connect` / `ssl_write`）
- `pid/tid/ppid/comm`：进程上下文
- `object`：操作对象
- `endpoint`：网络目标（IP/端口）
- `app_data`：应用层明文片段（进阶）
- `cgroup_id`、`namespace`、`correlation`：跨层归因字段（进阶）

### 告警（alert）

- `rule` / `severity` / `detail`
- `trigger_event`
- `attribution.recent_stats`
- `attribution.evidence`
- `baseline`（进阶画像）

---

## 因果链生成（进阶）

从事件与告警构建 `initiator/amplifier/victim` 三角色链路：

```bash
python3 causal_chain.py \
  --events ./out/<run>/events.jsonl \
  --alerts ./out/<run>/alerts.jsonl \
  --out ./out/<run>/causal_chains.jsonl \
  --window-seconds 20 \
  --print
```

---

## 参数建议

### demo（快速触发）

- `connect_threshold=5`
- `loop_threshold=6`
- `window_seconds=20`
- `alert_cooldown_seconds=5`

### production（低误报）

- `connect_threshold=30`
- `loop_threshold=40`
- `window_seconds=10`
- `alert_cooldown_seconds=15`

详见：`profiles.json`

---

## 常见问题

### 1) 监控启动后“没反应”

监控是事件驱动，需另一个终端主动触发行为（`simulate_*.py`）。

### 2) 出现 `Possibly lost N samples`

高频场景下 perf buffer 背压导致，通常不影响演示结论。可通过降低触发并发、缩短输出链路、提升消费能力缓解。

### 3) SSL 事件未出现

请确认：

- 启用了 `--enable-ssl-uprobes`
- 实际有 HTTPS 流量（`simulate_ssl_traffic.py`）
- libssl 符号可挂载（必要时通过 `--ssl-lib` 指定）

---

## 项目亮点

- 以 eBPF 为核心，完成从内核采集到用户态归因的工程闭环
- 在 HTTPS 场景实现 OpenSSL 明文片段观测，补齐应用层语义
- 引入 per-agent 基线画像 + RL 遗忘调参，增强动态场景检测稳定性
- 具备一键演示、结构化审计、因果链分析能力，适配可观测性与运行时安全方向
# Agent eBPF Monitor (基础版)

这是一个基于 eBPF 的非侵入式监测最小实现，面向多智能体并发场景，覆盖：

- 进程行为：`fork`、`execve`
- 文件行为：`openat`、`unlinkat`
- 网络行为：`connect`（提取 IP/端口）
- 用户态异常监测与实时告警（可选开启）
- 进阶：OpenSSL uprobes 明文片段捕获（可选开启）

## 实现说明

- 内核态：`ebpf_program.c`
  - 使用 tracepoints 挂载到 `syscalls` 与 `sched` 关键观测点
  - 通过 perf buffer 将事件上送用户态
- 用户态：`monitor.py`
  - 解析事件并实时打印
  - 支持按进程名包含关系过滤（`--comm-contains`）
  - 支持 JSON 输出（`--json`）
  - 支持异常检测（`--detect-anomaly`）
  - 支持 OpenSSL `SSL_write`/`SSL_read` uprobes（`--enable-ssl-uprobes`）

## 依赖

- Linux 内核支持 eBPF
- Python 3.8+
- BCC (`python3-bcc` / `bpfcc-tools`，按发行版安装)
- root 权限运行

> 注意：你当前是 Windows 主机目录，需在 Linux 环境（原生或容器/VM）运行该工具。

## 一页流程（3环节 + 进阶验证）

以下流程可直接用于答辩演示。

### 环节1：多层级基础采集

终端A：

```bash
cd tools/agent_ebpf_monitor
sudo python3 monitor.py --json --workspace-root "$(pwd)"
```

终端B：

```bash
python3 simulate_agents.py
```

验收点：可看到 `fork/execve/openat/unlinkat/connect`，并且 `connect` 包含 `endpoint.ip/port`。

### 环节2：异常监测

终端A（只看告警）：

```bash
sudo python3 monitor.py --json --detect-anomaly --only-alert \
  --workspace-root "$(pwd)" \
  --exclude-comm systemd-oomd,irqbalance,gnome-terminal-
```

终端B：

```bash
python3 simulate_anomalies.py
```

验收点：可看到 `unexpected_shell_exec`、`sensitive_file_access`、`api_io_loop_waste`、`repetitive_file_loop` 中的多类告警。

### 环节3：告警归因定位

```bash
sudo python3 monitor.py --json --detect-anomaly \
  --workspace-root "$(pwd)" \
  --events-file ./out/events.jsonl \
  --alerts-file ./out/alerts.jsonl
```

验收点：`alerts.jsonl` 每条告警包含 `ts/pid/tid/ppid/object/rule` 以及 `trigger_event + attribution.evidence`。

### 进阶验证（SSL 明文 + 跨层字段）

终端A：

```bash
sudo python3 monitor.py --json --enable-ssl-uprobes --comm-contains python \
| jq -Rrc 'fromjson? | select(.event=="ssl_write" or .event=="ssl_read" or .app_data!=null)'
```

终端B：

```bash
python3 simulate_ssl_traffic.py --host example.com --count 3
```

验收点：出现 `ssl_write/ssl_read`，并有 `app_data`、`cgroup_id`、`namespace`、`correlation` 字段。

## 快速运行（原始方式）

```bash
cd tools/agent_ebpf_monitor
sudo python3 monitor.py --json
```

另开一个终端触发并发行为：

```bash
cd tools/agent_ebpf_monitor
python3 simulate_agents.py
```

触发异常样例（用于验证告警规则）：

```bash
python3 simulate_anomalies.py
```

你会看到类似事件（示例）：

```json
{"ts":"2026-03-24T07:11:12.123456+00:00","event":"connect","pid":1234,"tid":1234,"ppid":1,"comm":"python3","object":"","endpoint":{"family":"ipv4","ip":"1.1.1.1","port":443}}
{"ts":"2026-03-24T07:11:12.124000+00:00","event":"openat","pid":1234,"tid":1234,"ppid":0,"comm":"python3","object":"/tmp/agent-0-xxxx.txt"}
```

## 关键设计点

- 非侵入式：不改动被观测智能体代码
- 并发友好：所有事件携带 `pid/tid/comm/ts`，可在用户态进行多智能体归因
- 可扩展：后续可增加 `uprobes`（如 OpenSSL 的 `SSL_read/SSL_write`）实现 HTTPS 明文层观测

## 异常监测（用户态）

开启方式：

```bash
sudo python3 monitor.py --json --detect-anomaly --workspace-root /your/workspace \
  --events-file ./out/events.jsonl --alerts-file ./out/alerts.jsonl
```

当前内置规则（基础版）：

- `unexpected_shell_exec`：非预期进程执行 Shell 解释器（`/bin/sh`、`/bin/bash` 等）
- `sensitive_file_access`：访问敏感文件（如 `/etc/shadow`、`/etc/sudoers`）
- `out_of_workspace_delete`：删除工作区外文件（需设置 `--workspace-root`）
- `api_io_loop_waste`：短时间高频 `connect` 且伴随重复文件 I/O
- `repetitive_file_loop`：短时间重复操作同一路径文件

告警会和原始事件一起输出，并可分别落盘到 JSONL：

- 原始事件：`--events-file`
- 告警事件：`--alerts-file`

告警字段（满足基础要求）包含：

- 时间戳：`ts`
- 进程上下文：`pid` / `tid` / `ppid` / `comm`
- 操作对象：`object`
- 规则信息：`rule` / `severity` / `detail`
- 归因信息：`trigger_event` + `attribution.recent_stats` + `attribution.evidence`

示例（精简）：

```json
{
  "type": "alert",
  "alert_id": "A000023",
  "ts": "2026-03-24T08:10:01.312000+00:00",
  "rule": "api_io_loop_waste",
  "severity": "medium",
  "pid": 18231,
  "tid": 18231,
  "ppid": 18190,
  "comm": "python3",
  "object": "/tmp/loop-abc.tmp",
  "trigger_event": "connect",
  "attribution": {
    "recent_stats": {
      "window_seconds": 10,
      "connect_count": 35,
      "open_count": 22,
      "unlink_count": 18
    },
    "evidence": [
      {"ts": "...", "event": "connect", "pid": 18231, "tid": 18231, "object": "", "endpoint": {"ip": "1.1.1.1", "port": 443, "family": "ipv4"}}
    ]
  }
}
```

如果看到大量系统进程噪声（如 `systemd-oomd`），可以加进程名过滤：

```bash
sudo python3 monitor.py --json --detect-anomaly --comm-contains python
```

也可以直接排除噪声进程：

```bash
sudo python3 monitor.py --json --detect-anomaly \
  --exclude-comm systemd-oomd,irqbalance,gnome-terminal-
```

只看告警（不打印普通事件）：

```bash
sudo python3 monitor.py --json --detect-anomaly --only-alert
```

## 进阶：多层级数据捕获

开启 OpenSSL 明文片段捕获（Prompt/Response 候选）：

```bash
sudo python3 monitor.py --json --detect-anomaly \
  --enable-ssl-uprobes \
  --workspace-root /your/workspace
```

可手工指定 `libssl` 路径（不同发行版路径不同）：

```bash
sudo python3 monitor.py --json --enable-ssl-uprobes \
  --ssl-lib /usr/lib/x86_64-linux-gnu/libssl.so.3
```

开启后会新增两类事件：

- `ssl_write`：发送给大模型前的明文片段（`app_data.role=prompt_candidate`）
- `ssl_read`：从大模型返回的明文片段（`app_data.role=response_candidate`）

并在每条事件中包含跨层关联字段：

- `fd`：套接字描述符（connect 时可直接关联）
- `correlation.process_key`：`pid:tid`
- `correlation.socket_fd`：socket 关联键
- `correlation.time_bucket_s`：时间窗关联键
- `cgroup_id`：容器/租户归属关键字段
- `namespace.pid_ns` / `namespace.mnt_ns`：命名空间可见性字段

可用以下脚本稳定触发 `SSL_write`/`SSL_read`：

```bash
python3 simulate_ssl_traffic.py --host example.com --count 3
```

仅查看 SSL 相关事件示例：

```bash
sudo python3 monitor.py --json --enable-ssl-uprobes 2>/dev/null \
| jq -Rrc 'fromjson? | select(.event=="ssl_write" or .event=="ssl_read")'
```

## 参数固化（演示 vs 生产）

配置文件：`profiles.json`

- `demo`：低阈值，方便短时间触发演示
  - `connect_threshold=5`
  - `loop_threshold=6`
  - `window_seconds=20`
  - `alert_cooldown_seconds=5`
- `production`：更保守，降低误报
  - `connect_threshold=30`
  - `loop_threshold=40`
  - `window_seconds=10`
  - `alert_cooldown_seconds=15`

## 进阶：强化学习 + 遗忘学习（可选）

本项目提供轻量自适应策略：在不替换原有规则引擎的前提下，在线微调阈值。

- 强化学习：Contextual Bandit 选择阈值调整动作
- 遗忘学习：参数和计数按 `forgetting` 衰减，自动降低过时行为影响

启动方式：

```bash
sudo python3 monitor.py --json --detect-anomaly \
  --adaptive-enable \
  --adaptive-state-file ./out/adaptive_state.json \
  --adaptive-interval-seconds 60
```

调参项：

- `--adaptive-learning-rate`：学习步长
- `--adaptive-forgetting`：遗忘系数（建议 0.98~0.999）
- `--adaptive-exploration`：探索率
- `--adaptive-ucb-alpha`：不确定性奖励

输出说明：

- 会额外输出 `type=policy_update` 记录，包含
  - `reward`
  - `thresholds_before/after`
  - `action(connect_delta, loop_delta)`

## 进阶：Per-Agent 基线学习（可选）

该模式实现以下三项能力：

1. Per-agent 独立画像（`agent_key = cgroup + pid_ns + comm`）
2. 均值/方差/分位数基线（`mean/std/p50/p95`）
3. 目标分布基线（路径/IP 的 Top-K + 新颖度评分）

开启方式：

```bash
sudo python3 monitor.py --json --detect-anomaly \
  --baseline-enable \
  --baseline-state-file ./out/baseline_state.json \
  --baseline-interval-seconds 60
```

关键参数：

- `--baseline-alpha`：EW 更新强度
- `--baseline-hist-size`：分位数历史窗口
- `--baseline-topk`：每个 agent 的路径/IP Top-K
- `--baseline-decay`：目标分布遗忘系数

输出说明：

- `type=baseline_update`：周期画像快照
- 告警会附带 `baseline` 字段，包含：
  - `agent_key`
  - `novelty(path_novelty/ip_novelty)`
  - `topk_path/topk_ip`
  - `stats(mean/std/p50/p95)`
  - `score(anomaly_score/confidence)`

## 进阶：因果链（发起者/放大者/受害者）

使用 `causal_chain.py` 从 `events.jsonl + alerts.jsonl` 生成链路报告：

```bash
python3 causal_chain.py \
  --events ./out/<run>/events.jsonl \
  --alerts ./out/<run>/alerts.jsonl \
  --out ./out/<run>/causal_chains.jsonl \
  --window-seconds 20 \
  --print
```

输出字段包含：

- `initiator`：最早触发关键链路的事件主体
- `amplifier`：在窗口内放大行为的主体（高频 connect/open）
- `victim`：受影响对象（优先 object，其次 endpoint）
- `causal_path`：触发与证据片段
- `confidence`：链路置信度

## 一键演示脚本

脚本：`run_demo.sh`

```bash
cd tools/agent_ebpf_monitor
bash run_demo.sh demo
```

可选 `production`：

```bash
bash run_demo.sh production
```

脚本会自动完成：

1. 启动监控并落盘 `events.jsonl/alerts.jsonl`
2. 触发基础行为 + 异常行为 + SSL 流量
3. 停止监控并输出结果路径与告警摘要

## 结果沉淀（固定样例）

仓库内固定样例：

- `samples/events.jsonl`
- `samples/alerts.jsonl`

真实运行产物默认在：

- `out/<profile>-<timestamp>/events.jsonl`
- `out/<profile>-<timestamp>/alerts.jsonl`

## 误报来源与过滤策略

常见噪声来源：

- `systemd-oomd`：高频读取 `/proc/meminfo`、cgroup 文件
- `irqbalance`：周期读取中断与统计文件
- `gnome-terminal`：UI 图标/资源文件高频读取

推荐过滤策略：

- 进程过滤：`--comm-contains python`（聚焦目标Agent）
- 排除列表：`--exclude-comm systemd-oomd,irqbalance,gnome-terminal-`
- 仅看告警：`--only-alert`
- 生产阈值：使用 `production` 参数集，避免低阈值误报

## 已知限制（基础版）

- `connect` 仅捕获调用时参数，不包含连接结果码（可后续加 `sys_exit_connect`）
- 文件路径来自 syscall 参数，未做路径归一化与容器命名空间映射
- `ppid` 在非 `fork` 事件中暂置 0（可通过额外 map 维护进程树）
- 异常规则为启发式阈值，建议按业务负载调节 `--connect-threshold` / `--loop-threshold` / `--window-seconds`
