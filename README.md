# TCP 专线诊断模拟器

复现并诊断"1G 专线单连接只有几兆"这类问题:连接级逐包模拟 + 吞吐上限推演 +
抓包对比检测 + 并行连接测算 + 修复后验收。

链路设定:1 Gbps,单向传播时延 100ms(RTT ~200ms,BDP ≈ 25MB)。

## 用法

```bash
python3 run.py analyze    # 任务1: 各场景吞吐上限推演 vs 逐包模拟
python3 run.py detect     # 任务2: 两端抓包检测中间设备(剥选项/改倍数/改序号)
python3 run.py parallel   # 任务3: 并行连接扩展性与缓冲 sizing
python3 run.py accept     # 任务4: 修复后验收(目标 ≥90% 线路带宽)
python3 run.py all        # 全部 + 生成 report.html
```

无第三方依赖,Python 3.6+ 即可。产物:`report.html`(曲线与证据)、`captures/`(两端抓包 JSON)。

## 结构

- `tcpsim/simcore.py` — 事件驱动时钟、定时器、包、抓包记录
- `tcpsim/network.py` — 链路(带宽/时延/随机丢包/尾丢队列)、中间设备
  (OptionStripper 剥选项 / ScaleRewriter 改倍数 / SeqRewriter NAT 改序号,均可按方向生效)
- `tcpsim/endpoint.py` — TCP 端点:三次握手 wscale 协商、慢启动(ABC)、Reno/CUBIC、
  快重传、RTO、延迟 ACK、乱序缓存、发送/接收缓冲
- `tcpsim/analysis.py` — 推演:握手协商 → 有效窗口 → min(带宽, 窗口/RTT, Mathis/CUBIC 丢包模型);
  抓包对比检测;并行连接规划
- `tcpsim/scenarios.py` — 场景:正常 / 剥选项 / 倍数被改 / 真丢包 / 混合 / 小缓冲 / NAT
- `tcpsim/report.py` — 单文件 HTML 报告(Canvas 曲线:cwnd、在途字节、通告窗口、吞吐)

## 关键结论(默认场景)

| 场景 | 推演上限 | 模拟稳态 | 瓶颈 |
|---|---|---|---|
| 剥掉 wscale | 2.62 Mbps | 2.57 Mbps | 窗口封顶 65535 字节 |
| 倍数 8→0 被改 | 655 Kbps | 631 Kbps | 窗口被错读(16KB) |
| 丢包 1e-3 (Reno) | 2.26 Mbps | 1.92 Mbps | Mathis 丢包模型 |
| 修复后单连接 (CUBIC, 丢包 1e-5) | 101 Mbps | ~88 Mbps | 丢包(CUBIC 模型) |
| 修复后 11 连接并行 | — | 973 Mbps | 验收通过(≥900 Mbps) |

注意:RTT 200ms 下即使选项、缓冲都修好,1e-5 的残余丢包仍把单连接卡在 ~100Mbps
(Reno 更惨,~22Mbps),要跑满 1G 需要并行连接或更抗丢包的拥塞控制。
