"""分析面:握手协商推演、吞吐上限模型(窗口/带宽/丢包)、
逐包模拟结果测量、两端抓包对比检测中间设备。"""
import math

MSS = 1460


# ---------- 握手协商推演(和模拟器里的端点逻辑保持一致) ----------
def negotiate(wscale_a, wscale_b, fwd_boxes, rev_boxes):
    def fold(boxes, v, d):
        for b in boxes:
            v = b.xform_wscale(v, d)
        return v

    syn_rx = fold(fwd_boxes, wscale_a, 'fwd')          # B 实际看到的 SYN
    if syn_rx is None or wscale_b is None:
        b_on, b_peer, synack_tx = False, 0, None
    else:
        b_on, b_peer, synack_tx = True, syn_rx, wscale_b
    synack_rx = fold(rev_boxes, synack_tx, 'rev')      # A 实际看到的 SYNACK
    if wscale_a is not None and synack_rx is not None:
        a_on, a_peer = True, synack_rx
    else:
        a_on, a_peer = False, 0
    return dict(a_on=a_on, a_peer=a_peer, b_on=b_on, b_peer=b_peer,
                syn_tx=wscale_a, syn_rx=syn_rx,
                synack_tx=synack_tx, synack_rx=synack_rx)


def cubic_bound(rtt, p, mss=MSS, C=0.4, beta=0.7):
    """CUBIC 稳态吞吐模型:每周期丢包 1/p,窗口从 beta*Wmax 长回 Wmax。
    Wmax[MSS] = ((C/(1-beta))^(1/3) * (2/(1+beta)) * RTT/p)^(3/4)"""
    wmax = ((C / (1 - beta)) ** (1.0 / 3.0) * (2.0 / (1 + beta)) * rtt / p) ** 0.75
    return (1 + beta) / 2.0 * wmax * mss * 8.0 / rtt


def mathis_bound(rtt, p, mss=MSS):
    """Reno 的 Mathis 模型:T = MSS*sqrt(3/2) / (RTT*sqrt(p))"""
    return 1.2247 * mss * 8.0 / (rtt * math.sqrt(p))


def analyze(cfg, mss=MSS):
    """给定路径和两端配置,推演单连接吞吐上限和瓶颈。"""
    neg = negotiate(cfg.wscale_a, cfg.wscale_b, cfg.fwd_boxes, cfg.rev_boxes)
    b_shift = cfg.wscale_b if (neg['b_on'] and cfg.wscale_b) else 0
    wire = min(cfg.rcv_buf >> b_shift, 65535)          # B 通告的线值上限
    a_shift = neg['a_peer'] if neg['a_on'] else 0
    eff_wnd = wire << a_shift                          # A 解释出来的接收窗口
    W = min(eff_wnd, cfg.snd_buf)
    rtt = cfg.prop_fwd + cfg.prop_rev + 2.0 * (mss + 40) * 8.0 / cfg.bw
    p = cfg.loss_fwd + cfg.loss_rev
    bounds = {'线路带宽': cfg.bw, '接收/发送窗口': W * 8.0 / rtt}
    if p > 0:
        if cfg.cc == 'cubic':
            bounds['丢包(CUBIC模型)'] = cubic_bound(rtt, p, mss)
        else:
            bounds['丢包(Mathis模型)'] = mathis_bound(rtt, p, mss)
    limiter = min(bounds, key=bounds.get)
    return dict(neg=neg, eff_wnd=W, rtt=rtt, p=p, bounds=bounds,
                limiter=limiter, bound=bounds[limiter])


# ---------- 模拟结果测量 ----------
def conn_rates(a, t_end, steady_win=3.0):
    """返回 (全程平均, 稳态) bit/s。传输提前完成时稳态窗口对齐到完成时刻。"""
    if a.first_data_t is None:
        return 0.0, 0.0
    end = min(t_end, a.done_t) if a.done_t is not None else t_end
    overall = a.acked * 8.0 / max(end - a.first_data_t, 1e-9)
    b0 = int((end - steady_win) / 0.1)
    sb = sum(v for b, v in a.buckets.items() if b >= b0)
    return overall, sb * 8.0 / steady_win


def agg_buckets(conns):
    agg = {}
    for a, _ in conns:
        for b, v in a.buckets.items():
            agg[b] = agg.get(b, 0) + v
    return agg


def agg_steady_rate(conns, t_end, steady_win=3.0):
    b0 = int((t_end - steady_win) / 0.1)
    return sum(v for b, v in agg_buckets(conns).items() if b >= b0) * 8.0 / steady_win


def throughput_series(conns, bucket=0.1):
    agg = agg_buckets(conns)
    if not agg:
        return [], []
    xs = sorted(agg)
    return [b * bucket for b in xs], [agg[b] * 8.0 / bucket for b in xs]


# ---------- 并行连接测算 ----------
def parallel_plan(per_conn_bound, bw, rtt, target=0.95):
    """返回 (达到 target*带宽所需连接数, 单连接打满线路所需接收缓冲, 对应 wscale)。"""
    n = max(1, int(math.ceil(bw * target / per_conn_bound)))
    bdp = bw * rtt / 8.0
    buf_full = int(bdp * 1.1)
    ws = 0
    while (65535 << ws) < buf_full and ws < 14:
        ws += 1
    buf_per_conn = max(65536, int(math.ceil(bdp / n / 65536.0)) * 65536)
    return dict(n=n, buf_full=buf_full, wscale_full=ws, buf_per_conn=buf_per_conn)


# ---------- 抓包对比检测 ----------
def _first(recs, kind, d):
    for r in recs:
        if r['kind'] == kind and r['dir'] == d:
            return r
    return None


def detect(cap_a, cap_b):
    """对比两端抓包,判断中间设备对握手选项/序号做了什么、在哪个方向。"""
    findings = []
    legs = [('A->B', 'SYN', _first(cap_a, 'SYN', 'send'), _first(cap_b, 'SYN', 'recv')),
            ('B->A', 'SYNACK', _first(cap_b, 'SYNACK', 'send'),
             _first(cap_a, 'SYNACK', 'recv'))]
    for direction, kind, tx, rx in legs:
        if tx is None or rx is None:
            findings.append(dict(direction=direction, kind=kind, issue='missing',
                                 detail='%s 抓包里找不到 %s' % (direction, kind)))
            continue
        tw, rw = tx['wscale'], rx['wscale']
        if tw is not None and rw is None:
            findings.append(dict(direction=direction, kind=kind, issue='strip',
                                 detail='wscale=%s 发出,对端收到时选项被剥离' % tw,
                                 tx=tw, rx=rw))
        elif tw is not None and rw is not None and tw != rw:
            findings.append(dict(direction=direction, kind=kind, issue='rewrite',
                                 detail='wscale 被改写 %s -> %s' % (tw, rw),
                                 tx=tw, rx=rw))
        elif tw is None and rw is not None:
            findings.append(dict(direction=direction, kind=kind, issue='inject',
                                 detail='发出时无选项,到达时多出 wscale=%s' % rw,
                                 tx=tw, rx=rw))
        ds = rx['seq'] - tx['seq']
        if ds != 0:
            findings.append(dict(direction=direction, kind=kind, issue='seqshift',
                                 detail='序号被平移 %+d(NAT 式改写)' % ds, offset=ds))
    # 数据段序号核对(第一个 DATA)
    da_tx = _first(cap_a, 'DATA', 'send')
    da_rx = _first(cap_b, 'DATA', 'recv')
    if da_tx and da_rx:
        ds = da_rx['seq'] - da_tx['seq']
        if ds != 0:
            findings.append(dict(direction='A->B', kind='DATA', issue='seqshift',
                                 detail='数据段序号同样平移 %+d,与握手一致' % ds,
                                 offset=ds))
    if not findings:
        findings.append(dict(direction='-', kind='-', issue='clean',
                             detail='两端握手选项与序号完全一致,未发现中间设备篡改'))
    return findings
