#!/usr/bin/env python3
"""TCP 专线诊断模拟器 CLI。

用法:
  python run.py analyze    任务1:推演各场景单连接吞吐上限,与逐包模拟对比
  python run.py detect     任务2:生成两端抓包,检测中间设备对握手选项的篡改
  python run.py parallel   任务3:多连接并行能拉回多少、需要几条、缓冲开多大
  python run.py accept     任务4:修复后验收,目标吞吐 >= 线路带宽 90%
  python run.py all        全部跑一遍并生成 report.html
"""
import json
import math
import os
import sys

from tcpsim import analysis as an
from tcpsim.report import fmt_bps, fmt_bytes, section, chart, conn_charts, render_html, downsample
from tcpsim.scenarios import (Cfg, build, scenarios, detect_scenarios,
                              acceptance_cfg, BW)

HERE = os.path.dirname(os.path.abspath(__file__))
CAP_DIR = os.path.join(HERE, 'captures')


def handshake_rows(cap_a, cap_b):
    """从两端抓包提取握手选项对比行。"""
    def first(recs, kind, d):
        for r in recs:
            if r['kind'] == kind and r['dir'] == d:
                return r
        return None
    rows = []
    for label, kind, txc, rxc in (('SYN  A→B', 'SYN', cap_a, cap_b),
                                  ('SYNACK  B→A', 'SYNACK', cap_b, cap_a)):
        tx, rx = first(txc, kind, 'send'), first(rxc, kind, 'recv')
        tw = tx['wscale'] if tx else '-'
        rw = rx['wscale'] if rx else '-'
        if tw == rw:
            verdict = '一致'
        elif rw is None:
            verdict = '选项被剥离'
        elif tw is None:
            verdict = '选项被添加'
        else:
            verdict = '数值被改写'
        rows.append((label, tw, rw, verdict))
    return rows


def handshake_html(cap_a, cap_b):
    rows = handshake_rows(cap_a, cap_b)
    trs = ''.join('<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>'
                  % (l, t, r, v) for l, t, r, v in rows)
    return ('<table><tr><th>握手报文</th><th>发送端 wscale</th>'
            '<th>接收端 wscale</th><th>结论</th></tr>%s</table>' % trs)


# ================= 任务 1 =================
def task_analyze(collect=None):
    print('=' * 88)
    print('任务1:单连接吞吐上限推演 vs 逐包模拟')
    print('链路: 1 Gbps, RTT ~200ms;推演模型: min(带宽, 有效窗口/RTT, 丢包模型)')
    print('=' * 88)
    print('%-30s %-14s %-14s %-8s %-16s %s' %
          ('场景', '推演上限', '模拟稳态', '比值', '瓶颈', '有效窗口'))
    results = {}
    for name, cfg in scenarios().items():
        a = an.analyze(cfg)
        # 数据量按推演上限的 1.3 倍时长放,保证整个模拟期内不发完
        cfg.data = int(a['bound'] * cfg.duration * 1.3 / 8)
        sim, conns, links = build(cfg)
        sim.run(until=cfg.duration)
        _, steady = an.conn_rates(conns[0][0], cfg.duration)
        ratio = steady / a['bound'] if a['bound'] else 0
        results[name] = (a, steady, sim, conns)
        print('%-30s %-14s %-14s %-8.2f %-16s %s' %
              (name, fmt_bps(a['bound']), fmt_bps(steady), ratio,
               a['limiter'], fmt_bytes(a['eff_wnd'])))
        if collect is not None:
            neg = a['neg']
            html = ['<table><tr><th>推演项</th><th>数值</th></tr>']
            for k, v in a['bounds'].items():
                mark = ' ← 瓶颈' if k == a['limiter'] else ''
                html.append('<tr><td>%s</td><td>%s%s</td></tr>' % (k, fmt_bps(v), mark))
            html.append('<tr><td>模拟稳态吞吐</td><td><b>%s</b></td></tr>' % steady and
                        '<tr><td>模拟稳态吞吐</td><td><b>%s</b></td></tr>' % fmt_bps(steady))
            html.append('</table>')
            html.append('<p class="note">握手协商推演: SYN 发出 wscale=%s, B 收到 %s; '
                        'SYNACK 发出 %s, A 收到 %s → A 侧缩放=%s(对端倍数%s), '
                        'B 侧缩放=%s</p>'
                        % (neg['syn_tx'], neg['syn_rx'], neg['synack_tx'],
                           neg['synack_rx'], neg['a_on'], neg['a_peer'], neg['b_on']))
            collect.append(section('任务1 · ' + name, ''.join(html),
                                   conn_charts(conns, max_conns=1)))
    print('说明: 窗口/带宽受限时推演与模拟应基本相等;丢包模型是统计模型,'
          '比值在 0.5~2 内算吻合。')
    return results


# ================= 任务 2 =================
def task_detect(collect=None):
    print()
    print('=' * 88)
    print('任务2:只给两端抓包,判断中间设备是否动过握手选项')
    print('=' * 88)
    os.makedirs(CAP_DIR, exist_ok=True)
    expect = {
        'D1-正常': 'clean', 'D2-剥选项(双向)': 'strip', 'D3-只剥反向SYNACK': 'strip',
        'D4-倍数被改(正向8->2,反向8->0)': 'rewrite', 'D5-NAT改序号': 'seqshift',
        'D6-剥选项+真丢包': 'strip',
    }
    for name, cfg in detect_scenarios().items():
        sim, conns, _ = build(cfg)
        sim.run(until=cfg.duration)
        cap_a = sim.captures['c0-A']
        cap_b = sim.captures['c0-B']
        # 抓包落盘,模拟"只给两份 pcap"的输入形态
        with open(os.path.join(CAP_DIR, name + '.A.json'), 'w') as f:
            json.dump(cap_a, f)
        with open(os.path.join(CAP_DIR, name + '.B.json'), 'w') as f:
            json.dump(cap_b, f)
        findings = an.detect(cap_a, cap_b)
        issues = {f['issue'] for f in findings}
        ok = expect[name] in issues
        print('\n[%s]  %s' % ('PASS' if ok else 'FAIL', name))
        for f_ in findings:
            print('   %-5s %-4s %s' % (f_['direction'], f_['kind'], f_['detail']))
        if collect is not None:
            rows = ''.join('<tr><td>%s</td><td>%s</td><td>%s</td></tr>'
                           % (f_['direction'], f_['kind'], f_['detail'])
                           for f_ in findings)
            html = (handshake_html(cap_a, cap_b) +
                    '<table><tr><th>方向</th><th>报文</th><th>检测结论</th></tr>' +
                    rows + '</table>')
            collect.append(section('任务2 · ' + name, html))
    print('\n抓包文件已写入 %s/' % CAP_DIR)


# ================= 任务 3 =================
def task_parallel(collect=None):
    print()
    print('=' * 88)
    print('任务3:多连接并行能拉回多少(以"剥选项"故障路径为例)')
    print('=' * 88)
    cfg = scenarios()['S2-剥掉wscale选项']
    a = an.analyze(cfg)
    rtt = a['rtt']
    plan = an.parallel_plan(a['bound'], cfg.bw, rtt)
    print('单连接上限: %s(窗口 %s / RTT %.0fms)' %
          (fmt_bps(a['bound']), fmt_bytes(a['eff_wnd']), rtt * 1000))
    print('要打满 95%% 线路需要 %d 条连接(每条仍 64KB 窗口)' % plan['n'])
    print('或者:单连接打满需要接收缓冲 >= %s,wscale >= %d'
          % (fmt_bytes(plan['buf_full']), plan['wscale_full']))
    print('或者:%d 条连接平摊,每条缓冲 %s 即可'
          % (plan['n'], fmt_bytes(plan['buf_per_conn'])))
    print()
    print('%-8s %-14s %-14s %-8s' % ('连接数', '推演聚合', '模拟聚合', '比值'))
    sweep_n = [1, 8, 32, 128, plan['n']]
    rows, chart_pts = [], []
    for n in sweep_n:
        c = Cfg(fwd_boxes=cfg.fwd_boxes, rev_boxes=cfg.rev_boxes,
                n_conns=n, data=4 << 20, duration=8, seed=3)
        sim, conns, _ = build(c)
        sim.run(until=c.duration)
        steady = an.agg_steady_rate(conns, c.duration, steady_win=3.0)
        expect = min(cfg.bw, n * a['bound'])
        print('%-8d %-14s %-14s %-8.2f' %
              (n, fmt_bps(expect), fmt_bps(steady), steady / expect))
        rows.append((n, expect, steady))
        chart_pts.append((n, steady))
    if collect is not None:
        trs = ''.join('<tr><td>%d</td><td>%s</td><td>%s</td><td>%.2f</td></tr>'
                      % (n, fmt_bps(e), fmt_bps(s), s / e) for n, e, s in rows)
        html = ('<p>单连接被剥选项后窗口封顶 65535 字节,上限 %s。</p>'
                '<table><tr><th>连接数</th><th>推演聚合</th><th>模拟聚合</th>'
                '<th>比值</th></tr>%s</table>'
                '<p>缓冲建议:单连接打满需接收缓冲 ≥ %s(wscale ≥ %d);'
                '若维持 %d 条并行,每条 %s 即可。</p>'
                % (fmt_bps(a['bound']), trs, fmt_bytes(plan['buf_full']),
                   plan['wscale_full'], plan['n'], fmt_bytes(plan['buf_per_conn'])))
        xs = [n for n, _ in chart_pts]
        ys = [s for _, s in chart_pts]
        collect.append(section('任务3 · 并行连接扩展性', html,
                               [chart('并行连接数 vs 聚合吞吐', 'bit/s',
                                      [('模拟聚合', xs, ys),
                                       ('线路带宽', [xs[0], xs[-1]],
                                        [cfg.bw, cfg.bw])], 'bps')]))
    return plan


# ================= 任务 4 =================
def task_accept(collect=None):
    print()
    print('=' * 88)
    print('任务4:修复后验收(目标:稳态吞吐 >= 90%% × 1Gbps = %s)' % fmt_bps(0.9 * BW))
    print('=' * 88)
    # 步骤1: 修复前基线
    base_cfg = scenarios()['S2-剥掉wscale选项']
    base_a = an.analyze(base_cfg)
    print('步骤1 修复前基线: 单连接 %s(瓶颈: %s)' %
          (fmt_bps(base_a['bound']), base_a['limiter']))
    # 步骤2: 修复内容 = 不再剥选项 + 缓冲 32MB + wscale=9 + CUBIC
    fixed1 = acceptance_cfg(1)
    a1 = an.analyze(fixed1)
    print('步骤2 修复选项/缓冲/wscale/CUBIC 后推演: 单连接 %s(瓶颈: %s, 丢包 1e-5)'
          % (fmt_bps(a1['bound']), a1['limiter']))
    # 步骤3: 握手选项验收(两端抓包对比)
    cap_cfg = acceptance_cfg(1)
    cap_cfg.capture, cap_cfg.duration, cap_cfg.data = True, 2.0, 1 << 20
    sim, conns, _ = build(cap_cfg)
    sim.run(until=2.0)
    cap_a, cap_b = sim.captures['c0-A'], sim.captures['c0-B']
    findings = an.detect(cap_a, cap_b)
    hs_ok = all(f['issue'] == 'clean' for f in findings)
    print('步骤3 握手选项两端对比: %s' %
          ('通过,选项完整到达' if hs_ok else '异常: ' + str([f['detail'] for f in findings])))
    # 步骤4: 计算所需连接数并跑验收
    n_need = math.ceil(0.9 * BW / a1['bound'])
    n_run = n_need + 2          # 留余量
    print('步骤4 单连接推演 %s → 需要 %d 条,按 %d 条(含余量)跑 15s 验收'
          % (fmt_bps(a1['bound']), n_need, n_run))
    cfg = acceptance_cfg(n_run)
    sim, conns, links = build(cfg)
    sim.run(until=cfg.duration)
    steady = an.agg_steady_rate(conns, cfg.duration, steady_win=3.0)
    per_conn = [an.conn_rates(a, cfg.duration)[1] for a, _ in conns]
    verdict = steady >= 0.9 * BW
    print('      稳态聚合吞吐: %s(单连接均值 %s)' %
          (fmt_bps(steady), fmt_bps(sum(per_conn) / len(per_conn))))
    print('      正向链路丢包: %d / %d' % (links[0].dropped, links[0].pkts))
    print('验收结论: %s(目标 %s, 实测 %s)' %
          ('通过' if verdict else '未通过', fmt_bps(0.9 * BW), fmt_bps(steady)))
    if collect is not None:
        ev = ['<table><tr><th>步骤</th><th>证据</th><th>结果</th></tr>']
        ev.append('<tr><td>1 修复前基线</td><td>推演 %s,瓶颈 %s(窗口 65535 字节)</td>'
                  '<td>复现故障</td></tr>' % (fmt_bps(base_a['bound']), base_a['limiter']))
        ev.append('<tr><td>2 修复配置</td><td>撤掉剥选项设备规整;缓冲 32MB;'
                  'wscale=9(65535&lt;&lt;9=33.5MB ≥ BDP 25MB);CUBIC</td>'
                  '<td>单连接推演 %s</td></tr>' % fmt_bps(a1['bound']))
        ev.append('<tr><td>3 握手选项对比</td><td>%s</td><td>%s</td></tr>'
                  % (handshake_html(cap_a, cap_b),
                     '<span class="pass">一致</span>' if hs_ok
                     else '<span class="fail">异常</span>'))
        ev.append('<tr><td>4 并行验收</td><td>%d 条连接跑 15s,取最后 3s 稳态;'
                  '逐连接均值 %s</td><td class="%s">%s(目标≥%s)</td></tr>'
                  % (n_run, fmt_bps(sum(per_conn) / len(per_conn)),
                     'pass' if verdict else 'fail',
                     fmt_bps(steady), fmt_bps(0.9 * BW)))
        ev.append('</table>')
        collect.append(section('任务4 · 修复后验收', ''.join(ev),
                               conn_charts(conns, max_conns=2)))
    return verdict


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else 'all'
    if cmd == 'analyze':
        task_analyze()
    elif cmd == 'detect':
        task_detect()
    elif cmd == 'parallel':
        task_parallel()
    elif cmd == 'accept':
        task_accept()
    elif cmd == 'all':
        sections = []
        task_analyze(sections)
        task_detect(sections)
        task_parallel(sections)
        ok = task_accept(sections)
        out = os.path.join(HERE, 'report.html')
        render_html(sections, out)
        print('\n报告已生成: %s' % out)
        print('总体结论: %s' % ('验收通过' if ok else '验收未通过'))
    else:
        print(__doc__)
        sys.exit(1)


if __name__ == '__main__':
    main()
