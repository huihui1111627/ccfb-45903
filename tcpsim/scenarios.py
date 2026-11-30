"""场景定义与模拟器搭建。链路:1 Gbps 专线,单向传播时延 100ms(RTT ~200ms)。"""
from dataclasses import dataclass, field

from .simcore import Sim
from .network import Link, Path, OptionStripper, ScaleRewriter, SeqRewriter
from .endpoint import Endpoint

BW = 1e9          # 1 Gbps
PROP = 0.1        # 单向 100ms


@dataclass
class Cfg:
    bw: float = BW
    prop_fwd: float = PROP
    prop_rev: float = PROP
    loss_fwd: float = 0.0
    loss_rev: float = 0.0
    queue_bytes: float = None      # None -> 2*BDP
    snd_buf: int = 4 << 20
    rcv_buf: int = 4 << 20
    wscale_a: object = 8
    wscale_b: object = 8
    cc: str = 'reno'
    fwd_boxes: list = field(default_factory=list)
    rev_boxes: list = field(default_factory=list)
    data: int = 8 << 20
    n_conns: int = 1
    duration: float = 12.0
    seed: int = 1
    capture: bool = False


def build(cfg):
    sim = Sim(seed=cfg.seed, capture=cfg.capture)
    q = cfg.queue_bytes
    if q is None:
        q = 2.0 * cfg.bw * (cfg.prop_fwd + cfg.prop_rev) / 8.0
    lf = Link(sim, 'fwd', cfg.bw, cfg.prop_fwd, cfg.loss_fwd, q)
    lr = Link(sim, 'rev', cfg.bw, cfg.prop_rev, cfg.loss_rev, q)
    conns = []
    for i in range(cfg.n_conns):
        pf = Path(lf, cfg.fwd_boxes)
        pr = Path(lr, cfg.rev_boxes)
        a = Endpoint(sim, 'c%d-A' % i, cfg.snd_buf, cfg.rcv_buf, cfg.wscale_a, cfg.cc)
        b = Endpoint(sim, 'c%d-B' % i, cfg.snd_buf, cfg.rcv_buf, cfg.wscale_b, cfg.cc)
        a.direction, b.direction = 'fwd', 'rev'
        b.listen()
        a.connect(b, pf, pr, cfg.data)
        conns.append((a, b))
    return sim, conns, (lf, lr)


def scenarios():
    """任务1的对比场景:正常 / 剥选项 / 改倍数 / 真丢包 / 混合 / 缓冲太小。"""
    return {
        'S1-正常(CUBIC,丢包1e-5)': Cfg(
            cc='cubic', loss_fwd=1e-5, data=40 << 20, duration=30),
        'S2-剥掉wscale选项': Cfg(
            fwd_boxes=[OptionStripper(('fwd',))],
            rev_boxes=[OptionStripper(('rev',))],
            data=8 << 20, duration=12),
        'S3-缩放倍数被改写(8->0)': Cfg(
            rev_boxes=[ScaleRewriter(0, ('rev',))],
            data=4 << 20, duration=12),
        'S4-真丢包1e-3(Reno)': Cfg(
            loss_fwd=1e-3, data=8 << 20, duration=60),
        'S5-剥选项+丢包2e-3混合': Cfg(
            fwd_boxes=[OptionStripper(('fwd',))],
            rev_boxes=[OptionStripper(('rev',))],
            loss_fwd=2e-3, data=6 << 20, duration=30),
        'S6-接收缓冲只有256KB': Cfg(
            rcv_buf=256 << 10, data=30 << 20, duration=12),
        'S7-NAT改写序号': Cfg(
            fwd_boxes=[SeqRewriter(100000, -50000)],
            rev_boxes=[SeqRewriter(100000, -50000)],
            data=30 << 20, duration=12),
    }


def detect_scenarios():
    """任务2的抓包场景:正常、剥选项、改倍数、改序号、混合。"""
    return {
        'D1-正常': Cfg(capture=True, data=1 << 20, duration=2),
        'D2-剥选项(双向)': Cfg(
            capture=True, data=1 << 20, duration=2,
            fwd_boxes=[OptionStripper(('fwd',))],
            rev_boxes=[OptionStripper(('rev',))]),
        'D3-只剥反向SYNACK': Cfg(
            capture=True, data=1 << 20, duration=2,
            rev_boxes=[OptionStripper(('rev',))]),
        'D4-倍数被改(正向8->2,反向8->0)': Cfg(
            capture=True, data=1 << 20, duration=2,
            fwd_boxes=[ScaleRewriter(2, ('fwd',))],
            rev_boxes=[ScaleRewriter(0, ('rev',))]),
        'D5-NAT改序号': Cfg(
            capture=True, data=1 << 20, duration=2,
            fwd_boxes=[SeqRewriter(100000, -50000)],
            rev_boxes=[SeqRewriter(100000, -50000)]),
        'D6-剥选项+真丢包': Cfg(
            capture=True, data=1 << 20, duration=2, loss_fwd=1e-3,
            fwd_boxes=[OptionStripper(('fwd',))],
            rev_boxes=[OptionStripper(('rev',))]),
    }


def acceptance_cfg(n_conns):
    """任务4修复后的验收配置:选项正常、缓冲 32MB、wscale=9、CUBIC、
    丢包率维持线路实测的 1e-5。"""
    return Cfg(cc='cubic', loss_fwd=1e-5,
               snd_buf=32 << 20, rcv_buf=32 << 20,
               wscale_a=9, wscale_b=9,
               n_conns=n_conns, data=1 << 62, duration=15, seed=7)
