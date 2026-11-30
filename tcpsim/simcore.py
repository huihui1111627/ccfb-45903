"""事件驱动的模拟核心:时钟、定时器、包、抓包记录。"""
import heapq
import itertools
import random


class Timer:
    __slots__ = ('cancelled',)

    def __init__(self):
        self.cancelled = False

    def cancel(self):
        self.cancelled = True


class Packet:
    __slots__ = ('kind', 'seq', 'ack', 'payload', 'rwnd', 'wscale', 'ts', 'rexmit')

    def __init__(self, kind, seq=0, ack=0, payload=0, rwnd=65535,
                 wscale=None, ts=0.0, rexmit=False):
        self.kind = kind          # SYN / SYNACK / ACK / DATA
        self.seq = seq
        self.ack = ack
        self.payload = payload    # 数据字节数(SYN 为 0,但占一个序号)
        self.rwnd = rwnd          # 线上通告窗口(已经是移位后的线值)
        self.wscale = wscale      # 握手选项;None 表示没带
        self.ts = ts              # 发送时刻(测 RTT 用)
        self.rexmit = rexmit

    def wire_bytes(self):
        n = 40 + self.payload     # IP+TCP 头
        if self.kind in ('SYN', 'SYNACK'):
            n += 24               # 握手选项(MSS/wscale/SACK-OK/TS)
        return n


class Sim:
    def __init__(self, seed=1, capture=False):
        self.t = 0.0
        self._h = []
        self._ctr = itertools.count()
        self.rng = random.Random(seed)
        self.capture_on = capture
        self.captures = {}        # 端点名 -> [记录...]
        self.stopped = False

    def schedule(self, delay, fn, *args):
        heapq.heappush(self._h, (self.t + max(delay, 0.0), next(self._ctr), fn, args))

    def timer(self, delay, fn, *args):
        tm = Timer()

        def fire():
            if not tm.cancelled:
                fn(*args)
        self.schedule(delay, fire)
        return tm

    def run(self, until=None, done=None):
        while self._h and not self.stopped:
            t, _, fn, args = heapq.heappop(self._h)
            if until is not None and t > until:
                break
            self.t = t
            fn(*args)
            if done is not None and done():
                self.stopped = True

    def capture(self, ep, direction, pkt):
        if not self.capture_on:
            return
        self.captures.setdefault(ep, []).append({
            't': round(self.t, 6), 'dir': direction, 'kind': pkt.kind,
            'seq': pkt.seq, 'ack': pkt.ack, 'rwnd': pkt.rwnd,
            'wscale': pkt.wscale, 'len': pkt.payload})
