"""TCP 端点:三次握手(带 wscale 选项协商)、发送/接收缓冲、
慢启动、Reno / CUBIC 拥塞控制、快重传、RTO、延迟 ACK、乱序缓存。"""
from collections import deque

from .simcore import Packet

MSS = 1460


class Endpoint:
    def __init__(self, sim, name, snd_buf, rcv_buf, wscale, cc='reno', mss=MSS):
        self.sim = sim
        self.name = name
        self.snd_buf = snd_buf
        self.rcv_buf = rcv_buf
        self.my_wscale = wscale    # 自己握手时宣告的倍数;None 表示不带该选项
        self.cc = cc
        self.mss = mss
        self.isn = sim.rng.randrange(1, 2 ** 31)
        self.direction = 'fwd'
        self.peer = None
        self.out = None

        # ---- 公共状态
        self.state = 'CLOSED'
        self.scaling_on = False    # 本端是否启用窗口缩放(决定自己通告窗口怎么移位)
        self.peer_wscale = 0       # 对端的倍数(按本端收到的握手解释)
        self.rcv_nxt = None
        self.ooo = {}              # 乱序缓存 seq -> 长度
        self.ooo_bytes = 0
        self.app_got = 0

        # ---- 发送侧
        self.snd_una = 0
        self.snd_nxt = 0
        self.cwnd = 10.0 * mss
        self.ssthresh = float('inf')
        self.inflight = deque()    # [seq, len, ts, rexmit] 按序号有序
        self.inflight_idx = {}
        self.peer_rwnd_wire = 65535
        self.srtt = None
        self.rttvar = None
        self.rto = 1.0
        self.rto_tm = None
        self.backoff = 1
        self.dupacks = 0
        self.data_to_send = 0
        self.sent = 0
        self.acked = 0
        self.syn_tm = None
        self.syn_retries = 0
        self.syn_sent_at = 0.0
        self.synack_tm = None

        # ---- CUBIC
        self.Wmax = 0.0            # 字节
        self.epoch = 0.0
        self.K = 0.0
        self.beta = 0.7
        self.C = 0.4               # MSS/s^3

        # ---- 延迟 ACK
        self.ack_pending = 0
        self.ack_tm = None

        # ---- 指标
        self.ts = []
        self.m_cwnd = []
        self.m_flight = []
        self.m_rwnd = []
        self.buckets = {}          # 100ms 桶 -> 新确认字节数
        self.first_data_t = None
        self.done_t = None
        self._last_sample = -1.0

    # ================= 连接建立 =================
    def listen(self):
        self.state = 'LISTEN'

    def connect(self, peer, out_path, peer_out_path, data_bytes):
        self.peer = peer
        peer.peer = self
        self.out = out_path
        peer.out = peer_out_path
        self.data_to_send = data_bytes
        self.state = 'SYN_SENT'
        self._send_syn()

    def _send_syn(self):
        if self.state != 'SYN_SENT':
            return
        self.syn_sent_at = self.sim.t
        self._emit(Packet('SYN', seq=self.isn, wscale=self.my_wscale,
                          rwnd=self.rwnd_wire(), ts=self.sim.t))
        self.syn_retries += 1
        if self.syn_retries < 6:
            self.syn_tm = self.sim.timer(1.0 * self.syn_retries, self._send_syn)

    def _on_syn(self, pkt):
        if self.state not in ('LISTEN', 'SYN_RCVD'):
            return
        self.rcv_nxt = pkt.seq + 1
        self.snd_una = self.isn + 1
        self.snd_nxt = self.isn + 1
        if pkt.wscale is not None and self.my_wscale is not None:
            self.scaling_on = True
            self.peer_wscale = pkt.wscale
            w = self.my_wscale
        else:
            self.scaling_on = False
            self.peer_wscale = 0
            w = None
        self.state = 'SYN_RCVD'
        self._send_synack(w)

    def _send_synack(self, w, _retry=0):
        if self.state != 'SYN_RCVD':
            return
        self._emit(Packet('SYNACK', seq=self.isn, ack=self.rcv_nxt, wscale=w,
                          rwnd=self.rwnd_wire(), ts=self.sim.t))
        if _retry < 6:
            self.synack_tm = self.sim.timer(1.0 * (_retry + 1),
                                            self._send_synack, w, _retry + 1)

    def _on_synack(self, pkt):
        if self.state != 'SYN_SENT':
            return
        if self.syn_tm:
            self.syn_tm.cancel()
        self.state = 'EST'
        self.rcv_nxt = pkt.seq + 1
        self.snd_una = self.isn + 1
        self.snd_nxt = self.isn + 1
        if self.my_wscale is not None and pkt.wscale is not None:
            self.scaling_on = True
            self.peer_wscale = pkt.wscale
        else:
            self.scaling_on = False
            self.peer_wscale = 0
        self.peer_rwnd_wire = pkt.rwnd
        self._rtt_sample(self.sim.t - self.syn_sent_at)
        self._send_ack()
        self.try_send()

    # ================= 窗口 =================
    def rwnd_wire(self):
        free = self.rcv_buf - self.ooo_bytes
        if free < 0:
            free = 0
        shift = self.my_wscale if (self.scaling_on and self.my_wscale) else 0
        v = free >> shift
        return 65535 if v > 65535 else v

    def peer_wnd(self):
        shift = self.peer_wscale if self.scaling_on else 0
        return self.peer_rwnd_wire << shift

    # ================= 发送 =================
    def try_send(self):
        if self.state != 'EST' or self.data_to_send <= 0:
            return
        while self.sent < self.data_to_send:
            wnd = min(self.cwnd, self.peer_wnd(), self.snd_buf)
            if self.snd_nxt - self.snd_una + self.mss > wnd:
                break
            payload = min(self.mss, self.data_to_send - self.sent)
            pkt = Packet('DATA', seq=self.snd_nxt, ack=self.rcv_nxt or 0,
                         payload=payload, rwnd=self.rwnd_wire(), ts=self.sim.t)
            e = [self.snd_nxt, payload, self.sim.t, False]
            self.inflight.append(e)
            self.inflight_idx[self.snd_nxt] = e
            self.snd_nxt += payload
            self.sent += payload
            if self.first_data_t is None:
                self.first_data_t = self.sim.t
            self._emit(pkt)
            self._arm_rto()
            self._sample()

    # ================= 接收 =================
    def on_packet(self, pkt):
        self.sim.capture(self.name, 'recv', pkt)
        if pkt.kind == 'SYN':
            self._on_syn(pkt)
        elif pkt.kind == 'SYNACK':
            self._on_synack(pkt)
        elif pkt.kind == 'ACK':
            if self.state == 'SYN_RCVD':
                self.state = 'EST'
                if self.synack_tm:
                    self.synack_tm.cancel()
            if self.state == 'EST':
                self._on_ack(pkt)
        elif pkt.kind == 'DATA':
            if self.state == 'SYN_RCVD':
                self.state = 'EST'
                if self.synack_tm:
                    self.synack_tm.cancel()
            if self.state == 'EST':
                self._on_ack(pkt)
                self._on_data(pkt)

    def _on_data(self, pkt):
        seq = pkt.seq
        if seq == self.rcv_nxt:
            self.app_got += pkt.payload
            self.rcv_nxt += pkt.payload
            while self.rcv_nxt in self.ooo:
                l = self.ooo.pop(self.rcv_nxt)
                self.ooo_bytes -= l
                self.app_got += l
                self.rcv_nxt += l
            self.ack_pending += 1
            if self.ack_pending >= 2:
                self._send_ack()
            elif self.ack_tm is None:
                self.ack_tm = self.sim.timer(0.04, self._delack_fire)
        elif seq > self.rcv_nxt:
            if seq not in self.ooo:
                self.ooo[seq] = pkt.payload
                self.ooo_bytes += pkt.payload
            self._send_ack()      # 重复 ACK,触发快重传
        else:
            self._send_ack()      # 老包重发

    def _delack_fire(self):
        self.ack_tm = None
        if self.ack_pending:
            self._send_ack()

    def _send_ack(self):
        if self.ack_tm:
            self.ack_tm.cancel()
            self.ack_tm = None
        self.ack_pending = 0
        self._emit(Packet('ACK', seq=self.snd_nxt, ack=self.rcv_nxt,
                          rwnd=self.rwnd_wire(), ts=self.sim.t))

    # ================= ACK 处理 / 拥塞控制 =================
    def _on_ack(self, pkt):
        self.peer_rwnd_wire = pkt.rwnd
        ack = pkt.ack
        if self.data_to_send <= 0:
            return
        if ack > self.snd_nxt:
            return
        if ack > self.snd_una:
            flight_before = self.snd_nxt - self.snd_una
            newly = ack - self.snd_una
            while self.inflight and self.inflight[0][0] < ack:
                e = self.inflight.popleft()
                del self.inflight_idx[e[0]]
                if not e[3]:
                    self._rtt_sample(self.sim.t - e[2])
            self.snd_una = ack
            self.acked += newly
            self.dupacks = 0
            self.backoff = 1
            # 只在确实被 cwnd 卡住时才涨窗口(防止窗口受限时 cwnd 无限漂移)
            if flight_before >= self.cwnd - self.mss:
                self._grow_cwnd(newly)
            if self.inflight:
                self._arm_rto()
            elif self.rto_tm:
                self.rto_tm.cancel()
                self.rto_tm = None
            b = int(self.sim.t / 0.1)
            self.buckets[b] = self.buckets.get(b, 0) + newly
            if self.acked >= self.data_to_send and self.done_t is None:
                self.done_t = self.sim.t
            self.try_send()
            self._sample()
        elif ack == self.snd_una and self.inflight:
            self.dupacks += 1
            if self.dupacks == 3:
                self._loss_event(rto=False)
                self._rexmit_oldest()

    def _grow_cwnd(self, newly):
        if self.cwnd < self.ssthresh:            # 慢启动(ABC: 每个 ACK 最多 +2 MSS)
            self.cwnd += min(newly, 2 * self.mss)
            return
        if self.cc == 'reno':
            self.cwnd += self.mss * newly / self.cwnd
        else:                                    # CUBIC
            t = self.sim.t - self.epoch
            u = t - self.K
            target = self.C * self.mss * (u ** 3) + self.Wmax
            if target > self.cwnd:
                self.cwnd += newly * (target - self.cwnd) / self.cwnd
            else:                                # TCP-friendly 区域
                alpha = 3.0 * (1 - self.beta) / (1 + self.beta)
                self.cwnd += alpha * self.mss * newly / self.cwnd

    def _loss_event(self, rto):
        half = self.cwnd * (self.beta if self.cc == 'cubic' else 0.5)
        self.ssthresh = max(half, 2.0 * self.mss)
        if self.cc == 'cubic':
            self.Wmax = float(self.cwnd)
            self.K = (self.Wmax * (1 - self.beta) / (self.C * self.mss)) ** (1.0 / 3.0)
            self.epoch = self.sim.t
            self.cwnd = self.ssthresh
        else:
            self.cwnd = self.mss if rto else self.ssthresh

    def _rexmit_oldest(self):
        if not self.inflight:
            return
        e = self.inflight[0]
        e[2] = self.sim.t
        e[3] = True
        self._emit(Packet('DATA', seq=e[0], ack=self.rcv_nxt or 0,
                          payload=e[1], rwnd=self.rwnd_wire(),
                          ts=self.sim.t, rexmit=True))
        self._arm_rto()

    def _arm_rto(self):
        if self.rto_tm:
            self.rto_tm.cancel()
        self.rto_tm = self.sim.timer(self.rto * self.backoff, self._rto_fire)

    def _rto_fire(self):
        self.rto_tm = None
        if not self.inflight:
            return
        self._loss_event(rto=True)
        self._rexmit_oldest()
        self.backoff = min(self.backoff * 2, 64)

    def _rtt_sample(self, r):
        if self.srtt is None:
            self.srtt = r
            self.rttvar = r / 2.0
        else:
            self.rttvar = 0.75 * self.rttvar + 0.25 * abs(self.srtt - r)
            self.srtt = 0.875 * self.srtt + 0.125 * r
        # RTO 至少留出 1.25 倍 RTT 的余量,避免快重传后累积 ACK 未归就误超时
        self.rto = min(max(self.srtt + max(4.0 * self.rttvar, 0.25 * self.srtt), 0.2), 60.0)

    # ================= 其他 =================
    def _emit(self, pkt):
        self.sim.capture(self.name, 'send', pkt)
        self.out.send(pkt, self.peer, self.direction)

    def _sample(self):
        if self.sim.t - self._last_sample < 0.005:
            return
        self._last_sample = self.sim.t
        self.ts.append(self.sim.t)
        self.m_cwnd.append(self.cwnd)
        self.m_flight.append(self.snd_nxt - self.snd_una)
        self.m_rwnd.append(self.peer_wnd())
