"""链路(带宽/时延/随机丢包/队列)和中间设备(剥选项/改倍数/改序号)。"""


class Link:
    """单向链路:串行化时延 + 传播时延 + 伯努利丢包 + 尾丢队列。"""

    def __init__(self, sim, name, bw, prop, loss=0.0, queue_bytes=None):
        self.sim = sim
        self.name = name
        self.bw = bw              # bit/s
        self.prop = prop          # 传播时延 s
        self.loss = loss          # 每包独立丢包概率
        self.queue_bytes = queue_bytes
        self.free_at = 0.0
        self.pkts = 0
        self.dropped = 0
        self.bytes = 0

    def transmit(self, pkt, deliver, *args):
        self.pkts += 1
        if self.loss > 0 and self.sim.rng.random() < self.loss:
            self.dropped += 1
            return
        wire = pkt.wire_bytes()
        start = self.sim.t if self.sim.t > self.free_at else self.free_at
        exit_t = start + wire * 8.0 / self.bw
        if self.queue_bytes is not None and \
                (exit_t - self.sim.t) * self.bw / 8.0 > self.queue_bytes:
            self.dropped += 1     # 队列满,尾丢
            return
        self.free_at = exit_t
        self.bytes += wire
        self.sim.schedule(exit_t + self.prop - self.sim.t, deliver, *args)


class Middlebox:
    name = 'middlebox'

    def xform_wscale(self, v, direction):
        return v

    def xform_seq(self, pkt, direction):
        pass

    def apply(self, pkt, direction):
        if pkt.kind in ('SYN', 'SYNACK'):
            pkt.wscale = self.xform_wscale(pkt.wscale, direction)
        self.xform_seq(pkt, direction)


class OptionStripper(Middlebox):
    """老防火墙做"规整":把握手里的窗口扩大选项剥掉。"""

    def __init__(self, directions=('fwd', 'rev')):
        self.directions = directions
        self.name = 'OptionStripper%s' % (directions,)

    def xform_wscale(self, v, direction):
        return None if direction in self.directions else v


class ScaleRewriter(Middlebox):
    """把 wscale 数值改写成别的值(两个方向可以不一样)。"""

    def __init__(self, value, directions=('fwd', 'rev')):
        self.value = value
        self.directions = directions
        self.name = 'ScaleRewriter(%d)%s' % (value, directions)

    def xform_wscale(self, v, direction):
        if v is not None and direction in self.directions:
            return self.value
        return v


class SeqRewriter(Middlebox):
    """NAT 式序号平移:正向序号加 offset_fwd,反向加 offset_rev,ACK 号反向对应。"""

    def __init__(self, offset_fwd=100000, offset_rev=-50000):
        self.offset_fwd = offset_fwd
        self.offset_rev = offset_rev
        self.name = 'SeqRewriter(%+d,%+d)' % (offset_fwd, offset_rev)

    def xform_seq(self, pkt, direction):
        # 正向包:序号加 F;ACK 指向反向流,要减去反向的偏移 R 才能还原
        if direction == 'fwd':
            pkt.seq += self.offset_fwd
            if pkt.kind != 'SYN':
                pkt.ack -= self.offset_rev
        else:
            pkt.seq += self.offset_rev
            if pkt.kind != 'SYN':
                pkt.ack -= self.offset_fwd


class Path:
    """一个方向的通路:一串中间设备 + 一条链路。"""

    def __init__(self, link, boxes=()):
        self.link = link
        self.boxes = list(boxes)

    def send(self, pkt, dst, direction):
        for b in self.boxes:
            b.apply(pkt, direction)
        self.link.transmit(pkt, dst.on_packet, pkt)
