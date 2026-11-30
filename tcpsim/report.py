"""把模拟结果渲染成单文件 HTML 报告:内嵌 JSON + Canvas 折线图。"""
import json


def fmt_bps(v):
    for unit, k in (('Gbps', 1e9), ('Mbps', 1e6), ('Kbps', 1e3)):
        if v >= k:
            return '%.2f %s' % (v / k, unit)
    return '%.0f bps' % v


def fmt_bytes(v):
    for unit, k in (('MB', 1 << 20), ('KB', 1 << 10)):
        if v >= k:
            return '%.1f %s' % (v / k, unit)
    return '%.0f B' % v


def downsample(xs, ys, n=800):
    if len(xs) <= n:
        return xs, ys
    step = len(xs) / n
    idx = [int(i * step) for i in range(n)]
    return [xs[i] for i in idx], [ys[i] for i in idx]


def chart(title, ylabel, series, fmt='bps'):
    """series: [(name, xs, ys), ...]"""
    return dict(title=title, ylabel=ylabel, fmt=fmt,
                series=[dict(name=s[0], x=s[1], y=s[2]) for s in series])


def section(title, html='', charts=()):
    return dict(title=title, html=html, charts=list(charts))


def conn_charts(conns, max_conns=3):
    """每条连接(最多画前 max_conns 条)的 cwnd/在途/通告窗口曲线 + 聚合吞吐。"""
    from .analysis import throughput_series
    cwnd_s, flt_s, rwnd_s = [], [], []
    for i, (a, _) in enumerate(conns[:max_conns]):
        x, y = downsample(a.ts, a.m_cwnd)
        cwnd_s.append(('cwnd[%s]' % a.name, x, y))
        x, y = downsample(a.ts, a.m_flight)
        flt_s.append(('在途[%s]' % a.name, x, y))
        x, y = downsample(a.ts, a.m_rwnd)
        rwnd_s.append(('对端窗口[%s]' % a.name, x, y))
    tx, ty = throughput_series(conns)
    tx, ty = downsample(tx, ty)
    return [chart('拥塞窗口 cwnd 随时间', '字节', cwnd_s, 'bytes'),
            chart('在途字节 bytes-in-flight 随时间', '字节', flt_s, 'bytes'),
            chart('发送端看到的对端通告窗口', '字节', rwnd_s, 'bytes'),
            chart('聚合吞吐(100ms 桶)', 'bit/s', [('吞吐', tx, ty)], 'bps')]


CSS = """
body{font-family:-apple-system,"PingFang SC",sans-serif;margin:24px;color:#222;background:#fafafa}
h1{font-size:22px} h2{font-size:18px;margin-top:36px;border-left:4px solid #36c;padding-left:8px}
table{border-collapse:collapse;margin:8px 0;font-size:13px}
th,td{border:1px solid #ccc;padding:4px 10px;text-align:left}
th{background:#eef}
.pass{color:#090;font-weight:bold}.fail{color:#c00;font-weight:bold}
canvas{background:#fff;border:1px solid #ddd;margin:6px 0}
.note{color:#666;font-size:12px}
pre{background:#f4f4f4;padding:8px;font-size:12px;overflow:auto}
"""

JS = """
const PAL=['#e41a1c','#377eb8','#4daf4a','#984ea3','#ff7f00','#a65628','#f781bf','#999'];
function fmtTick(v,fmt){
  if(fmt==='bps'){if(v>=1e9)return (v/1e9).toFixed(1)+'G';if(v>=1e6)return (v/1e6).toFixed(1)+'M';if(v>=1e3)return (v/1e3).toFixed(0)+'K';return v.toFixed(0);}
  if(v>=1<<20)return (v/(1<<20)).toFixed(1)+'M';if(v>=1<<10)return (v/(1<<10)).toFixed(0)+'K';return v.toFixed(0);
}
function draw(cv,cfg){
  const ctx=cv.getContext('2d'),W=cv.width,H=cv.height,P={l:64,r:12,t:26,b:30};
  ctx.clearRect(0,0,W,H);
  let xmin=1e30,xmax=-1e30,ymin=1e30,ymax=-1e30;
  for(const s of cfg.series){for(const v of s.x){if(v<xmin)xmin=v;if(v>xmax)xmax=v;}
    for(const v of s.y){if(v<ymin)ymin=v;if(v>ymax)ymax=v;}}
  if(ymin>0)ymin=0;if(ymax<=ymin)ymax=ymin+1;
  const X=v=>P.l+(v-xmin)/(xmax-xmin||1)*(W-P.l-P.r);
  const Y=v=>H-P.b-(v-ymin)/(ymax-ymin)*(H-P.t-P.b);
  ctx.strokeStyle='#ccc';ctx.fillStyle='#666';ctx.font='10px sans-serif';
  for(let i=0;i<=5;i++){const v=ymin+(ymax-ymin)*i/5,y=Y(v);
    ctx.beginPath();ctx.moveTo(P.l,y);ctx.lineTo(W-P.r,y);ctx.stroke();
    ctx.fillText(fmtTick(v,cfg.fmt),4,y+3);}
  for(let i=0;i<=6;i++){const v=xmin+(xmax-xmin)*i/6,x=X(v);
    ctx.fillText(v.toFixed(1)+'s',x-8,H-8);}
  ctx.fillStyle='#333';ctx.font='12px sans-serif';ctx.fillText(cfg.title,P.l,14);
  cfg.series.forEach((s,i)=>{
    ctx.strokeStyle=PAL[i%PAL.length];ctx.beginPath();
    s.x.forEach((v,j)=>{const x=X(v),y=Y(s.y[j]);j?ctx.lineTo(x,y):ctx.moveTo(x,y);});
    ctx.stroke();ctx.fillStyle=PAL[i%PAL.length];
    ctx.fillText(s.name,P.l+10+i*150,14);});
}
window.addEventListener('load',()=>{
  for(const c of CHARTS){draw(document.getElementById(c.id),c.cfg);}
});
"""


def render_html(sections, path, title='TCP 专线诊断模拟报告'):
    charts_js = []
    body = ['<h1>%s</h1>' % title]
    cid = 0
    for sec in sections:
        body.append('<h2>%s</h2>' % sec['title'])
        if sec['html']:
            body.append(sec['html'])
        for ch in sec['charts']:
            cid += 1
            el = 'cv%d' % cid
            body.append('<canvas id="%s" width="920" height="240"></canvas>' % el)
            charts_js.append(dict(id=el, cfg=ch))
    html = ('<!doctype html><html><head><meta charset="utf-8">'
            '<title>%s</title><style>%s</style></head><body>%s'
            '<script>const CHARTS=%s;%s</script></body></html>'
            % (title, CSS, ''.join(body), json.dumps(charts_js), JS))
    with open(path, 'w', encoding='utf-8') as f:
        f.write(html)
