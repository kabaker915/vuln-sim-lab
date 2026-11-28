"""网络协议区：13 个协议的知识页 + 判分题 + 4 个计算练习。"""

from __future__ import annotations

import ipaddress
import random

from .core import Resp, card, h, layout, route
from .proto_data import PROTOCOLS, PROTO_BY_ID

LAYERS = ["总览", "链路层", "网络层", "传输层", "传输/应用", "应用层", "路由协议"]


def _shell(req, inner):
    return Resp(200, layout(req, inner))


route("GET", r"/proto", lambda req: _index(req))


def _index(req):
    cards = []
    for layer in LAYERS:
        group = [p for p in PROTOCOLS if p["layer"] == layer]
        if not group:
            continue
        items = "".join(
            f'<a class="lv" style="border-left:3px solid {p["accent"]};margin:4px 0;padding-left:10px" '
            f'href="/proto/{p["id"]}">{h(p["name"])}</a>'
            for p in group
        )
        cards.append(
            f'<div class="card"><h3>{h(layer)}</h3><div style="display:grid;gap:2px">{items}</div></div>'
        )
    inner = f"""
<h2>网络协议</h2>
<p class="lede">13 个协议。每个都是「本质三句 + 机制要点 + 常见坑 + 3 道判分题」；子网、STP、VRRP、BGP 另带计算练习。</p>
<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(290px,1fr));gap:12px">{''.join(cards)}</div>
<div class="card"><h3>怎么用</h3>
<p class="muted">先看本质三句，合上复述；再做题。做错的直接看「常见坑」，那一栏就是为你写的。</p>
<p><a href="/review">去复习模式 ›</a>　<a href="/">回关卡目录</a></p></div>"""
    return _shell(req, inner)


route("GET", r"/proto/([a-z0-9]+)", lambda req: _detail(req, req.path.rsplit("/", 1)[-1]))
route("POST", r"/proto/([a-z0-9]+)/quiz", lambda req: _quiz(req, req.path.split("/")[2]))


def _detail(req, pid, result=""):
    p = PROTO_BY_ID.get(pid)
    if not p:
        return _shell(req, '<h2>没有这个协议</h2><p><a href="/proto">回列表</a></p>')
    essence = "".join(f"<li>{h(x)}</li>" for x in p["essence"])
    points = "".join(
        f'<tr><td style="width:130px;color:var(--muted)">{h(k)}</td><td>{h(v)}</td></tr>'
        for k, v in p["points"]
    )
    traps = "".join(f'<li>{h(x)}</li>' for x in p["traps"])
    quiz = []
    for i, q in enumerate(p["quiz"]):
        opts = "".join(
            f'<label style="display:block;margin:3px 0;font-size:13px">'
            f'<input type="radio" name="pick" value="{j}" style="width:auto;margin-right:8px">{h(o)}</label>'
            for j, o in enumerate(q["options"])
        )
        quiz.append(
            f'<div class="card"><p><b>{i + 1}.</b> {h(q["q"])}</p>'
            f'<form method="post" action="/proto/{p["id"]}/quiz">'
            f'<input type="hidden" name="qi" value="{i}">{opts}'
            f'<button type="submit" style="margin-top:8px">提交</button></form></div>'
        )
    sim_link = (
        f'<p><a class="r-btn" href="/proto/{p["id"]}/sim">打开计算练习 ›</a></p>'
        if p["id"] in ("ipv4", "stp", "vrrp", "bgp")
        else ""
    )
    inner = f"""
<div class="lede">{h(p["layer"])} · 协议</div>
<h2>{h(p["name"])}</h2>
{result}
<div class="card"><h3>本质（合上复述这三句）</h3><ul>{essence}</ul></div>
<div class="card"><h3>机制要点</h3><table>{points}</table></div>
<div class="card bad"><h3>常见坑</h3><ul>{traps}</ul></div>
{sim_link}
<h3 style="margin-top:18px">自测（3 题）</h3>
{''.join(quiz)}
<p class="muted"><a href="/proto">← 回协议列表</a></p>"""
    return _shell(req, inner)


def _quiz(req, pid):
    p = PROTO_BY_ID.get(pid)
    if not p:
        return _shell(req, "<h2>没有这个协议</h2>")
    try:
        qi = int(req.f("qi"))
        pick = int(req.f("pick"))
    except (TypeError, ValueError):
        return _detail(req, pid, '<div class="card bad"><h3>先选一个选项</h3></div>')
    q = p["quiz"][qi]
    if pick == q["a"]:
        banner = f'<div class="card win"><h3>对</h3><p>{h(q["why"])}</p></div>'
        req.sess["proto_right"] = req.sess.get("proto_right", 0) + 1
    else:
        banner = (
            f'<div class="card bad"><h3>错</h3>'
            f'<p>正确答案是「{h(q["options"][q["a"]])}」。</p><p>{h(q["why"])}</p></div>'
        )
    req.sess["proto_total"] = req.sess.get("proto_total", 0) + 1
    return _detail(req, pid, banner)


# ------------------------------------------------------------------ 计算练习


route("GET", r"/proto/(ipv4|stp|vrrp|bgp)/sim", lambda req: _sim_page(req, req.path.split("/")[2]))
route("POST", r"/proto/(ipv4|stp|vrrp|bgp)/sim", lambda req: _sim_check(req, req.path.split("/")[2]))


def _rand_ip():
    return f"{random.choice([10, 172, 192, 203])}.{random.randint(0, 255)}.{random.randint(0, 255)}.0", random.randint(19, 28)


def _sim_page(req, pid, result=""):
    if pid == "ipv4":
        ip, prefix = req.q("ip"), req.q("prefix")
        if not ip or not prefix:
            ip, prefix = _rand_ip()
        body = f"""
<div class="card"><h3>算一算</h3>
<p class="muted">给一个 IP 和掩码，算出网络地址、广播地址、可用主机数。四个都对才算过。</p>
<form method="post" action="/proto/ipv4/sim">
<label class="muted">IP 地址<input class="r-input" name="ip" value="{h(ip)}"></label>
<label class="muted">掩码长度<input class="r-input" name="prefix" value="{h(str(prefix))}"></label>
<label class="muted">网络地址<input class="r-input" name="ans_net" placeholder="如 192.168.1.0"></label>
<label class="muted">广播地址<input class="r-input" name="ans_bcast" placeholder="如 192.168.1.255"></label>
<label class="muted">可用主机数<input class="r-input" name="ans_hosts" placeholder="如 254"></label>
<button type="submit">对答案</button>
</form></div>
<p class="muted">换一题：<a href="/proto/ipv4/sim">随机生成</a></p>"""
    elif pid == "stp":
        scen = STP[req.q("s", "0")] if req.q("s", "0") in STP else STP["0"]
        rows = "".join(
            f'<tr><td>{h(k)}</td><td>{v["prio"]}</td><td>{h(v["mac"])}</td></tr>'
            for k, v in scen["sw"].items()
        )
        links = "、".join(f'{h(a)}—{h(b)} cost {c}' for a, b, c in scen["links"])
        body = f"""
<div class="card"><h3>拓扑</h3>
<table><tr><th>交换机</th><th>优先级</th><th>桥 MAC</th></tr>{rows}</table>
<p class="muted" style="margin-top:8px">链路：{links}</p></div>
<div class="card"><h3>回答</h3>
<form method="post" action="/proto/stp/sim">
<input type="hidden" name="s" value="{h(scen['key'])}">
<label class="muted">根桥是哪台？
<select name="root" class="r-input"><option>SW1</option><option>SW2</option><option>SW3</option></select></label>
<label class="muted">哪台交换机上有被阻塞的端口？
<select name="blocked" class="r-input"><option>SW1</option><option>SW2</option><option>SW3</option></select></label>
<button type="submit">提交</button></form></div>
<p class="muted">换一个拓扑：{' '.join(f'<a href="/proto/stp/sim?s={k}">{int(k) + 1}</a>' for k in STP)}</p>"""
    elif pid == "vrrp":
        r1p, r2p = req.q("r1", "120"), req.q("r2", "100")
        body = f"""
<div class="card"><h3>两台路由器做 VRRP</h3>
<p class="muted">R1 192.168.1.252，R2 192.168.1.253，虚拟 IP 192.168.1.1，抢占开启，通告 1 秒。</p>
<form method="post" action="/proto/vrrp/sim">
<label class="muted">R1 优先级<input class="r-input" name="r1" value="{h(r1p)}"></label>
<label class="muted">R2 优先级<input class="r-input" name="r2" value="{h(r2p)}"></label>
<label class="muted">谁是 Master？<select name="master" class="r-input"><option>R1</option><option>R2</option></select></label>
<label class="muted">R1 故障后，R2 大约几秒接管？（保留一位小数）<input class="r-input" name="t" placeholder="如 3.6"></label>
<button type="submit">提交</button></form></div>"""
    else:
        scen = BGP[int(req.q("s", "0")) % len(BGP)]
        rows = "".join(
            f'<tr><td>{r["name"]}</td><td>{r["lp"]}</td><td>{r["as"]}</td><td>{r["med"]}</td><td>{r["origin"]}</td></tr>'
            for r in scen["routes"]
        )
        body = f"""
<div class="card"><h3>三条去往 10.1.0.0/16 的候选路由</h3>
<table><tr><th>路由</th><th>LocalPref</th><th>AS_PATH 长度</th><th>MED</th><th>Origin</th></tr>{rows}</table>
<p class="muted" style="margin-top:8px">按标准选路顺序，哪条最优？（Weight 都相同）</p>
<form method="post" action="/proto/bgp/sim">
<input type="hidden" name="s" value="{h(str(scen['i']))}">
<select name="pick" class="r-input">
{''.join(f'<option value="{i}">{h(r["name"])}</option>' for i, r in enumerate(scen["routes"]))}
</select>
<button type="submit">提交</button></form></div>
<p class="muted">换一题：{' '.join(f'<a href="/proto/bgp/sim?s={i}">{i + 1}</a>' for i in range(len(BGP)))}</p>"""
    return _detail_sim(req, pid, body, result)


def _detail_sim(req, pid, body, result):
    p = PROTO_BY_ID[pid]
    inner = f"""
<div class="lede">{h(p["layer"])} · 计算练习</div>
<h2>{h(p["name"])}</h2>
{result}{body}
<p class="muted"><a href="/proto/{pid}">← 回协议页</a>　<a href="/proto">回列表</a></p>"""
    return _shell(req, inner)


def _ok(text):
    return f'<div class="card win"><h3>对</h3><p>{h(text)}</p></div>'


def _no(text):
    return f'<div class="card bad"><h3>不对</h3><p>{h(text)}</p></div>'


def _sim_check(req, pid):
    if pid == "ipv4":
        return _check_ipv4(req)
    if pid == "stp":
        return _check_stp(req)
    if pid == "vrrp":
        return _check_vrrp(req)
    return _check_bgp(req)


def _check_ipv4(req):
    try:
        net = ipaddress.ip_network(f"{req.f('ip')}/{req.f('prefix')}", strict=False)
    except ValueError:
        return _sim_page(req, "ipv4", _no("IP 或掩码不合法"))
    first, last = net.network_address + 1, net.broadcast_address - 1
    hosts = net.num_addresses - 2
    try:
        got_net = str(ipaddress.ip_address(req.f("ans_net").strip()))
        got_bc = str(ipaddress.ip_address(req.f("ans_bcast").strip()))
        got_hosts = int(req.f("ans_hosts"))
    except ValueError:
        return _sim_page(req, "ipv4", _no("三个空都填完整，地址写成点分十进制"))
    ok = got_net == str(net.network_address) and got_bc == str(net.broadcast_address) and got_hosts == hosts
    detail = (
        f"网络地址 {net.network_address}　广播地址 {net.broadcast_address}　"
        f"可用范围 {first} ~ {last}　可用主机数 {hosts}"
    )
    return _sim_page(req, "ipv4", _ok(detail) if ok else _no(f"正确答案：{detail}"))


def _check_stp(req):
    scen = STP.get(req.f("s"))
    if not scen:
        return _sim_page(req, "stp", _no("场景不存在"))
    ok = req.f("root") == scen["root"] and req.f("blocked") == scen["blocked"]
    detail = f"根桥 {scen['root']}，{scen['blocked']} 上有阻塞端口。{scen['why']}"
    return _sim_page(req, "stp", _ok(detail) if ok else _no(detail))


def _check_vrrp(req):
    try:
        r1, r2 = int(req.f("r1")), int(req.f("r2"))
    except ValueError:
        return _sim_page(req, "vrrp", _no("优先级要填数字"))
    if r1 == r2:
        master = "R1" if "192.168.1.252" > "192.168.1.253" else "R2"
    else:
        master = "R1" if r1 > r2 else "R2"
    loser = r2 if master == "R1" else r1
    skew = round((256 - loser) / 256, 1)
    t = round(3 * 1 + skew, 1)
    try:
        got_t = float(req.f("t") or -1)
    except ValueError:
        got_t = -1
    ok = req.f("master") == master and abs(got_t - t) <= 0.5
    detail = f"Master 是 {master}；接管时间 ≈ 3×1s + skew({skew}s) = {t}s。"
    return _sim_page(req, "vrrp", _ok(detail) if ok else _no(detail))


def _check_bgp(req):
    try:
        scen = BGP[int(req.f("s")) % len(BGP)]
        pick = int(req.f("pick"))
    except (ValueError, TypeError):
        return _sim_page(req, "bgp", _no("提交不完整"))
    best = scen["best"]
    ok = pick == best
    detail = f"最优是 {scen['routes'][best]['name']}。{scen['why']}"
    return _sim_page(req, "bgp", _ok(detail) if ok else _no(detail))


# ------------------------------------------------------------------ 场景数据

STP = {
    "0": {
        "key": "0",
        "sw": {"SW1": {"prio": 32768, "mac": "00:11:22:33:44:01"},
               "SW2": {"prio": 4096, "mac": "00:11:22:33:44:02"},
               "SW3": {"prio": 32768, "mac": "00:11:22:33:44:03"}},
        "links": [("SW1", "SW2", 19), ("SW2", "SW3", 19), ("SW1", "SW3", 19)],
        "root": "SW2",
        "blocked": "SW3",
        "why": "SW2 优先级 4096 最小；SW1-SW3 段上 SW1 桥 ID 更小做指定端口，SW3 该口阻塞。",
    },
    "1": {
        "key": "1",
        "sw": {"SW1": {"prio": 8192, "mac": "00:11:22:33:44:01"},
               "SW2": {"prio": 32768, "mac": "00:11:22:33:44:02"},
               "SW3": {"prio": 32768, "mac": "00:11:22:33:44:03"}},
        "links": [("SW1", "SW2", 19), ("SW2", "SW3", 19), ("SW1", "SW3", 19)],
        "root": "SW1",
        "blocked": "SW3",
        "why": "SW1 优先级最小为根；SW3 根端口直连 SW1，SW2-SW3 段上 SW2 的桥 ID 更小，SW3 阻塞。",
    },
    "2": {
        "key": "2",
        "sw": {"SW1": {"prio": 4096, "mac": "00:11:22:33:44:01"},
               "SW2": {"prio": 32768, "mac": "00:11:22:33:44:05"},
               "SW3": {"prio": 32768, "mac": "00:11:22:33:44:02"}},
        "links": [("SW1", "SW2", 19), ("SW2", "SW3", 19), ("SW1", "SW3", 19)],
        "root": "SW1",
        "blocked": "SW2",
        "why": "根桥 SW1；SW2 与 SW3 到根都是 19，SW2-SW3 段比桥 ID，SW3 更小做指定端口，SW2 阻塞。",
    },
}

BGP = [
    {
        "i": 0,
        "routes": [
            {"name": "路由 A", "lp": 200, "as": 3, "med": 50, "origin": "IGP"},
            {"name": "路由 B", "lp": 100, "as": 2, "med": 10, "origin": "IGP"},
            {"name": "路由 C", "lp": 100, "as": 1, "med": 100, "origin": "IGP"},
        ],
        "best": 0,
        "why": "LocalPref 200 最大，第一条就分出胜负，后面的 AS_PATH 不用比。",
    },
    {
        "i": 1,
        "routes": [
            {"name": "路由 A", "lp": 100, "as": 4, "med": 100, "origin": "IGP"},
            {"name": "路由 B", "lp": 100, "as": 2, "med": 100, "origin": "IGP"},
            {"name": "路由 C", "lp": 100, "as": 2, "med": 20, "origin": "IGP"},
        ],
        "best": 2,
        "why": "LocalPref 相同 → AS_PATH 最短是 B 和 C（都是 2）→ 比 MED，20 更小，选 C。",
    },
    {
        "i": 2,
        "routes": [
            {"name": "路由 A", "lp": 100, "as": 2, "med": 0, "origin": "INCOMPLETE"},
            {"name": "路由 B", "lp": 100, "as": 2, "med": 0, "origin": "EGP"},
            {"name": "路由 C", "lp": 100, "as": 2, "med": 0, "origin": "IGP"},
        ],
        "best": 2,
        "why": "前三项全平 → 比 Origin，IGP 优于 EGP 优于 INCOMPLETE，选 C。",
    },
]
