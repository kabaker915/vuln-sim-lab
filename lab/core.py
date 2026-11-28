"""SecLab Sim —— 本地仿真靶场核心框架

设计原则：
1. 所有"危险动作"都是内存模拟：SQL 走内存 sqlite，命令走假 shell，文件走虚拟文件系统，
   网络走虚拟主机表。本程序不会执行真实系统命令，也不会发起真实外部请求。
2. 服务端判定通关：只有攻击真的打成功了，才返回该关的 flag。
3. flag 每轮随机，抄答案没有意义。
"""

from __future__ import annotations

import html
import re
import secrets
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

HOST = "127.0.0.1"
PORT = 8099
TOKEN = secrets.token_hex(4)

FLAGS: dict[str, str] = {}
CATS: list[dict] = []
LEVELS: dict[str, "Level"] = {}
ROUTES: list[tuple[str, re.Pattern, object]] = []

STATE: dict = {
    "sessions": {},
    "passed": set(),
    "logs": [],
    "uploads": {},
    "victim": {
        "sid": "victim-session",
        "email": "lin.xiaoyu@seclab.local",
        "balance": 1000,
        "token": "GLOBAL-CSRF-TOKEN-2026",
        "paid": False,
    },
    "race": {},
    "weak_attempts": {},
    "notes": {},
}


# ---------------------------------------------------------------- 请求 / 响应


class Req:
    def __init__(self, method, path, query, form, headers, cookies, body, sid):
        self.method = method
        self.path = path
        self.query = query
        self.form = form
        self.headers = headers
        self.cookies = cookies
        self.body = body
        self.sid = sid

    @property
    def sess(self):
        return STATE["sessions"].setdefault(self.sid, {})

    def q(self, key, default=""):
        return (self.query.get(key) or [default])[0]

    def f(self, key, default=""):
        return (self.form.get(key) or [default])[0]

    def h(self, key, default=""):
        return self.headers.get(key, default) or default

    def c(self, key, default=""):
        return self.cookies.get(key, default)

    @property
    def ip(self):
        return self.h("X-Forwarded-For") or "127.0.0.1"


class Resp:
    def __init__(self, status=200, body="", headers=None, ctype="text/html; charset=utf-8"):
        self.status = status
        self.body = body.encode("utf-8") if isinstance(body, str) else body
        self.headers = {"Content-Type": ctype}
        if headers:
            self.headers.update(headers)


class Level:
    def __init__(self, lid, cat, title, story, goal, hint, fn):
        self.id = lid
        self.cat = cat
        self.title = title
        self.story = story
        self.goal = goal
        self.hint = hint
        self.fn = fn

    @property
    def flag(self):
        return FLAGS.setdefault(self.id, f"FLAG{{{self.id}-{TOKEN}}}")


def cat(cid, name):
    CATS.append({"id": cid, "name": name, "levels": []})
    return CATS[-1]


def level(cid, lid, title, story, goal, hint):
    def deco(fn):
        lv = Level(lid, cid, title, story, goal, hint, fn)
        LEVELS[lid] = lv
        for c in CATS:
            if c["id"] == cid:
                c["levels"].append(lv)
                break
        return fn

    return deco


def route(method, pattern, fn):
    ROUTES.append((method, re.compile("^" + pattern + "$"), fn))
    return fn


# ---------------------------------------------------------------- HTML 组件

h = html.escape


def card(title, inner, cls=""):
    return f'<section class="card {cls}"><h3>{h(title)}</h3>{inner}</section>'


def pre(text, cls=""):
    return f'<pre class="out {cls}">{h(text)}</pre>'


def form(action, fields, method="post", submit="提交", extra=""):
    parts = [f'<form method="{method}" action="{h(action)}">']
    for f in fields:
        label, name = f[0], f[1]
        value = f[2] if len(f) > 2 else ""
        kind = f[3] if len(f) > 3 else "text"
        if kind == "textarea":
            parts.append(
                f'<label>{h(label)}<textarea name="{name}" rows="3">{h(value)}</textarea></label>'
            )
        else:
            parts.append(
                f'<label>{h(label)}<input name="{name}" value="{h(str(value))}" '
                f'type="{kind}" autocomplete="off"></label>'
            )
    parts.append(f'<button type="submit">{h(submit)}</button></form>{extra}')
    return "".join(parts)


def table(headers, rows, cls=""):
    head = "".join(f"<th>{h(x)}</th>" for x in headers)
    body = "".join(
        "<tr>" + "".join(f"<td>{h(str(c))}</td>" for c in row) + "</tr>" for row in rows
    )
    return f'<table class="{cls}"><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>'


CSS = """
:root{--bg:#0f1115;--panel:#161a21;--line:#262c36;--text:#e6e9ef;--muted:#9aa4b2;
--acc:#5eead4;--warn:#fbbf24;--bad:#f87171;--ok:#4ade80;--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:14px/1.65 -apple-system,"Segoe UI","Microsoft YaHei",sans-serif;display:flex;min-height:100vh}
a{color:var(--acc);text-decoration:none}
a:hover{text-decoration:underline}
aside{width:260px;flex:0 0 260px;border-right:1px solid var(--line);padding:18px 12px;position:sticky;top:0;height:100vh;overflow:auto;background:#12151b}
aside h1{font-size:15px;margin:0 0 4px;letter-spacing:.5px}
aside .sub{color:var(--muted);font-size:12px;margin-bottom:14px}
.cat{margin:10px 0 2px;font-size:12px;color:var(--muted);display:flex;justify-content:space-between}
.cat b{color:var(--text);font-weight:500}
.lv{display:block;padding:3px 8px;border-radius:6px;font-size:13px;color:var(--text)}
.lv:hover{background:#1c2029;text-decoration:none}
.lv.done{color:var(--ok)}
.lv.cur{background:#1f2937;box-shadow:inset 2px 0 0 var(--acc)}
main{flex:1;padding:28px 34px;max-width:960px}
h2{font-size:20px;margin:0 0 6px}
h3{font-size:14px;margin:0 0 10px;color:var(--muted);font-weight:500;letter-spacing:.3px}
.lede{color:var(--muted);margin:0 0 18px;font-size:13px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:16px 18px;margin:0 0 14px}
.card.win{border-color:#14532d;background:#0f1c15}
.card.bad{border-color:#7f1d1d;background:#1b1112}
label{display:block;margin:8px 0;font-size:13px;color:var(--muted)}
input,textarea{width:100%;margin-top:5px;background:#0d1014;border:1px solid var(--line);color:var(--text);padding:8px 10px;border-radius:7px;font-family:var(--mono);font-size:13px}
button{margin-top:10px;background:#1f6feb;border:0;color:#fff;padding:8px 16px;border-radius:7px;font-size:13px;cursor:pointer}
button:hover{background:#2b7cf5}
.out{background:#0b0d11;border:1px solid var(--line);border-radius:8px;padding:10px 12px;white-space:pre-wrap;word-break:break-all;font-family:var(--mono);font-size:12.5px;color:#c9d1d9;margin:8px 0 0}
.muted{color:var(--muted)}
.tag{display:inline-block;font-size:11px;padding:1px 7px;border-radius:999px;border:1px solid var(--line);color:var(--muted);margin-left:6px}
.flag{font-family:var(--mono);color:var(--ok);font-size:13px}
details{margin-top:10px}
summary{cursor:pointer;color:var(--warn);font-size:13px}
details p{color:var(--muted);font-size:13px;margin:8px 0 0}
table{width:100%;border-collapse:collapse;margin-top:10px;font-size:13px}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line)}
th{color:var(--muted);font-weight:500}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(180px,1fr));gap:10px}
.grid a{display:block;background:#141821;border:1px solid var(--line);border-radius:9px;padding:12px}
.grid a b{display:block;color:var(--text);font-weight:500}
.grid a span{font-size:12px;color:var(--muted)}
.warn{border-left:3px solid var(--warn);padding-left:12px;color:var(--warn);font-size:12.5px}
code{font-family:var(--mono);background:#0d1014;padding:1px 5px;border-radius:4px;font-size:12.5px}
"""


def layout(req, main_html):
    nav = []
    done = STATE["passed"]
    for c in CATS:
        total = len(c["levels"])
        got = sum(1 for lv in c["levels"] if lv.id in done)
        nav.append(
            f'<div class="cat"><b>{h(c["name"])}</b><span>{got}/{total}</span></div>'
        )
        for lv in c["levels"]:
            cls = "lv done" if lv.id in done else "lv"
            nav.append(f'<a class="{cls}" href="/lab/{lv.id}">{h(lv.title)}</a>')
    total = len(LEVELS)
    got = len(done)
    return f"""<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>SecLab Sim · 本地仿真靶场</title><style>{CSS}</style></head><body>
<aside><h1>SecLab Sim</h1>
<div class="sub">本地仿真靶场 · {got}/{total} 关</div>
<a class="lv" href="/">目录 / 规则</a>
<a class="lv" href="/proto">网络协议</a>
<a class="lv" href="/h3c">华三命令</a>
<a class="lv" href="/recon">信息收集</a>
<a class="lv" href="/chain">渗透一条龙</a>
<a class="lv" href="/review">复习模式</a>
{''.join(nav)}</aside>
<main>{main_html}</main></body></html>"""


# ---------------------------------------------------------------- 关卡渲染


def render_level(req, lv):
    try:
        res = lv.fn(req) or {}
    except Exception:
        tb = traceback.format_exc()
        res = {
            "body": card("服务端异常（这本身也是线索）", pre(tb, "err"), "bad"),
            "won": False,
        }
    if isinstance(res, Resp):
        return res
    if "raw" in res:
        return res["raw"]
    won = bool(res.get("won"))
    if won:
        STATE["passed"].add(lv.id)
    body = res.get("body", "")
    out = res.get("out", "")
    note = res.get("note", "")
    script = res.get("script", "")
    head = res.get("head", "")

    banner = ""
    if lv.id in STATE["passed"]:
        banner = card(
            "通关",
            f'<p class="muted">本关 flag：</p><p class="flag">{h(lv.flag)}</p>'
            f'<p class="muted">flag 每轮随机，重启即换新。</p>',
            "win",
        )
    if won and lv.id in STATE["passed"]:
        banner = card(
            "通关",
            f'<p class="muted">本关 flag：</p><p class="flag">{h(lv.flag)}</p>'
            f'<p class="muted">{h(note) if note else "判定依据：服务端确认攻击生效。"}</p>',
            "win",
        )

    idx = 0
    for _c in CATS:
        for _x in _c["levels"]:
            idx += 1
            if _x.id == lv.id:
                break
        else:
            continue
        break

    main = f"""
<div class="lede">第 {idx} / {len(LEVELS)} 关 · {h(lv.cat)}</div>
<h2>{h(lv.title)}</h2>
<p class="lede">{h(lv.story)}</p>
{card("目标", f'<p>{h(lv.goal)}</p>')}
{body}
{out}
{banner}
{card("提示", f'<details><summary>展开（先自己试）</summary><p>{h(lv.hint)}</p></details>')}
"""
    page = layout(req, main)
    if head:
        page = page.replace("</head>", head + "</head>")
    if script:
        page = page.replace("</main>", script + "</main>")
    return Resp(200, page)


HOME = """
<h2>SecLab Sim · 本地仿真靶场</h2>
<p class="lede">17 类漏洞 / 53 关。每关都是一个能点的业务页面，服务端判定攻击是否真的生效，通过后发 flag。</p>
{cards}
<div class="card"><h3>规则</h3>
<p>1. 只在本机跑：服务只监听 <code>127.0.0.1</code>，不要改成 0.0.0.0。</p>
<p>2. 所有危险动作都是内存模拟：SQL 走内存 sqlite，命令走假 shell，文件走虚拟文件系统，网络走虚拟主机表。不会执行真实系统命令，也不会发起真实外部请求。</p>
<p>3. flag 每轮随机（进程启动时生成），抄答案没有意义。</p>
<p>4. 别背 payload。每一关先写：入口 / sink / 探针 / 对照，再动手。</p>
</div>
<div class="card"><h3>华三命令 / ACL</h3>
<p>Comware 风格 CLI：VLAN、Trunk、STP、VRRP、OSPF、BGP、ACL。判定看设备状态与报文模拟，同一目标多种写法都能过。</p>
<p><a class="r-btn" href="/h3c">进命令练习 ›</a></p></div>
<div class="card"><h3>信息收集 / 一条龙</h3>
<p>八个阶段的信息收集清单（含命令与判据），以及七站式的渗透全流程。</p>
<p><a class="r-btn" href="/recon">信息收集 ›</a>　<a class="r-btn ghost" href="/chain">一条龙 ›</a></p></div>
<div class="card"><h3>网络协议</h3>
<p>13 个协议：分层 / ARP / IPv4 子网 / ICMP / VLAN / STP / VRRP / OSPF / BGP / NAT / TCP / DNS / HTTP-TLS，四个带计算练习。</p>
<p><a class="r-btn" href="/proto">进入协议区 ›</a></p></div>
<div class="card"><h3>复习模式</h3>
<p>随机抽一关，只给业务场景，先说它属于哪一类。学的时候就在复习。</p>
<p><a class="r-btn" href="/review">抽一题 ›</a></p></div>
<div class="card"><h3>实训区</h3>
<p>三套能整站浏览的仿真资产：书店 / 医院挂号 / 企业 OA，共 49 处问题，不告诉你位置。</p>
<p><a class="r-btn" href="/r">进入实训区 ›</a></p></div>
<div class="card"><h3>六段式学习法</h3>
<p>本质 → 成立条件 → 怎么发现 → 怎么验证 → 常见变形 → 修复。对应仓库里的笔记结构。</p></div>
"""


def home():
    cards = []
    for c in CATS:
        got = sum(1 for lv in c["levels"] if lv.id in STATE["passed"])
        cards.append(
            f'<a href="/lab/{c["levels"][0].id}"><b>{h(c["name"])}</b>'
            f'<span>{got}/{len(c["levels"])} 通过</span></a>'
        )
    body = HOME.format(
        cards=f'<div class="grid">{"".join(cards)}</div>'
    )
    return Resp(200, layout(None, body))


# ---------------------------------------------------------------- 分发


def dispatch(req):
    for method, rx, fn in ROUTES:
        if req.method == method and rx.match(req.path):
            return fn(req)
    if req.path == "/" and req.method == "GET":
        return home()
    if req.path == "/r" or req.path.startswith("/r/"):
        from .ranges import dispatch as range_dispatch

        out = range_dispatch(req)
        if out is not None:
            return out
    m = re.match(r"^/lab/([a-z0-9-]+)$", req.path)
    if m and req.method in ("GET", "POST"):
        lv = LEVELS.get(m.group(1))
        if lv:
            return render_level(req, lv)
    return Resp(404, layout(req, "<h2>404</h2><p class='lede'>没有这个资源。</p>"))


def parse_cookies(raw):
    out = {}
    for part in (raw or "").split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip()] = v.strip()
    return out


class App(BaseHTTPRequestHandler):
    server_version = "SecLabSim/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # 静音，避免刷屏
        pass

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")

    def _handle(self, method):
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query, keep_blank_values=True)
        cookies = parse_cookies(self.headers.get("Cookie", ""))
        sid = cookies.get("sid")
        if not sid or sid not in STATE["sessions"]:
            sid = secrets.token_hex(8)
            STATE["sessions"][sid] = {}
        body = b""
        if method == "POST":
            n = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(n)
        form = {}
        ctype = self.headers.get("Content-Type", "") or ""
        if body:
            text = body.decode("utf-8", "replace")
            if "application/x-www-form-urlencoded" in ctype or not ctype:
                form = parse_qs(text, keep_blank_values=True)
            else:
                form = {"_raw": [text]}
        req = Req(method, parsed.path, query, form, self.headers, cookies, body.decode("utf-8", "replace"), sid)
        try:
            resp = dispatch(req)
        except Exception:
            resp = Resp(500, layout(req, f"<h2>500</h2>{pre(traceback.format_exc())}"))
        resp.headers.setdefault("Set-Cookie", f"sid={sid}; Path=/; SameSite=Lax")
        self.send_response(resp.status)
        for k, v in resp.headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(resp.body)))
        self.end_headers()
        self.wfile.write(resp.body)


def serve():
    print(f"SecLab Sim  ->  http://{HOST}:{PORT}")
    print(f"本轮 flag 前缀: FLAG{{<关卡>-{TOKEN}}}")
    print("只监听 127.0.0.1。Ctrl+C 结束。")
    ThreadingHTTPServer((HOST, PORT), App).serve_forever()
