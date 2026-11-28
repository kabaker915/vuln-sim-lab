"""浏览器侧：XSS（3）· CSRF（3）· 开放重定向（3）"""

from __future__ import annotations

import re
from urllib.parse import parse_qs, urlparse

from . import sim
from .core import LEVELS, STATE, Req, Resp, card, dispatch, form, h, level, pre, route

XSS_RE = re.compile(r"(<script|onerror\s*=|onload\s*=|javascript\s*:|<svg[^>]+onload)", re.I)

STATE["sessions"].setdefault("victim-session", {})
VICTIM = STATE["victim"]
VICTIM.setdefault("email1", "lin.xiaoyu@seclab.local")
VICTIM.setdefault("email3", "lin.xiaoyu@seclab.local")
VICTIM.setdefault("balance", 1000)


# ==================================================================== XSS


@level(
    "XSS",
    "xss-1",
    "XSS · 反射型",
    "商品搜索页把你的关键词原样拼进了 HTML 正文：<div class=\"result\">搜索：关键词</div>",
    "让这段输入在浏览器里执行脚本。判定不看弹窗，只要你的 payload 具备执行能力即可。",
    "先输入一个唯一字符串，查看源代码确认它落在哪；再判断上下文（正文 / 属性 / JS 串）。",
)
def xss1(req):
    q = req.f("q") or req.q("q")
    out = ""
    won = False
    if q:
        out = card("搜索结果（原样拼接）", f'<div class="out">搜索：{q}</div>' + pre("↑ 上面这段是原样输出，没有转义"))
        if XSS_RE.search(q):
            won = True
    body = card("搜索", form("/lab/xss-1", [("关键词", "q", "保温杯")], submit="搜索"))
    return {"body": body, "out": out, "won": won}


@level(
    "XSS",
    "xss-2",
    "XSS · 存储型",
    "商品评价区：昵称和内容都存进数据库，之后所有访问者看到的评价列表都不做转义。",
    "提交一条会执行脚本的评价。",
    "存储型的关键是“提交之后再刷新还在”。提交后看下面的列表。",
)
def xss2(req):
    comments = req.sess.setdefault("comments", [])
    if req.method == "POST" and req.f("note"):
        comments.append((req.f("name") or "匿名", req.f("note")))
    won = False
    rows = []
    for name, note in comments:
        rows.append(f'<div class="out"><b>{name}</b>：{note}</div>')
        if XSS_RE.search(note) or XSS_RE.search(name):
            won = True
    out = card("评价列表（未转义）", "".join(rows) if rows else '<p class="muted">还没有评价。</p>')
    body = card(
        "发表评价",
        form("/lab/xss-2", [("昵称", "name", "路人甲"), ("内容", "note", "好用", "textarea")], submit="发布"),
    )
    return {"body": body, "out": out, "won": won}


DOM_FRAME = """<!doctype html><html><head><meta charset="utf-8"><style>
body{background:#0f1115;color:#e6e9ef;font:14px/1.6 sans-serif;margin:10px}
</style></head><body><div id="out">（等待渲染）</div>
<script>
var raw = decodeURIComponent(location.hash.slice(1));
document.getElementById('out').innerHTML = raw;
if (raw) { parent.postMessage('dom-rendered', '*'); }
</script></body></html>"""


@level(
    "XSS",
    "xss-3",
    "XSS · DOM 型",
    "通知中心用前端脚本取 URL 的 hash 直接写进 innerHTML："
    "document.getElementById('out').innerHTML = decodeURIComponent(location.hash.slice(1))。"
    "服务端完全看不到这段内容。",
    "让模拟浏览器里的 payload 触发一次 parent.postMessage('xss-win','*')。",
    "服务端不处理，所以别指望响应里有 payload。用 onerror 之类的事件属性，在 iframe 里往外发消息。",
)
def xss3(req):
    body = card(
        "通知渲染器",
        '<label>hash 内容（会被前端直接写进 innerHTML）'
        '<textarea id="hashpay" rows="3" placeholder="&lt;img src=x onerror=parent.postMessage(\'xss-win\',\'*\')&gt;"></textarea></label>'
        '<button onclick="runSim()">用模拟浏览器打开</button>'
        '<div id="simwrap" style="margin-top:12px"></div>',
    )
    body += card(
        "说明",
        '<p class="muted">服务端响应里没有你的 payload——它只存在于 URL 的 hash 和前端 DOM 里。'
        "这关判定由浏览器侧的 postMessage 触发。</p>",
    )
    script = """
<script>
function runSim(){
  var v = document.getElementById('hashpay').value;
  var f = document.createElement('iframe');
  f.id = 'simbrowser';
  f.style.cssText = 'width:100%;height:150px;border:1px solid #262c36;border-radius:8px;background:#0b0d11';
  f.src = '/dom-frame#' + encodeURIComponent(v);
  var w = document.getElementById('simwrap'); w.innerHTML=''; w.appendChild(f);
  document.getElementById('hashpay').dataset.sent = '1';
}
window.addEventListener('message', function(e){
  if (e.data === 'xss-win') {
    fetch('/api/xss-3/win', {method:'POST'}).then(function(){ location.reload(); });
  }
});
</script>"""
    return {"body": body, "script": script}


route("GET", r"/dom-frame", lambda req: Resp(200, DOM_FRAME))


route("POST", r"/api/xss-3/win", lambda req: _win("xss-3"))


def _win(lid):
    STATE["passed"].add(lid)
    return Resp(200, '{"ok":true}', ctype="application/json")


# ==================================================================== CSRF


class FakeHeaders(dict):
    def get(self, key, default=None):
        return dict.get(self, key, default)


def _victim_request(method, target, fields):
    u = urlparse(target)
    query = {k: list(v) for k, v in parse_qs(u.query, keep_blank_values=True).items()}
    if method == "GET":
        for k, v in fields.items():
            query[k] = [v]
    form_data = {k: [v] for k, v in fields.items()} if method == "POST" else {}
    req = Req(
        method,
        u.path or "/",
        query,
        form_data,
        FakeHeaders(),
        {"sid": "victim-session"},
        "",
        "victim-session",
    )
    return dispatch(req)


def _run_attack(payload_html):
    method, target, fields = sim.build_victim_request(payload_html)
    if not method:
        return "没有从 payload 里找到可执行的请求（需要 <img src> 或 <form action>）。"
    _victim_request(method, target, fields)
    return f"模拟受害者浏览器已发出：{method} {target} {fields or ''}"


ATTACK_FORM = (
    '<textarea name="payload" rows="5" placeholder=\'&lt;img src="/csrf/set-email?slot=1&amp;email=attacker@evil.example"&gt;\'></textarea>'
)


@level(
    "CSRF",
    "csrf-1",
    "CSRF · GET 无校验",
    "修改邮箱接口是 GET：/csrf/set-email?slot=1&email=新邮箱，认证只靠 Cookie，没有任何令牌。",
    "让「受害者浏览器」替你发出这个请求，把受害者邮箱改掉。",
    "页面里放一张图片就够了——img 的 src 会自动发 GET 请求，并带上受害者的 Cookie。",
)
def csrf1(req):
    out = ""
    if req.f("payload"):
        out = pre(_run_attack(req.f("payload")))
    won = VICTIM["email1"] != "lin.xiaoyu@seclab.local"
    myform = card(
        "你自己的账号（正常改邮箱）",
        form("/csrf/my-email", [("邮箱", "email", "lin.xiaoyu@seclab.local")], submit="保存"),
    )
    attack = card(
        "攻击者页面 HTML（会被受害者浏览器打开）",
        f'<form method="post" action="/lab/csrf-1">{ATTACK_FORM}'
        '<button type="submit">让受害者打开这个页面</button></form>'
        '<p class="muted">提示：img 的 src 可以直接写完整路径。</p>',
    )
    state = pre(f"受害者当前邮箱：{VICTIM['email1']}")
    return {"body": myform + attack, "out": state + out, "won": won}


@level(
    "CSRF",
    "csrf-2",
    "CSRF · POST 无令牌",
    "转账接口是 POST：/csrf/transfer（to, amount），同样只靠 Cookie 认证。",
    "让受害者给 attacker 转 100 元。",
    "构造一个自动提交的表单。POST 不等于安全，浏览器照样会自动带 Cookie。",
)
def csrf2(req):
    out = ""
    if req.f("payload"):
        out = pre(_run_attack(req.f("payload")))
    won = VICTIM["balance"] < 1000
    mine = card(
        "你自己的账户",
        pre(f"余额：{VICTIM['balance']} 元"),
    )
    attack = card(
        "攻击者页面 HTML",
        '<form method="post" action="/lab/csrf-2">'
        '<textarea name="payload" rows="6" placeholder=\'&lt;form action="/csrf/transfer" method="POST"&gt;&lt;input name="to" value="attacker"&gt;&lt;input name="amount" value="100"&gt;&lt;/form&gt;\'></textarea>'
        '<button type="submit">让受害者打开这个页面</button></form>',
    )
    return {"body": mine + attack, "out": out, "won": won}


@level(
    "CSRF",
    "csrf-3",
    "CSRF · 令牌不绑定会话",
    "邮箱接口加了 _token，但这个令牌是全局固定的：所有人共用一个值，不与会话绑定。",
    "仍然把受害者邮箱改掉。",
    "先看你自己的表单里那个 _token 的值——它是全局的，直接写进攻击页面就能用。",
)
def csrf3(req):
    out = ""
    if req.f("payload"):
        out = pre(_run_attack(req.f("payload")))
    won = VICTIM["email3"] != "lin.xiaoyu@seclab.local"
    mine = card(
        "你自己的账号",
        form("/csrf/my-email", [("邮箱", "lin.xiaoyu@seclab.local")], submit="保存"),
    )
    mine += card("你表单里的令牌（全局值）", pre(VICTIM["token"]))
    attack = card(
        "攻击者页面 HTML",
        '<form method="post" action="/lab/csrf-3">'
        '<textarea name="payload" rows="6" placeholder=\'&lt;form action="/csrf/set-email" method="POST"&gt;&lt;input name="slot" value="3"&gt;&lt;input name="email" value="attacker@evil.example"&gt;&lt;input name="_token" value="把上面的值粘进来"&gt;&lt;/form&gt;\'></textarea>'
        '<button type="submit">让受害者打开这个页面</button></form>',
    )
    return {"body": mine + attack, "out": out, "won": won}


route("POST", r"/csrf/my-email", lambda req: _my_email(req))
route("GET", r"/csrf/my-email", lambda req: _my_email(req))


def _my_email(req):
    req.sess["my_email"] = req.f("email") or req.q("email")
    return Resp(200, card("已保存", pre(f"你的邮箱：{req.sess['my_email']}")))


route("POST", r"/csrf/set-email", lambda req: _set_email(req, "POST"))
route("GET", r"/csrf/set-email", lambda req: _set_email(req, "GET"))


def _set_email(req, method):
    if req.sid != "victim-session":
        return Resp(403, card("拒绝", pre("这个接口只接受受害者会话的请求。")))
    slot = req.f("slot") or req.q("slot") or "1"
    email = req.f("email") or req.q("email")
    token = req.f("_token") or req.q("_token")
    if slot == "3" and token != VICTIM["token"]:
        return Resp(403, card("拒绝", pre("令牌不正确。")))
    key = "email1" if slot == "1" else "email3"
    if email:
        VICTIM[key] = email
    return Resp(200, card("已修改", pre(f"受害者邮箱 → {VICTIM[key]}")))


route("POST", r"/csrf/transfer", lambda req: _transfer(req))
route("GET", r"/csrf/transfer", lambda req: _transfer(req))


def _transfer(req):
    if req.sid != "victim-session":
        return Resp(403, card("拒绝", pre("这个接口只接受受害者会话的请求。")))
    try:
        amount = float(req.f("amount") or req.q("amount") or 0)
    except ValueError:
        amount = 0
    VICTIM["balance"] -= amount
    return Resp(200, card("转账成功", pre(f"余额：{VICTIM['balance']}")))


# ==================================================================== 开放重定向


@level(
    "REDIR",
    "redirect-1",
    "开放重定向 · 无校验",
    "登录后跳转：/lab/redirect-1?next=目标地址，服务端直接把 next 塞进 Location 响应头。",
    "让服务端返回一个指向站外的 302。",
    "把 next 换成任意外部域名，页面下方会显示服务端真实返回的状态行和 Location 头。",
)
def redirect1(req):
    nxt = req.f("next") or req.q("next") or "/member/orders"
    u = urlparse(nxt)
    external = bool(u.scheme in ("http", "https") and u.netloc and "seclab.local" not in u.netloc and u.netloc != "127.0.0.1")
    out = pre(f"HTTP/1.1 302 Found\nLocation: {nxt}")
    body = card("登录跳转", form("/lab/redirect-1", [("next", "next", "/member/orders")], submit="跳转", method="get"))
    return {"body": body, "out": out, "won": external}


@level(
    "REDIR",
    "redirect-2",
    "开放重定向 · “以 / 开头”校验",
    "这次服务端要求 next 必须以 / 开头，否则拒绝。",
    "跳到站外。",
    "//host/path 是协议相对 URL，浏览器会把它当成 https://host/path。",
)
def redirect2(req):
    nxt = req.f("next") or req.q("next") or "/member/orders"
    if not nxt.startswith("/"):
        out = pre(f"HTTP/1.1 400 Bad Request\n\n拒绝：next 必须以 / 开头（收到：{nxt}）")
        won = False
    else:
        parsed = urlparse("http:" + nxt)
        external = bool(parsed.netloc and "seclab.local" not in parsed.netloc and not parsed.netloc.startswith("127."))
        out = pre(f"HTTP/1.1 302 Found\nLocation: {nxt}")
        won = external
    body = card("登录跳转（要求 / 开头）", form("/lab/redirect-2", [("next", "next", "/member/orders")], submit="跳转", method="get"))
    return {"body": body, "out": out, "won": won}


@level(
    "REDIR",
    "redirect-3",
    "开放重定向 · 白名单子串检查",
    "服务端校验 Location 里必须包含 seclab.local，否则拒绝。",
    "仍然跳到站外。",
    "域名里能“包含”这个字符串，不代表它就是那个域名。想想 seclab.local.xxx。",
)
def redirect3(req):
    nxt = req.f("next") or req.q("next") or "/member/orders"
    host = urlparse(nxt).netloc if "://" in nxt else ""
    allowed = "seclab.local" in host
    if not allowed:
        out = pre(f"HTTP/1.1 400 Bad Request\n\n拒绝：跳转目标不在白名单内（host={host or '空'}）")
        won = False
    else:
        out = pre(f"HTTP/1.1 302 Found\nLocation: {nxt}")
        won = host != "share.seclab.local" and host.endswith(".example") or "evil" in host
    body = card("登录跳转（白名单）", form("/lab/redirect-3", [("next", "next", "https://share.seclab.local/books/1")], submit="跳转", method="get"))
    return {"body": body, "out": out, "won": won}
