"""认证与授权：越权（3）· JWT（3）· 弱口令（3）"""

from __future__ import annotations

from . import sim
from .core import LEVELS, STATE, Resp, card, form, h, level, pre, route


# ==================================================================== 越权


@level(
    "AUTHZ",
    "authz-1",
    "越权 · 未授权访问",
    "后台地址是 /authz/admin，服务端没有做登录校验，只靠前端菜单隐藏入口。",
    "不登录，直接打开后台，拿到 flag。",
    "直接请求地址。前端隐藏不等于服务端校验。",
)
def authz1(req):
    body = card("青禾商城", '<p class="muted">你现在是未登录访客。</p>')
    body += card(
        "猜到的后台地址",
        '<p><a href="/authz/admin">/authz/admin</a></p>'
        '<p class="muted">这个链接不在菜单里。</p>',
    )
    return {"body": body}


route("GET", r"/authz/admin", lambda req: _admin_panel(req))


def _admin_panel(req):
    STATE["passed"].add("authz-1")
    return Resp(
        200,
        card(
            "管理员后台（无鉴权）",
            pre(f"订单总数：1204\n待处理工单：37\n\nFLAG: {LEVELS['authz-1'].flag}"),
            "win",
        ),
    )


@level(
    "AUTHZ",
    "authz-2",
    "越权 · 水平越权（IDOR）",
    "订单详情按 id 查询：/lab/authz-2?id=5001，服务端只校验了“你登录了”，没校验订单归属。",
    "读到 admin 的订单备注。",
    "把 id 改成别人的。5002 是管理员的订单。",
)
def authz2(req):
    flag = LEVELS["authz-2"].flag
    sim.put_secret("authz-2", flag)
    ident = req.f("id") or req.q("id") or "5001"
    out = ""
    won = False
    try:
        rows = sim.sql(f"SELECT id,owner,no,status,note FROM orders WHERE id={int(ident)}")
        if rows:
            r = rows[0]
            note = r[4]
            if r[0] == 5002:
                note = f"管理员测试订单 · {flag}"
                won = True
            out = pre(f"订单 {r[0]}\n归属：{r[1]}\n单号：{r[2]}\n状态：{r[3]}\n备注：{note}")
        else:
            out = pre("订单不存在")
    except ValueError:
        out = pre("id 必须是数字")
    body = card("我的订单", form("/lab/authz-2", [("订单 id", "id", "5001")], submit="查看", method="get"))
    return {"body": body, "out": out, "won": won}


@level(
    "AUTHZ",
    "authz-3",
    "越权 · 垂直越权（信任客户端字段）",
    "个人资料保存接口接收 role 字段——这个字段是前端隐藏域，但服务端照单全收。",
    "把 role 改成 admin。",
    "抓包看提交了什么。前端藏起来的字段，照样能改。",
)
def authz3(req):
    flag = LEVELS["authz-3"].flag
    out = ""
    won = False
    if req.f("nick"):
        role = req.f("role") or "member"
        out = pre(f"已保存：昵称={req.f('nick')}　角色={role}")
        if role == "admin":
            won = True
            out += pre(f"权限已提升。\nFLAG: {flag}")
    body = card(
        "个人资料",
        form("/lab/authz-3", [("昵称", "nick", "lin.xiaoyu"), ("role", "role", "member")], submit="保存"),
    ) + '<p class="muted">提示：这个表单在真实页面里 role 是 hidden 字段。</p>'
    return {"body": body, "out": out, "won": won}


# ==================================================================== JWT


@level(
    "JWT",
    "jwt-1",
    "会话 · Cookie 里的权限字段",
    "登录后服务端下发 role=member，并且直接用这个值判断权限。",
    "把 Cookie 里的 role 改成 admin。",
    "Cookie 是客户端存的。改完提交，服务端不会重新查库。",
)
def jwt1(req):
    flag = LEVELS["jwt-1"].flag
    cookie = req.f("cookie") or req.c("role_cookie") or "role=member"
    out = pre(f"当前 Cookie：{cookie}")
    won = False
    if "role=admin" in cookie.replace(" ", ""):
        won = True
        out += pre(f"已识别为管理员。\nFLAG: {flag}")
    resp = {"body": card("登录态 Cookie", form("/lab/jwt-1", [("Cookie", "cookie", "role=member")], submit="带上它访问")), "out": out, "won": won}
    return resp


@level(
    "JWT",
    "jwt-2",
    "JWT · alg=none",
    "服务端用 JWT 认证。它读取 header 里的 alg 字段来决定怎么验签——包括 none。",
    "把 payload 的 role 改成 admin，并把 alg 改成 none。",
    "JWT 是三段 base64：header.payload.signature。改成 none 时签名可以留空，但末尾的点要保留。",
)
def jwt2(req):
    flag = LEVELS["jwt-2"].flag
    token = req.f("token") or sim.jwt_encode({"sub": "lin.xiaoyu", "role": "member"}, sim.STRONG_KEY)
    ok, header, payload = sim.jwt_decode(token, sim.STRONG_KEY, allow_none=True)
    out = pre(f"解码：\nheader={header}\npayload={payload}\n验签结果={'通过' if ok else '失败'}")
    won = ok and payload.get("role") == "admin"
    if won:
        out += pre(f"管理员权限。\nFLAG: {flag}")
    body = card("JWT 认证", form("/lab/jwt-2", [("Token", "token", token, "textarea")], submit="提交"))
    return {"body": body, "out": out, "won": won}


@level(
    "JWT",
    "jwt-3",
    "JWT · 弱密钥离线爆破",
    "服务端用 HS256，密钥是一个常见弱口令。给你一个合法 token，密钥不在服务端暴露。",
    "爆破出密钥，伪造 role=admin 的 token。",
    f"用下面的字典逐个试：{', '.join(sim.WORDLIST)}。验签是纯本地的 HMAC，不用发请求。",
)
def jwt3(req):
    flag = LEVELS["jwt-3"].flag
    token = req.f("token") or sim.jwt_encode({"sub": "lin.xiaoyu", "role": "member"}, sim.WEAK_KEY)
    ok, header, payload = sim.jwt_decode(token, sim.WEAK_KEY)
    out = pre(f"解码：\nheader={header}\npayload={payload}\n验签结果={'通过' if ok else '失败'}")
    won = ok and payload.get("role") == "admin"
    if won:
        out += pre(f"伪造成功。\nFLAG: {flag}")
    body = card("JWT 认证（HS256）", form("/lab/jwt-3", [("Token", "token", token, "textarea")], submit="提交"))
    body += card("字典", pre(" / ".join(sim.WORDLIST)))
    return {"body": body, "out": out, "won": won}


# ==================================================================== 弱口令


@level(
    "WEAK",
    "weak-1",
    "弱口令 · 默认口令",
    "内部工单系统，装完没改默认账号。",
    "用默认口令登录。",
    "默认口令通常是 guest/guest、admin/admin 这类出厂值。",
)
def weak1(req):
    flag = LEVELS["weak-1"].flag
    out = ""
    won = False
    if req.f("u"):
        if req.f("u") == "guest" and req.f("p") == "guest":
            won = True
            out = pre(f"登录成功（默认口令）。\nFLAG: {flag}")
        else:
            out = pre("用户名或口令错误")
    body = card("工单系统", form("/lab/weak-1", [("用户名", "u", "guest"), ("口令", "p", "guest")], submit="登录"))
    return {"body": body, "out": out, "won": won}


@level(
    "WEAK",
    "weak-2",
    "弱口令 · 常见口令字典",
    "运营后台，管理员口令在常见弱口令表里。",
    "登录 admin。",
    "先用字典。字典里的词比穷举快几个数量级。",
)
def weak2(req):
    flag = LEVELS["weak-2"].flag
    out = ""
    won = False
    if req.f("p"):
        if req.f("u") == "admin" and req.f("p") in ("admin123", "admin888", "123456"):
            won = True
            out = pre(f"登录成功。\nFLAG: {flag}")
        else:
            out = pre("用户名或口令错误")
    body = card("运营后台", form("/lab/weak-2", [("用户名", "u", "admin"), ("口令", "p", "")], submit="登录"))
    body += card("常见弱口令（节选）", pre("123456  admin  admin123  admin888  password  qwerty  letmein"))
    return {"body": body, "out": out, "won": won}


@level(
    "WEAK",
    "weak-3",
    "弱口令 · 限速可被绕过",
    "登录接口按 IP 限速：同一 IP 失败 5 次就锁定。但它信 X-Forwarded-For 头。",
    "绕过限速，继续试出口令。",
    "每次请求换一个 X-Forwarded-For 值，锁定就追不上你。口令在页面给的表里。",
)
def weak3(req):
    flag = LEVELS["weak-3"].flag
    ip = req.f("xff") or req.q("xff") or req.ip
    rec = STATE["weak_attempts"].setdefault(ip, {"n": 0, "locked": False})
    out = pre(f"当前 IP（来自 X-Forwarded-For）：{ip}\n失败次数：{rec['n']}")
    won = False
    if rec["locked"]:
        out += pre("该 IP 已被锁定。换一个 X-Forwarded-For 再试。")
    elif req.f("p"):
        if req.f("p") == "letmein":
            won = True
            out += pre(f"登录成功。\nFLAG: {flag}")
        else:
            rec["n"] += 1
            if rec["n"] >= 5:
                rec["locked"] = True
            out += pre("口令错误")
    body = card(
        "登录（限速）",
        form(
            "/lab/weak-3",
            [("用户名", "u", "admin"), ("口令", "p", ""), ("X-Forwarded-For", "xff", "1.1.1.1")],
            submit="登录",
        )
        + '<p class="muted">本关把表单里的 X-Forwarded-For 当作请求头使用。</p>',
    )
    body += card("字典", pre("123456  admin  password  letmein  qwerty  admin123"))
    return {"body": body, "out": out, "won": won}
